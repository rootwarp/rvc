//! Chain-identity classification shared with the proposer pool (FU-A6).

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use beacon::{
    hex_ids_equal, BeaconClient, BeaconError, ConfigSpecResponse, ForkScheduleAgreement,
    GenesisResponse,
};
use eth_types::{Epoch, ForkName, ForkSchedule, Version};

/// Boot-agreed chain identity. Re-admission compares against this value.
///
/// The identity set is the genesis validators root, the slot duration,
/// `SLOTS_PER_EPOCH`, the genesis time, the genesis fork version, the
/// fork schedule (each fork epoch and fork version of `/eth/v1/config/spec`),
/// and the deposit contract when the boot pool reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainIdentity {
    pub slot_duration_ms: u64,
    pub slots_per_epoch: u64,
    pub genesis_time: u64,
    pub genesis_validators_root: String,
    pub genesis_fork_version: String,
    /// The fork schedule that the beacon nodes agreed at boot.
    pub fork_schedule: ForkSchedule,
    /// The fork schedule that rvc signs with, when the local config schedules
    /// a future fork that the beacon nodes did not schedule at boot. `None`
    /// when rvc signs with [`Self::fork_schedule`].
    ///
    /// A node that schedules this fork matches only with the same epoch and
    /// version. A node that does not schedule it yet matches
    /// [`Self::fork_schedule`] only before the first epoch of the fork.
    pub local_fork_schedule: Option<ForkSchedule>,
    /// `None` when a boot node did not report both keys. Then it is not compared.
    pub deposit_contract: Option<DepositContract>,
}

/// `DEPOSIT_CHAIN_ID` and `DEPOSIT_CONTRACT_ADDRESS` of `/eth/v1/config/spec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositContract {
    pub chain_id: u64,
    /// `0x` and 40 lowercase hex digits.
    pub address: String,
}

impl DepositContract {
    pub const CHAIN_ID_KEY: &'static str = "DEPOSIT_CHAIN_ID";
    pub const ADDRESS_KEY: &'static str = "DEPOSIT_CONTRACT_ADDRESS";

    /// `DEPOSIT_CHAIN_ID` of `spec`, a decimal string or a JSON number.
    /// `None` when the key is missing or does not parse.
    pub fn chain_id_of(spec: &HashMap<String, serde_json::Value>) -> Option<u64> {
        match spec.get(Self::CHAIN_ID_KEY)? {
            serde_json::Value::String(text) => text.parse::<u64>().ok(),
            number => number.as_u64(),
        }
    }

    /// `DEPOSIT_CONTRACT_ADDRESS` of `spec`, in lowercase. `None` when the
    /// key is missing or is not `0x` and 20 bytes of hex.
    pub fn address_of(spec: &HashMap<String, serde_json::Value>) -> Option<String> {
        let text = spec.get(Self::ADDRESS_KEY)?.as_str()?;
        let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))?;
        (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| format!("0x{}", digits.to_ascii_lowercase()))
    }

    /// Both keys of `spec`. `None` when either key is missing or does not parse.
    pub fn from_spec(spec: &HashMap<String, serde_json::Value>) -> Option<Self> {
        Some(Self { chain_id: Self::chain_id_of(spec)?, address: Self::address_of(spec)? })
    }

    /// Each key on its own: `Some(false)` when a key of `spec` parses and
    /// disagrees, also when the other key is missing or does not parse.
    /// `Some(true)` when both keys parse and agree. `None` otherwise.
    pub fn compare(&self, spec: &HashMap<String, serde_json::Value>) -> Option<bool> {
        let chain_id = Self::chain_id_of(spec).map(|chain_id| chain_id == self.chain_id);
        let address = Self::address_of(spec).map(|address| hex_ids_equal(&address, &self.address));
        match (chain_id, address) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    }
}

impl ChainIdentity {
    /// The fork schedule that rvc signs with.
    pub fn effective_fork_schedule(&self) -> &ForkSchedule {
        self.local_fork_schedule.as_ref().unwrap_or(&self.fork_schedule)
    }

    /// The epoch at `unix_ms`. Before genesis, the epoch is `0`.
    pub fn epoch_at(&self, unix_ms: u64) -> Epoch {
        epoch_at(self.genesis_time, self.slot_duration_ms, self.slots_per_epoch, unix_ms)
    }

    /// The epoch of the wall clock.
    pub fn current_epoch(&self) -> Epoch {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        self.epoch_at(u64::try_from(now.as_millis()).unwrap_or(u64::MAX))
    }

    /// The Unix time in milliseconds at the start of `epoch`.
    pub(crate) fn epoch_start_ms(&self, epoch: Epoch) -> u64 {
        epoch
            .saturating_mul(self.slots_per_epoch)
            .saturating_mul(self.slot_duration_ms)
            .saturating_add(self.genesis_time.saturating_mul(1000))
    }

    /// The first epoch of the earliest fork that only the local schedule has.
    pub(crate) fn local_fork_activation(&self) -> Option<Epoch> {
        let local = self.local_fork_schedule.as_ref()?;
        let boot = &self.fork_schedule;
        ForkName::ALL
            .into_iter()
            .filter(|fork| {
                fork.activation_epoch(local) != fork.activation_epoch(boot)
                    || fork.fork_version(local) != fork.fork_version(boot)
            })
            .map(|fork| fork.activation_epoch(local))
            .filter(|&epoch| epoch != Epoch::MAX)
            .min()
    }
}

/// The epoch at `unix_ms` of a chain. Before genesis, the epoch is `0`.
pub(crate) fn epoch_at(
    genesis_time: u64,
    slot_duration_ms: u64,
    slots_per_epoch: u64,
    unix_ms: u64,
) -> Epoch {
    let epoch_ms = slot_duration_ms.saturating_mul(slots_per_epoch);
    unix_ms
        .saturating_sub(genesis_time.saturating_mul(1000))
        .checked_div(epoch_ms)
        .unwrap_or(Epoch::MAX)
}

/// Result of comparing one node's spec and genesis to [`ChainIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityClass {
    Match,
    /// A parsed value disagrees. The field is the first disagreeing field.
    Mismatch(IdentityField),
    /// No identity evidence. The caller keeps the current admission bit.
    Transient,
}

/// One field of [`ChainIdentity`]. `Display` gives the name in logs and errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityField {
    DepositContract,
    ForkSchedule,
    SlotDuration,
    SlotsPerEpoch,
    GenesisTime,
    GenesisValidatorsRoot,
    GenesisForkVersion,
}

impl fmt::Display for IdentityField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DepositContract => "deposit contract",
            Self::ForkSchedule => "fork schedule",
            Self::SlotDuration => "slot duration",
            Self::SlotsPerEpoch => "SLOTS_PER_EPOCH",
            Self::GenesisTime => "genesis_time",
            Self::GenesisValidatorsRoot => "genesis_validators_root",
            Self::GenesisForkVersion => "genesis_fork_version",
        })
    }
}

/// A parsed disagreement on any field is [`IdentityClass::Mismatch`].
///
/// Each field is compared on its own. An error or an unparsable value does
/// not hide a contradiction in another field, on the same response or on the
/// other one. Every field must parse and match before the result is
/// [`IdentityClass::Match`]. Anything else with no parsed contradiction is
/// [`IdentityClass::Transient`].
///
/// The genesis fields come first. A node on another chain often also has another
/// fork schedule, and the log must name the chain.
///
/// The deposit contract is compared only when the identity has one. Each of
/// its two keys is compared on its own; a missing or unparsable key is no
/// evidence and does not hide a disagreement of the other key.
///
/// The fork keys of the spec are compared one key at a time with
/// [`beacon::compare_fork_schedule`]. A missing `FULU_FORK_EPOCH` or
/// `GLOAS_FORK_EPOCH` reads as unscheduled. A scheduled epoch with no version
/// key is not evidence. [`ChainIdentity::local_fork_schedule`] gives the
/// rule for a fork that the beacon nodes did not schedule at boot.
///
/// The epoch is the epoch of the wall clock. [`classify_identity_at`] takes
/// the epoch as an argument.
pub fn classify_identity(
    spec: &Result<ConfigSpecResponse, BeaconError>,
    genesis: &Result<GenesisResponse, BeaconError>,
    expected: &ChainIdentity,
) -> IdentityClass {
    classify_identity_at(spec, genesis, expected, expected.current_epoch())
}

/// [`classify_identity`] at `epoch`.
pub fn classify_identity_at(
    spec: &Result<ConfigSpecResponse, BeaconError>,
    genesis: &Result<GenesisResponse, BeaconError>,
    expected: &ChainIdentity,
    epoch: Epoch,
) -> IdentityClass {
    let spec = spec.as_ref().ok().map(|spec| &spec.data);
    let genesis = genesis.as_ref().ok().map(|genesis| &genesis.data);
    let fields = [
        (
            IdentityField::GenesisValidatorsRoot,
            genesis.map(|data| {
                hex_ids_equal(&expected.genesis_validators_root, &data.genesis_validators_root)
            }),
        ),
        (
            IdentityField::GenesisForkVersion,
            genesis.map(|data| {
                hex_ids_equal(&expected.genesis_fork_version, &data.genesis_fork_version)
            }),
        ),
        (
            IdentityField::GenesisTime,
            genesis
                .and_then(|data| data.genesis_time.parse::<u64>().ok())
                .map(|time| time == expected.genesis_time),
        ),
        (
            IdentityField::DepositContract,
            match &expected.deposit_contract {
                None => Some(true),
                Some(contract) => spec.and_then(|data| contract.compare(data)),
            },
        ),
        (
            IdentityField::ForkSchedule,
            spec.and_then(|data| fork_schedule_agrees(data, expected, epoch)),
        ),
        (
            IdentityField::SlotDuration,
            spec.and_then(|data| beacon::parse_slot_duration_ms(data).ok())
                .map(|duration_ms| duration_ms == expected.slot_duration_ms),
        ),
        (
            IdentityField::SlotsPerEpoch,
            spec.and_then(|data| beacon::parse_slots_per_epoch(data).ok())
                .map(|slots| slots == expected.slots_per_epoch),
        ),
    ];
    if let Some((field, _)) = fields.iter().find(|(_, agrees)| *agrees == Some(false)) {
        return IdentityClass::Mismatch(*field);
    }
    if fields.iter().all(|(_, agrees)| *agrees == Some(true)) {
        IdentityClass::Match
    } else {
        IdentityClass::Transient
    }
}

/// A node agrees when its schedule is the schedule that rvc signs with. Before
/// the first epoch of a local-only fork, the boot schedule of the beacon nodes
/// also agrees: that node did not get the upgrade yet.
fn fork_schedule_agrees(
    spec: &std::collections::HashMap<String, serde_json::Value>,
    expected: &ChainIdentity,
    epoch: Epoch,
) -> Option<bool> {
    let upgraded = beacon::compare_fork_schedule(spec, expected.effective_fork_schedule());
    let before_fork = expected.local_fork_activation().is_some_and(|fork| epoch < fork);
    let not_upgraded =
        before_fork.then(|| beacon::compare_fork_schedule(spec, &expected.fork_schedule));
    match (upgraded, not_upgraded) {
        (ForkScheduleAgreement::Match, _) | (_, Some(ForkScheduleAgreement::Match)) => Some(true),
        (ForkScheduleAgreement::Mismatch, None | Some(ForkScheduleAgreement::Mismatch)) => {
            Some(false)
        }
        _ => None,
    }
}

/// `true` when `spec` schedules each fork of the schedule that rvc signs
/// with, with the same epoch and version.
pub(crate) fn schedules_signing_forks(
    spec: &Result<ConfigSpecResponse, BeaconError>,
    identity: &ChainIdentity,
) -> bool {
    spec.as_ref().is_ok_and(|spec| {
        beacon::compare_fork_schedule(&spec.data, identity.effective_fork_schedule())
            == ForkScheduleAgreement::Match
    })
}

/// The error of a boot disagreement on `field`. Endpoints are not in it.
pub(crate) fn disagreement(field: IdentityField) -> BeaconError {
    let article = if field == IdentityField::ForkSchedule { "the " } else { "" };
    BeaconError::ParseError(format!("beacon nodes disagree on {article}{field}"))
}

/// The version of an unscheduled fork, as `beacon::parse_fork_schedule` reads it.
const UNSCHEDULED_FORK_VERSION: Version = [0xFF; 4];

/// The fork schedule that the boot responders agree.
///
/// The local Gloas pair comes from a network preset or `[fork_schedule]`. With
/// it, a responder that schedules that pair agrees with a responder that does
/// not schedule Gloas yet: only some nodes have the upgrade. The boot schedule
/// is then the schedule without Gloas, and the local schedule adds the pair.
/// This is the rule of [`ChainIdentity::local_fork_schedule`], so it holds only
/// before the Gloas epoch.
pub(crate) struct BootForkSchedule {
    local_gloas: Option<(Epoch, Version)>,
    agreed: Option<ForkSchedule>,
    /// The agreed schedule came from a responder with the upgrade, so its
    /// unscheduled Gloas version is not one that a node reported.
    agreed_from_upgraded: bool,
    upgraded: bool,
    not_upgraded: bool,
}

impl BootForkSchedule {
    pub(crate) fn new(local_gloas: Option<(Epoch, Version)>) -> Self {
        Self {
            local_gloas: local_gloas.filter(|&(epoch, _)| epoch != Epoch::MAX),
            agreed: None,
            agreed_from_upgraded: false,
            upgraded: false,
            not_upgraded: false,
        }
    }

    /// Add the schedule of one responder with a verified root. The first one
    /// seeds the agreement. Each later one must agree with it. The first
    /// responder without the upgrade gives the agreed schedule, so the
    /// result does not depend on the order of the nodes.
    ///
    /// `schedule` comes from [`beacon::parse_fork_schedule`] on `spec`. That
    /// parse is the completeness gate: a missing or malformed key fails
    /// there, so the key-by-key comparison here can only match or disagree.
    pub(crate) fn add(
        &mut self,
        schedule: ForkSchedule,
        spec: &HashMap<String, serde_json::Value>,
    ) -> Result<(), BeaconError> {
        if self.agreed.is_some() {
            let upgraded = self.check(spec)?;
            if !upgraded && self.agreed_from_upgraded {
                self.agreed = Some(schedule);
                self.agreed_from_upgraded = false;
            }
            return Ok(());
        }
        let upgraded =
            self.local_gloas == Some((schedule.gloas_fork_epoch, schedule.gloas_fork_version));
        self.agreed_from_upgraded = upgraded;
        self.agreed = Some(if upgraded {
            ForkSchedule {
                gloas_fork_epoch: Epoch::MAX,
                gloas_fork_version: UNSCHEDULED_FORK_VERSION,
                ..schedule
            }
        } else {
            schedule
        });
        self.note(upgraded);
        Ok(())
    }

    /// Compare one more spec with the agreed schedule. `true` when the spec
    /// schedules the local Gloas pair and the agreed schedule does not. Before
    /// a seed, there is nothing to compare.
    pub(crate) fn check(
        &mut self,
        spec: &HashMap<String, serde_json::Value>,
    ) -> Result<bool, BeaconError> {
        let Some(agreed) = &self.agreed else {
            return Ok(false);
        };
        let disagrees = |schedule: &ForkSchedule| {
            beacon::compare_fork_schedule(spec, schedule) == ForkScheduleAgreement::Mismatch
        };
        if !disagrees(agreed) {
            self.note(false);
            return Ok(false);
        }
        match self.with_local_gloas(agreed) {
            Some(upgraded) if !disagrees(&upgraded) => {
                self.note(true);
                Ok(true)
            }
            _ => Err(disagreement(IdentityField::ForkSchedule)),
        }
    }

    /// The boot schedule and the local schedule at `epoch`. `None` when no
    /// responder seeded the agreement.
    pub(crate) fn finish(
        self,
        epoch: Epoch,
    ) -> Result<Option<(ForkSchedule, Option<ForkSchedule>)>, BeaconError> {
        let Some(agreed) = self.agreed.as_ref() else {
            return Ok(None);
        };
        let agreed = agreed.clone();
        let Some(upgraded) = self.with_local_gloas(&agreed).filter(|_| self.upgraded) else {
            return Ok(Some((agreed, None)));
        };
        if !self.not_upgraded {
            return Ok(Some((upgraded, None)));
        }
        if epoch < upgraded.gloas_fork_epoch {
            return Ok(Some((agreed, Some(upgraded))));
        }
        Err(disagreement(IdentityField::ForkSchedule))
    }

    fn note(&mut self, upgraded: bool) {
        if upgraded {
            self.upgraded = true;
        } else {
            self.not_upgraded = true;
        }
    }

    /// `schedule` with the local Gloas pair, when `schedule` has no Gloas.
    fn with_local_gloas(&self, schedule: &ForkSchedule) -> Option<ForkSchedule> {
        let (epoch, version) = self.local_gloas?;
        (schedule.gloas_fork_epoch == Epoch::MAX).then(|| ForkSchedule {
            gloas_fork_epoch: epoch,
            gloas_fork_version: version,
            ..schedule.clone()
        })
    }
}

/// The per-node evidence of the identity reads of one pool. Each re-check of
/// the pool, and each admission of one node, shares it.
pub(crate) struct RecheckEvidence {
    /// Consecutive re-check passes with no identity evidence.
    transient_passes: Vec<AtomicU32>,
    /// `true` when the last evidence showed each fork that rvc signs with.
    fork_ready: Vec<AtomicBool>,
    /// The first epoch of a local-only fork after that epoch started, else 0.
    /// The classification epoch is never lower, whatever the wall clock says.
    epoch_floor: AtomicU64,
    /// The local-only fork epoch that has a revoke task, else `Epoch::MAX`.
    armed_fork: AtomicU64,
}

impl RecheckEvidence {
    pub(crate) fn new(nodes: usize) -> Self {
        Self {
            transient_passes: (0..nodes).map(|_| AtomicU32::new(0)).collect(),
            fork_ready: (0..nodes).map(|_| AtomicBool::new(false)).collect(),
            epoch_floor: AtomicU64::new(0),
            armed_fork: AtomicU64::new(Epoch::MAX),
        }
    }

    /// Adds one pass with no evidence, and returns the consecutive count.
    /// The count stops at `u32::MAX`.
    pub(crate) fn note_transient(&self, index: usize) -> u32 {
        let Some(count) = self.transient_passes.get(index) else {
            return 0;
        };
        let mut current = count.load(Ordering::Acquire);
        loop {
            let next = current.saturating_add(1);
            match count.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return next,
                Err(seen) => current = seen,
            }
        }
    }

    /// Records evidence: the count of passes with no evidence is zero again.
    pub(crate) fn note_evidence(&self, index: usize, fork_ready: bool) {
        if let Some(count) = self.transient_passes.get(index) {
            count.store(0, Ordering::Release);
        }
        if let Some(ready) = self.fork_ready.get(index) {
            ready.store(fork_ready, Ordering::Release);
        }
    }

    pub(crate) fn fork_ready(&self, index: usize) -> bool {
        self.fork_ready.get(index).is_some_and(|ready| ready.load(Ordering::Acquire))
    }

    /// The epoch to classify at: the wall-clock epoch, or the floor when it
    /// is higher.
    pub(crate) fn epoch(&self, identity: &ChainIdentity) -> Epoch {
        identity.current_epoch().max(self.epoch_floor.load(Ordering::Acquire))
    }

    pub(crate) fn raise_epoch_floor(&self, epoch: Epoch) {
        self.epoch_floor.fetch_max(epoch, Ordering::AcqRel);
    }

    /// `true` one time for each new `epoch`: the caller then arms its revoke.
    pub(crate) fn arm_fork(&self, epoch: Epoch) -> bool {
        self.armed_fork.swap(epoch, Ordering::AcqRel) != epoch
    }

    #[cfg(test)]
    pub(crate) fn set_transient_passes(&self, index: usize, passes: u32) {
        self.transient_passes[index].store(passes, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn armed_fork(&self) -> Epoch {
        self.armed_fork.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn transient_passes(&self, index: usize) -> u32 {
        self.transient_passes[index].load(Ordering::Acquire)
    }
}

/// One epoch of the beacon-node slot duration. `6000` ms and `32` slots is `192` s.
pub fn sync_check_interval_for(slot_duration: Duration, slots_per_epoch: u64) -> Duration {
    let slots = u32::try_from(slots_per_epoch).unwrap_or(u32::MAX);
    slot_duration.saturating_mul(slots)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AdmissionStamp {
    pub(crate) index: usize,
    pub(crate) generation: u64,
}

pub(crate) fn stamp_still_holds(
    admitted: &[AtomicBool],
    generations: &[AtomicU64],
    stamp: AdmissionStamp,
) -> bool {
    admitted.get(stamp.index).is_some_and(|flag| flag.load(Ordering::Acquire))
        && generations
            .get(stamp.index)
            .is_some_and(|generation| generation.load(Ordering::Acquire) == stamp.generation)
}

/// Link losses and probe requests of each beacon node, against the counts
/// at its last identity evidence.
///
/// A link loss is a failed connect or send of the beacon client, or an event
/// stream that broke with a transport error ([`BeaconClient::link_losses`]).
/// A node with a loss after its last evidence may have restarted on another
/// chain. Duty selection and the event stream leave it out until an identity
/// probe gives evidence again.
///
/// An event stream that the node ended is an answer of the node, not a link
/// loss. It requests a probe: the node keeps serving, and the probe revokes
/// it on a mismatch.
#[derive(Clone)]
pub(crate) struct LinkWatch {
    clients: Vec<BeaconClient>,
    requests: Arc<Vec<AtomicU64>>,
    evidence_at: Arc<Vec<LinkMarkCell>>,
}

/// The link losses and the probe requests of one node at one instant.
#[derive(Clone, Copy)]
pub(crate) struct LinkMark {
    losses: u64,
    requests: u64,
}

struct LinkMarkCell {
    losses: AtomicU64,
    requests: AtomicU64,
    records: AtomicU64,
}

impl LinkWatch {
    /// Each node starts with no loss and no probe request after evidence.
    pub(crate) fn new(clients: &[BeaconClient]) -> Self {
        let evidence_at = Arc::new(
            clients
                .iter()
                .map(|client| LinkMarkCell {
                    losses: AtomicU64::new(client.link_losses()),
                    requests: AtomicU64::new(0),
                    records: AtomicU64::new(0),
                })
                .collect(),
        );
        let requests = Arc::new(clients.iter().map(|_| AtomicU64::new(0)).collect());
        Self { clients: clients.to_vec(), requests, evidence_at }
    }

    /// The mark to give to [`Self::record_evidence`]. Read it before the
    /// identity reads, so a loss or a request during the reads stays open.
    pub(crate) fn mark(&self, index: usize) -> LinkMark {
        LinkMark {
            losses: self.clients.get(index).map_or(0, BeaconClient::link_losses),
            requests: self.requests.get(index).map_or(0, |count| count.load(Ordering::Acquire)),
        }
    }

    pub(crate) fn note_lost(&self, index: usize) {
        if let Some(client) = self.clients.get(index) {
            client.note_link_lost();
        }
    }

    /// Asks for an identity probe of a node that keeps serving duties.
    pub(crate) fn request_probe(&self, index: usize) {
        if let Some(count) = self.requests.get(index) {
            count.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// `true` when the node had no link loss after its last identity evidence.
    pub(crate) fn verified(&self, index: usize) -> bool {
        self.evidence_at
            .get(index)
            .is_some_and(|at| self.mark(index).losses <= at.losses.load(Ordering::Acquire))
    }

    /// `true` when the node had a link loss or a probe request after its last
    /// identity evidence.
    pub(crate) fn probe_due(&self, index: usize) -> bool {
        let mark = self.mark(index);
        self.evidence_at.get(index).is_some_and(|at| {
            mark.losses > at.losses.load(Ordering::Acquire)
                || mark.requests > at.requests.load(Ordering::Acquire)
        })
    }

    /// Records identity evidence that was read after `mark`.
    pub(crate) fn record_evidence(&self, index: usize, mark: LinkMark) {
        if let Some(at) = self.evidence_at.get(index) {
            at.losses.fetch_max(mark.losses, Ordering::AcqRel);
            at.requests.fetch_max(mark.requests, Ordering::AcqRel);
            at.records.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The number of [`Self::record_evidence`] calls for the node. Each path
    /// that reads identity evidence records it, so a change shows evidence
    /// from any path.
    pub(crate) fn evidence_records(&self, index: usize) -> u64 {
        self.evidence_at.get(index).map_or(0, |at| at.records.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected() -> ChainIdentity {
        ChainIdentity {
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
            genesis_time: 1_606_824_023,
            genesis_validators_root: "0xabc".to_string(),
            genesis_fork_version: "0x00000000".to_string(),
            fork_schedule: crate::mock::mainnet_fork_schedule(),
            local_fork_schedule: None,
            deposit_contract: Some(mainnet_deposit_contract()),
        }
    }

    const MAINNET_DEPOSIT_ADDRESS: &str = "0x00000000219ab540356cBB839Cbe05303d7705Fa";

    fn mainnet_deposit_contract() -> DepositContract {
        DepositContract { chain_id: 1, address: MAINNET_DEPOSIT_ADDRESS.to_ascii_lowercase() }
    }

    fn spec_ok() -> ConfigSpecResponse {
        let mut data = crate::mock::mainnet_fork_spec();
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        data.insert("DEPOSIT_CHAIN_ID".to_string(), serde_json::json!("1"));
        data.insert(
            "DEPOSIT_CONTRACT_ADDRESS".to_string(),
            serde_json::json!(MAINNET_DEPOSIT_ADDRESS),
        );
        ConfigSpecResponse { data }
    }

    fn spec_wrong_duration() -> ConfigSpecResponse {
        let mut spec = spec_ok();
        spec.data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("6000"));
        spec
    }

    fn genesis(root: &str) -> GenesisResponse {
        GenesisResponse {
            data: beacon::GenesisData {
                genesis_time: "1606824023".to_string(),
                genesis_validators_root: root.to_string(),
                genesis_fork_version: "0x00000000".to_string(),
            },
        }
    }

    fn unavailable() -> BeaconError {
        BeaconError::ApiError { status: 503, message: "unavailable".to_string() }
    }

    #[test]
    fn wrong_root_plus_spec_error_is_a_mismatch() {
        let spec = Err(unavailable());
        let genesis = Ok(genesis("0xdef"));
        assert_eq!(
            classify_identity(&spec, &genesis, &expected()),
            IdentityClass::Mismatch(IdentityField::GenesisValidatorsRoot),
            "a parsed root disagreement is a mismatch even when spec is 503"
        );
    }

    #[test]
    fn spec_disagreement_plus_genesis_error_is_a_mismatch() {
        let spec = Ok(spec_wrong_duration());
        let genesis = Err(unavailable());
        assert_eq!(
            classify_identity(&spec, &genesis, &expected()),
            IdentityClass::Mismatch(IdentityField::SlotDuration)
        );
    }

    #[test]
    fn both_errors_stay_transient() {
        let spec = Err(unavailable());
        let genesis = Err(unavailable());
        assert_eq!(classify_identity(&spec, &genesis, &expected()), IdentityClass::Transient);
    }

    fn spec_with(key: &str, value: &str) -> ConfigSpecResponse {
        let mut spec = spec_ok();
        spec.data.insert(key.to_string(), serde_json::json!(value));
        spec
    }

    #[test]
    fn matching_spec_and_genesis_is_a_match() {
        let genesis = Ok(genesis("0xabc"));
        assert_eq!(classify_identity(&Ok(spec_ok()), &genesis, &expected()), IdentityClass::Match);
    }

    #[test]
    fn different_future_fork_epoch_is_a_mismatch() {
        let spec = Ok(spec_with("FULU_FORK_EPOCH", "411393"));
        let genesis = Ok(genesis("0xabc"));
        assert_eq!(
            classify_identity(&spec, &genesis, &expected()),
            IdentityClass::Mismatch(IdentityField::ForkSchedule)
        );
    }

    /// A node on another chain needs a fix on the node. A restart of rvc, which
    /// the fork-schedule message asks for, does not help.
    #[test]
    fn a_different_chain_is_named_before_its_fork_schedule() {
        type Break = fn(&mut beacon::GenesisData);
        let cases: [(Break, IdentityField); 3] = [
            (
                |data| data.genesis_validators_root = "0xdef".into(),
                IdentityField::GenesisValidatorsRoot,
            ),
            (
                |data| data.genesis_fork_version = "0x10000910".into(),
                IdentityField::GenesisForkVersion,
            ),
            (|data| data.genesis_time = "1742213400".into(), IdentityField::GenesisTime),
        ];
        for (break_field, field) in cases {
            let mut genesis = genesis("0xabc");
            break_field(&mut genesis.data);
            assert_eq!(
                classify_identity(
                    &Ok(spec_with("FULU_FORK_EPOCH", "50688")),
                    &Ok(genesis),
                    &expected()
                ),
                IdentityClass::Mismatch(field)
            );
        }
    }

    #[test]
    fn different_fork_version_is_a_mismatch() {
        let spec = Ok(spec_with("CAPELLA_FORK_VERSION", "0x03000001"));
        let genesis = Ok(genesis("0xabc"));
        assert_eq!(
            classify_identity(&spec, &genesis, &expected()),
            IdentityClass::Mismatch(IdentityField::ForkSchedule)
        );
    }

    #[test]
    fn malformed_slot_duration_does_not_hide_a_fork_mismatch() {
        let mut spec = spec_with("GLOAS_FORK_EPOCH", "500000");
        spec.data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("not_a_number"));
        let genesis = Err(unavailable());
        assert_eq!(
            classify_identity(&Ok(spec), &genesis, &expected()),
            IdentityClass::Mismatch(IdentityField::ForkSchedule)
        );
    }

    #[test]
    fn malformed_slot_duration_does_not_hide_a_slots_per_epoch_mismatch() {
        let mut spec = spec_with("SLOTS_PER_EPOCH", "16");
        spec.data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("not_a_number"));
        let genesis = Ok(genesis("0xabc"));
        assert_eq!(
            classify_identity(&Ok(spec), &genesis, &expected()),
            IdentityClass::Mismatch(IdentityField::SlotsPerEpoch)
        );
    }

    #[test]
    fn unparsable_genesis_time_does_not_hide_a_root_mismatch() {
        let mut wrong = genesis("0xdef");
        wrong.data.genesis_time = "not_a_number".to_string();
        assert_eq!(
            classify_identity(&Ok(spec_ok()), &Ok(wrong), &expected()),
            IdentityClass::Mismatch(IdentityField::GenesisValidatorsRoot)
        );
    }

    /// #765 (F-3): a node with another deposit contract is on another chain.
    #[test]
    fn a_different_deposit_contract_is_a_mismatch() {
        for (key, value) in [
            ("DEPOSIT_CHAIN_ID", "17000"),
            ("DEPOSIT_CONTRACT_ADDRESS", "0x4242424242424242424242424242424242424242"),
        ] {
            assert_eq!(
                classify_identity(&Ok(spec_with(key, value)), &Ok(genesis("0xabc")), &expected()),
                IdentityClass::Mismatch(IdentityField::DepositContract),
                "{key}={value}"
            );
        }
    }

    /// The address is hex: the case of its letters is not identity.
    #[test]
    fn the_deposit_address_compares_without_case() {
        let spec = spec_with("DEPOSIT_CONTRACT_ADDRESS", &MAINNET_DEPOSIT_ADDRESS.to_lowercase());
        assert_eq!(
            classify_identity(&Ok(spec), &Ok(genesis("0xabc")), &expected()),
            IdentityClass::Match
        );
    }

    /// A node that does not report the deposit contract gives no evidence for it.
    #[test]
    fn a_missing_or_malformed_deposit_key_is_no_evidence() {
        let mut missing = spec_ok();
        missing.data.remove("DEPOSIT_CHAIN_ID");
        let malformed = spec_with("DEPOSIT_CHAIN_ID", "one");
        for spec in [missing, malformed] {
            assert_eq!(
                classify_identity(&Ok(spec), &Ok(genesis("0xabc")), &expected()),
                IdentityClass::Transient
            );
        }
    }

    /// An identity without a deposit contract does not compare it.
    #[test]
    fn an_identity_without_a_deposit_contract_does_not_compare_it() {
        let mut spec = spec_ok();
        spec.data.remove("DEPOSIT_CHAIN_ID");
        spec.data.remove("DEPOSIT_CONTRACT_ADDRESS");
        let identity = ChainIdentity { deposit_contract: None, ..expected() };
        assert_eq!(
            classify_identity(&Ok(spec), &Ok(genesis("0xabc")), &identity),
            IdentityClass::Match
        );
    }

    /// #765 review (F-5 inside the deposit check): a key that parses and
    /// disagrees is a mismatch, also when the other key is missing or does
    /// not parse.
    #[test]
    fn a_contradicting_deposit_key_is_a_mismatch_when_the_other_key_is_unusable() {
        let other_address = "0x4242424242424242424242424242424242424242";
        let cases: [(&str, Option<serde_json::Value>, Option<serde_json::Value>); 4] = [
            ("chain id, no address", Some(serde_json::json!("17000")), None),
            (
                "chain id, numeric address",
                Some(serde_json::json!("17000")),
                Some(serde_json::json!(42)),
            ),
            ("address, no chain id", None, Some(serde_json::json!(other_address))),
            (
                "address, bad chain id",
                Some(serde_json::json!("one")),
                Some(serde_json::json!(other_address)),
            ),
        ];
        for (label, chain_id, address) in cases {
            let mut spec = spec_ok();
            spec.data.remove("DEPOSIT_CHAIN_ID");
            spec.data.remove("DEPOSIT_CONTRACT_ADDRESS");
            if let Some(chain_id) = chain_id {
                spec.data.insert("DEPOSIT_CHAIN_ID".to_string(), chain_id);
            }
            if let Some(address) = address {
                spec.data.insert("DEPOSIT_CONTRACT_ADDRESS".to_string(), address);
            }
            assert_eq!(
                classify_identity(&Ok(spec), &Ok(genesis("0xabc")), &expected()),
                IdentityClass::Mismatch(IdentityField::DepositContract),
                "{label}"
            );
        }
    }

    /// #765 review: an address that is not 20 bytes of hex is no evidence.
    /// It is not a mismatch, and it is not a contract that can agree.
    #[test]
    fn a_deposit_address_that_is_not_20_bytes_of_hex_is_no_evidence() {
        for address in ["", "0x", "error", "0x1234", "00000000219ab540356cbb839cbe05303d7705fa"] {
            let spec = spec_with("DEPOSIT_CONTRACT_ADDRESS", address);
            assert_eq!(DepositContract::address_of(&spec.data), None, "{address:?}");
            assert_eq!(
                classify_identity(&Ok(spec), &Ok(genesis("0xabc")), &expected()),
                IdentityClass::Transient,
                "{address:?}"
            );
        }
    }

    #[test]
    fn deposit_contract_reads_a_numeric_chain_id() {
        let mut spec = spec_ok().data;
        spec.insert("DEPOSIT_CHAIN_ID".to_string(), serde_json::json!(1));
        assert_eq!(DepositContract::from_spec(&spec), Some(mainnet_deposit_contract()));
    }

    #[test]
    fn identity_field_names_the_field() {
        assert_eq!(IdentityField::ForkSchedule.to_string(), "fork schedule");
        assert_eq!(IdentityField::SlotDuration.to_string(), "slot duration");
        assert_eq!(IdentityField::GenesisValidatorsRoot.to_string(), "genesis_validators_root");
    }

    #[test]
    fn missing_required_fork_key_stays_transient() {
        let mut spec = spec_ok();
        spec.data.remove("ALTAIR_FORK_EPOCH");
        let genesis = Ok(genesis("0xabc"));
        assert_eq!(classify_identity(&Ok(spec), &genesis, &expected()), IdentityClass::Transient);
    }

    #[test]
    fn absent_future_fork_key_disagrees_with_a_scheduled_local_fork() {
        let mut spec = spec_ok();
        spec.data.remove("GLOAS_FORK_EPOCH");
        spec.data.remove("GLOAS_FORK_VERSION");
        let genesis = Ok(genesis("0xabc"));
        let mut scheduled = expected();
        scheduled.fork_schedule.gloas_fork_epoch = 500_000;
        assert_eq!(
            classify_identity(&Ok(spec), &genesis, &scheduled),
            IdentityClass::Mismatch(IdentityField::ForkSchedule)
        );
    }

    #[test]
    fn matching_genesis_plus_spec_error_stays_transient() {
        let spec = Err(unavailable());
        let genesis = Ok(genesis("0xabc"));
        assert_eq!(classify_identity(&spec, &genesis, &expected()), IdentityClass::Transient);
    }

    // Hoodi Gloas: eth-clients/hoodi `metadata/config.yaml` (`GLOAS_FORK_EPOCH:
    // 143616`, `GLOAS_FORK_VERSION: 0x80000910`) and its README (Amsterdam time
    // `1797361944`, 15 December 2026 19:12:24 UTC).
    const HOODI_GLOAS_EPOCH: Epoch = 143_616;
    const HOODI_GLOAS_VERSION: &str = "0x80000910";
    const HOODI_GLOAS_UNIX_SECS: u64 = 1_797_361_944;

    fn hoodi_spec(gloas: Option<(&str, &str)>) -> ConfigSpecResponse {
        let preset = eth_types::NetworkPreset::hoodi();
        let mut data = std::collections::HashMap::new();
        data.insert(
            "GENESIS_FORK_VERSION".to_string(),
            serde_json::json!(preset.genesis_fork_version_hex()),
        );
        // Each fork after Phase0 has an epoch key and a version key.
        for (fork, epoch, version) in preset.forks().into_iter().skip(1) {
            let name = fork.as_ref().to_ascii_uppercase();
            let version = serde_json::json!(format!("0x{}", hex::encode(version)));
            data.insert(format!("{name}_FORK_EPOCH"), serde_json::json!(epoch.to_string()));
            data.insert(format!("{name}_FORK_VERSION"), version);
        }
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        if let Some((epoch, version)) = gloas {
            data.insert("GLOAS_FORK_EPOCH".to_string(), serde_json::json!(epoch));
            data.insert("GLOAS_FORK_VERSION".to_string(), serde_json::json!(version));
        }
        ConfigSpecResponse { data }
    }

    fn hoodi_genesis() -> Result<GenesisResponse, BeaconError> {
        let preset = eth_types::NetworkPreset::hoodi();
        Ok(GenesisResponse {
            data: beacon::GenesisData {
                genesis_time: preset.genesis_time.to_string(),
                genesis_validators_root: preset.genesis_validators_root_hex(),
                genesis_fork_version: preset.genesis_fork_version_hex(),
            },
        })
    }

    /// Booted on Hoodi before the beacon nodes scheduled Gloas, with the
    /// Hoodi Gloas pair in `[fork_schedule]`.
    fn hoodi_identity_before_gloas() -> ChainIdentity {
        let preset = eth_types::NetworkPreset::hoodi();
        let fork_schedule = beacon::parse_fork_schedule(&hoodi_spec(None).data).expect("hoodi");
        let mut local = fork_schedule.clone();
        local.gloas_fork_epoch = HOODI_GLOAS_EPOCH;
        local.gloas_fork_version = [0x80, 0x00, 0x09, 0x10];
        ChainIdentity {
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
            genesis_time: preset.genesis_time,
            genesis_validators_root: preset.genesis_validators_root_hex(),
            genesis_fork_version: preset.genesis_fork_version_hex(),
            fork_schedule,
            local_fork_schedule: Some(local),
            deposit_contract: None,
        }
    }

    fn hoodi_class(gloas: Option<(&str, &str)>, epoch: Epoch) -> IdentityClass {
        classify_identity_at(
            &Ok(hoodi_spec(gloas)),
            &hoodi_genesis(),
            &hoodi_identity_before_gloas(),
            epoch,
        )
    }

    #[test]
    fn hoodi_node_that_schedules_the_local_gloas_pair_matches() {
        let upgraded = Some(("143616", HOODI_GLOAS_VERSION));
        for epoch in [0, HOODI_GLOAS_EPOCH - 1, HOODI_GLOAS_EPOCH, HOODI_GLOAS_EPOCH + 100] {
            assert_eq!(hoodi_class(upgraded, epoch), IdentityClass::Match, "epoch {epoch}");
        }
    }

    #[test]
    fn hoodi_node_with_another_gloas_pair_is_a_mismatch() {
        for gloas in [("143616", "0x80000911"), ("143617", HOODI_GLOAS_VERSION)] {
            assert_eq!(
                hoodi_class(Some(gloas), HOODI_GLOAS_EPOCH - 1),
                IdentityClass::Mismatch(IdentityField::ForkSchedule),
                "{gloas:?}"
            );
        }
    }

    #[test]
    fn hoodi_node_without_gloas_matches_only_before_the_fork() {
        assert_eq!(hoodi_class(None, HOODI_GLOAS_EPOCH - 1), IdentityClass::Match);
        assert_eq!(
            hoodi_class(None, HOODI_GLOAS_EPOCH),
            IdentityClass::Mismatch(IdentityField::ForkSchedule)
        );
    }

    #[test]
    fn new_fork_without_a_local_pair_is_a_mismatch() {
        let mut identity = hoodi_identity_before_gloas();
        identity.local_fork_schedule = None;
        let upgraded = Ok(hoodi_spec(Some(("143616", HOODI_GLOAS_VERSION))));
        assert_eq!(
            classify_identity_at(&upgraded, &hoodi_genesis(), &identity, HOODI_GLOAS_EPOCH - 1),
            IdentityClass::Mismatch(IdentityField::ForkSchedule)
        );
    }

    #[test]
    fn fork_check_with_a_missing_key_stays_transient() {
        let mut spec = hoodi_spec(None);
        spec.data.remove("ALTAIR_FORK_EPOCH");
        assert_eq!(
            classify_identity_at(
                &Ok(spec),
                &hoodi_genesis(),
                &hoodi_identity_before_gloas(),
                HOODI_GLOAS_EPOCH - 1
            ),
            IdentityClass::Transient
        );
    }

    #[test]
    fn hoodi_gloas_starts_at_the_published_fork_time() {
        let identity = hoodi_identity_before_gloas();
        let fork_ms = HOODI_GLOAS_UNIX_SECS * 1000;
        assert_eq!(identity.epoch_at(fork_ms), HOODI_GLOAS_EPOCH);
        assert_eq!(identity.epoch_at(fork_ms - 1), HOODI_GLOAS_EPOCH - 1);
        assert_eq!(identity.epoch_at(0), 0, "before genesis");
    }

    #[test]
    fn effective_fork_schedule_is_the_local_schedule_when_set() {
        let identity = hoodi_identity_before_gloas();
        assert_eq!(identity.effective_fork_schedule().gloas_fork_epoch, HOODI_GLOAS_EPOCH);
        let boot = ChainIdentity { local_fork_schedule: None, ..identity };
        assert_eq!(boot.effective_fork_schedule().gloas_fork_epoch, Epoch::MAX);
    }

    #[test]
    fn transient_count_stops_at_the_maximum() {
        let evidence = RecheckEvidence::new(1);
        evidence.set_transient_passes(0, u32::MAX - 1);
        assert_eq!(evidence.note_transient(0), u32::MAX);
        assert_eq!(evidence.note_transient(0), u32::MAX, "the count does not wrap to zero");
        assert_eq!(evidence.transient_passes(0), u32::MAX);
        evidence.note_evidence(0, true);
        assert_eq!(evidence.transient_passes(0), 0);
        assert!(evidence.fork_ready(0));
    }

    #[test]
    fn epoch_floor_holds_the_classification_epoch() {
        let identity = hoodi_identity_before_gloas();
        let evidence = RecheckEvidence::new(1);
        assert_eq!(evidence.epoch(&identity), identity.current_epoch());
        evidence.raise_epoch_floor(Epoch::MAX - 1);
        assert_eq!(evidence.epoch(&identity), Epoch::MAX - 1);
    }

    #[test]
    fn hoodi_gloas_epoch_starts_at_the_published_fork_time_in_ms() {
        let identity = hoodi_identity_before_gloas();
        assert_eq!(identity.epoch_start_ms(HOODI_GLOAS_EPOCH), HOODI_GLOAS_UNIX_SECS * 1000);
        assert_eq!(identity.local_fork_activation(), Some(HOODI_GLOAS_EPOCH));
    }

    // #1326: boot while only some beacon nodes have the Gloas upgrade.

    const HOODI_GLOAS_PAIR: (Epoch, eth_types::Version) =
        (HOODI_GLOAS_EPOCH, [0x80, 0x00, 0x09, 0x10]);

    /// The Hoodi spec of one boot responder: with the Hoodi Gloas pair or without Gloas.
    fn hoodi_responder(upgraded: bool) -> ConfigSpecResponse {
        hoodi_spec(upgraded.then_some(("143616", HOODI_GLOAS_VERSION)))
    }

    fn boot_forks(
        local_gloas: Option<(Epoch, eth_types::Version)>,
        responders: &[ConfigSpecResponse],
    ) -> Result<BootForkSchedule, BeaconError> {
        let mut forks = BootForkSchedule::new(local_gloas);
        for spec in responders {
            let schedule = beacon::parse_fork_schedule(&spec.data).expect("hoodi spec");
            forks.add(schedule, &spec.data)?;
        }
        Ok(forks)
    }

    #[test]
    fn boot_with_some_nodes_upgraded_signs_with_the_local_pair_before_the_fork() {
        let want = hoodi_identity_before_gloas();
        for order in [[false, true], [true, false]] {
            let responders = order.map(hoodi_responder);
            let forks = boot_forks(Some(HOODI_GLOAS_PAIR), &responders).expect("agree");
            let (boot, local) =
                forks.finish(HOODI_GLOAS_EPOCH - 1).expect("before the fork").expect("a schedule");
            assert_eq!(boot.gloas_fork_epoch, Epoch::MAX, "{order:?}");
            assert_eq!(
                beacon::compare_fork_schedule(&hoodi_spec(None).data, &boot),
                ForkScheduleAgreement::Match
            );
            assert_eq!(local, want.local_fork_schedule, "{order:?}");
        }
    }

    #[test]
    fn boot_with_some_nodes_upgraded_fails_from_the_local_gloas_epoch() {
        for order in [[false, true], [true, false]] {
            let responders = order.map(hoodi_responder);
            let forks = boot_forks(Some(HOODI_GLOAS_PAIR), &responders).expect("agree");
            let err = forks.finish(HOODI_GLOAS_EPOCH).expect_err("fork started").to_string();
            assert!(
                err.ends_with("beacon nodes disagree on the fork schedule"),
                "{order:?}: {err}"
            );
        }
    }

    #[test]
    fn boot_without_a_local_pair_refuses_the_upgraded_node() {
        for order in [[false, true], [true, false]] {
            let err = boot_forks(None, &order.map(hoodi_responder)).err().expect("refused");
            assert!(
                err.to_string().ends_with("beacon nodes disagree on the fork schedule"),
                "{err}"
            );
        }
    }

    #[test]
    fn boot_refuses_another_gloas_pair_next_to_the_local_pair() {
        for other in [("143616", "0x80000911"), ("143617", HOODI_GLOAS_VERSION)] {
            for responders in [
                [hoodi_responder(false), hoodi_spec(Some(other))],
                [hoodi_spec(Some(other)), hoodi_responder(false)],
                [hoodi_responder(true), hoodi_spec(Some(other))],
            ] {
                assert!(boot_forks(Some(HOODI_GLOAS_PAIR), &responders).is_err(), "{other:?}");
            }
        }
    }

    #[test]
    fn boot_with_every_node_upgraded_keeps_the_beacon_schedule() {
        let responders = [true, true].map(hoodi_responder);
        let upgraded = beacon::parse_fork_schedule(&responders[0].data).expect("hoodi");
        for epoch in [0, HOODI_GLOAS_EPOCH, HOODI_GLOAS_EPOCH + 1] {
            let forks = boot_forks(Some(HOODI_GLOAS_PAIR), &responders).expect("agree");
            assert_eq!(forks.finish(epoch).expect("agree"), Some((upgraded.clone(), None)));
        }
    }

    #[test]
    fn boot_with_no_node_upgraded_keeps_the_beacon_schedule() {
        let responders = [false, false].map(hoodi_responder);
        let boot = beacon::parse_fork_schedule(&responders[0].data).expect("hoodi");
        for local_gloas in [Some(HOODI_GLOAS_PAIR), None] {
            let forks = boot_forks(local_gloas, &responders).expect("agree");
            let got = forks.finish(HOODI_GLOAS_EPOCH).expect("agree");
            assert_eq!(got, Some((boot.clone(), None)));
        }
        assert_eq!(BootForkSchedule::new(None).finish(0).expect("empty"), None);
    }

    /// A spec without a verified root is compared after the loop. It counts
    /// as a responder that has or does not have the upgrade.
    #[test]
    fn unverified_spec_counts_for_the_mixed_upgrade() {
        let mut forks =
            boot_forks(Some(HOODI_GLOAS_PAIR), &[hoodi_responder(false)]).expect("seed");
        assert!(forks.check(&hoodi_responder(true).data).expect("the local pair"));
        let err = forks.finish(HOODI_GLOAS_EPOCH).expect_err("fork started");
        assert!(err.to_string().ends_with("beacon nodes disagree on the fork schedule"), "{err}");
        let mut forks =
            boot_forks(Some(HOODI_GLOAS_PAIR), &[hoodi_responder(false)]).expect("seed");
        forks.check(&hoodi_spec(Some(("143616", "0x80000911"))).data).expect_err("another pair");
    }
}
