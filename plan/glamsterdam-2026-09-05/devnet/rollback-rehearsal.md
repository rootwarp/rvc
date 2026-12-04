# [7.10] Rollback rehearsal across the Gloas activation

**Issue:** [#329](https://github.com/rootwarp/rvc/issues/329)
**Date:** 2026-12-05
**Status:** Done on a local test chain. Not tested on Hoodi.

This report is for operators who may need to go back to an older release of rvc on Hoodi after the Gloas activation.

## Result

| Roll back to | Before the activation | After the activation |
|---|---|---|
| `v0.9.0` | Works, but about two thirds of the sync committee messages are lost | Works, but about two thirds of the sync committee messages are lost |
| `v0.8.0` | Not tested | Not tested |
| `v0.7.0` | Attests, but **proposes no block** | **Does not start** |

- **Supported window:** `v0.9.0` can replace a newer rvc before and after the activation.
- **Point of no return:** for `v0.7.0` and older releases, it is the Gloas activation of the connected beacon node. They do not know the Gloas fork version.
- **Do not use `v0.7.0` as a target before the activation either.** Lighthouse refused each of its Fulu blocks. `v0.8.0` changed that code (`acb9d997`), but the rehearsal did not test `v0.8.0`.
- **`--allow-unsupported-fork` is not a workaround.** See [below](#--allow-unsupported-fork).

## How to roll back to v0.9.0

1. Stop rvc, and wait until its process ends. Two instances with the same keys can cause a slashing.
2. Back up the slashing database: `slashing_protection.sqlite` and, if they exist, its `-wal` and `-shm` files.
3. Remove each key from `config.toml` that `v0.9.0` does not know. An unknown key stops the start. Keep the `[fork_schedule]` and `[timing]` tables.
4. Start `v0.9.0` with the **same** slashing database. Do not use `--init-slashing-db`, and do not go back to the backup.

> **Warning:** Do not start the old release with an empty or an older slashing database. It does not know the last signatures, and it can sign a slashable message.

The rehearsal ran without doppelganger detection, which is on by default. These rules come from the code of `v0.9.0`, and the rehearsal did not test them:

- **A fast swap has no delay.** A key signs immediately if the slashing database has an attestation of that key from the current epoch or the two epochs before it.
- **A slow swap has a delay.** If the last attestation is older, the key does not sign until rvc saw three closed epochs without a live duplicate.
- **After a detected duplicate, there is always a delay.** The detection marker turns the fast start off.

Do not turn the detection off to make a rollback faster.

## Setup

- The `gloas` profile of the testbed (#1101) on one machine: Lighthouse `v8.4.0-rc.1`, geth `v1.17.11`, Fulu at genesis, Gloas at epoch 6.
- 64 test validators. rvc had 16 of them. The Lighthouse validator client had the others.
- rvc binaries, all built from source in release mode: `v0.7.0` (`952ba16c`), `v0.9.0` (`4591d22f`) and `develop` (`3a1d775a`).
- One `config.toml` and one slashing database for each leg. Only one rvc ran at a time. Before each start, the database was backed up.

## Legs

| Epochs | rvc | Attestations | Proposals | Sync messages | PTC votes |
|---|---|---|---|---|---|
| 1 | `develop` | 100% | 9 of 9 | 100% | not applicable |
| 2 | `v0.9.0` | 100% | 5 of 5 | 38% | not applicable |
| 3 | `v0.7.0` | 100% | **0 of 11** | 67% | not applicable |
| 4 to 5 | `develop` | 100% | 16 of 16 | 97% to 100% | not applicable |
| 6 to 7 (Gloas) | `develop` | 100% | 20 of 20 | 100% | see below |
| 8 (Gloas) | `v0.7.0` refuses to start, then `--allow-unsupported-fork` | **2 of 16**, both signed by `develop` before the swap | **0 of 7** | 8% | none |
| 9 (Gloas) | `v0.9.0` | 100% | 7 of 7 | 34% | 16 of 16 |
| 10 to 11 (Gloas) | `develop` | 100% | 18 of 18 | 97% to 100% | 50 of 50 (epochs 10 to 13) |

- The duties come from the beacon node (`scripts/validator_perf.py`). The PTC votes come from the metrics of rvc. I did not save the PTC metrics of epochs 6 and 7.
- The low rates of sync messages with `v0.9.0` fit the defect #1107. `develop` has the fix.
- No validator was slashed.

### Before the activation

`v0.9.0` was healthy 2 seconds after its start, and it continued the duties. `v0.7.0` also started, and its attestations were included. Lighthouse refused each of its 11 blocks:

```
Failed to propose block slot=97 epoch=3 error=beacon error: Beacon node returned error: 400 - {"code":400,"message":"BAD_REQUEST: invalid SSZ: OffsetOutOfBounds(678694578)","stacktraces":[]}
```

### After the activation

`v0.7.0` stopped in the first second with this message:

```
Error: unsupported consensus fork version 0x80000000; upgrade rvc
```

**The exit code was 1, not 13.** In `v0.7.0`, only a locked keystore gives a named exit code, so a script must not wait for 13. `v0.9.0` knows the Gloas version, so it starts and does not give this error.

### `--allow-unsupported-fork`

With this flag, `v0.7.0` started on the Gloas chain and was healthy. But its duties failed:

- Lighthouse refused all 14 attestations and the sync messages with `InvalidSignature`, because `v0.7.0` signs with the domain of the old fork.
- It proposed no block: `Gloas block production requires POST v4/validator/blocks`.
- The 14 attestations are in the slashing database. The validators could not attest again in that epoch.

## Slashing database

| Check | Result |
|---|---|
| Schema | Version 3 in each backup. No binary changed a table |
| Integrity check | `ok` in each backup |
| `v0.7.0` opened the database and refused the fork | 129 attestations and 72 blocks, before and after |
| Each other swap | No record was lost or changed |
| Two signatures for one target epoch or one slot | None |

**No duty was signed twice.** At the swap to `v0.7.0` in epoch 8, `develop` had already signed the attestations of two validators. `v0.7.0` tried to sign them again, and the database refused:

```
attestation slashable: double vote: already signed attestation for target epoch 8
```

## Limits

- Not tested: `v0.8.0`, Hoodi, other beacon nodes, remote signers, Docker images and doppelganger detection.
- Each old release ran for one epoch before and one epoch after the activation.
- Lighthouse `v8.4.0-rc.1` is a release candidate.
