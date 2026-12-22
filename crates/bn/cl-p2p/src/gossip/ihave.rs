//! Drops an IHAVE with an id that is not an Altair message-id, before gossipsub reads it.
//!
//! gossipsub copies each id that it requests into its map of IWANT promises and into the IWANT, and
//! does not check the length. A peer chooses the ids, so without this one id could take
//! [`MAX_CONTROL_MESSAGE_SIZE`](super::config::MAX_CONTROL_MESSAGE_SIZE) bytes of that map for 3.7 s.
//! An honest peer sends only ids of [`MESSAGE_ID_LEN`] bytes, so the whole IHAVE goes, not one id.

use libp2p::gossipsub;
use libp2p::swarm::{ConnectionHandler, NetworkBehaviour};
use p2p_wire::gossip::message_id::MESSAGE_ID_LEN;
use std::hash::{Hash as _, Hasher};

/// What the connection handler of gossipsub gives the behaviour. gossipsub does not export its name.
pub(super) type FromHandler =
    <<gossipsub::Behaviour as NetworkBehaviour>::ConnectionHandler as ConnectionHandler>::ToBehaviour;

/// Removes each IHAVE of `event` that has an id of another length than [`MESSAGE_ID_LEN`]. Returns
/// how many it removed. Every other control message stays.
pub(super) fn drop_foreign(event: &mut FromHandler) -> usize {
    let FromHandler::Message { rpc, .. } = event else {
        return 0;
    };
    let before = rpc.control_msgs.len();
    rpc.control_msgs.retain(|action| {
        let mut ids = IhaveIds::default();
        action.hash(&mut ids);
        !ids.foreign
    });
    before - rpc.control_msgs.len()
}

/// The discriminant of `ControlAction::IHave`, the first variant.
const IHAVE: isize = 0;

/// Reads the lengths of the ids of an IHAVE through the derived `Hash` of gossipsub's
/// `ControlAction`, because its fields are private. The derive gives the discriminant, the bytes of
/// the topic, then the bytes of each id. The IHAVE tests of `gossip::tests` fail if a new pin changes
/// that.
#[derive(Default)]
struct IhaveIds {
    ihave: bool,
    topic_read: bool,
    foreign: bool,
}

impl Hasher for IhaveIds {
    fn write(&mut self, bytes: &[u8]) {
        if self.topic_read {
            self.foreign |= self.ihave && bytes.len() != MESSAGE_ID_LEN;
        }
        self.topic_read = true;
    }

    fn write_isize(&mut self, discriminant: isize) {
        self.ihave = discriminant == IHAVE;
    }

    /// The length of a list, and of an id before its bytes.
    fn write_usize(&mut self, _: usize) {}

    /// The end of a string.
    fn write_u8(&mut self, _: u8) {}

    fn finish(&self) -> u64 {
        0
    }
}
