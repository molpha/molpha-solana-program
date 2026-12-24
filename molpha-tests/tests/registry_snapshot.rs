//! Registry snapshot mechanics: strict version succession, `copy_from_previous` /
//! `remove_nodes` isolation, grace expiry via `is_active`, stable slots (a removal leaves a hole
//! that the next registration takes), the signing keys a snapshot carries, and how a snapshot is
//! read from and written to its account.
//!
//! Pure unit tests — no VM.

use anchor_lang::prelude::{AccountInfo, Pubkey};
use anchor_lang::{Discriminator, Result};
use molpha::state::{Registry, RegistryMut, RegistryNode, RegistryRef, NODE_SLOTS};

type Key = ([u8; 32], [u8; 32]);

fn key(seed: u8) -> Key {
    ([seed; 32], [seed.wrapping_add(0x80); 32])
}

/// A member id no snapshot here holds.
const STRANGER: u32 = 9_999;

/// Owned state behind a registry `AccountInfo`. The data is backed by `u64`s so the header's
/// alignment is guaranteed, as it is for account data in the VM.
struct Snapshot {
    key: Pubkey,
    owner: Pubkey,
    lamports: u64,
    words: Vec<u64>,
    len: usize,
}

impl Snapshot {
    /// An allocated, never-written account of `len` bytes.
    fn allocated(len: usize) -> Self {
        Self {
            key: Pubkey::new_unique(),
            owner: molpha::ID,
            lamports: 1,
            words: vec![0u64; len.div_ceil(8)],
            len,
        }
    }

    /// An initialised snapshot without nodes, in an account with room for `room` of them.
    fn with_room(room: usize) -> Self {
        let mut snapshot = Self::allocated(Registry::space(room));
        RegistryMut::load_init(&snapshot.info()).unwrap();
        snapshot
    }

    /// A snapshot whose nodes are `ids`, each with a distinct key, and no room to spare.
    fn of(ids: &[u32]) -> Self {
        let mut snapshot = Self::with_room(ids.len());
        for (i, id) in ids.iter().enumerate() {
            snapshot.insert_node(*id, key(i as u8 + 1)).unwrap();
        }
        snapshot
    }

    fn info(&mut self) -> AccountInfo<'_> {
        let bytes: &mut [u8] = bytemuck::cast_slice_mut(&mut self.words);
        AccountInfo::new(
            &self.key,
            false,
            true,
            &mut self.lamports,
            &mut bytes[..self.len],
            &self.owner,
            false,
        )
    }

    fn bytes(&self) -> &[u8] {
        &bytemuck::cast_slice(&self.words)[..self.len]
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut bytemuck::cast_slice_mut(&mut self.words)[..self.len]
    }

    fn header(&self) -> &Registry {
        bytemuck::from_bytes(&self.bytes()[8..Registry::HEADER_SPACE])
    }

    fn header_mut(&mut self) -> &mut Registry {
        bytemuck::from_bytes_mut(&mut self.bytes_mut()[8..Registry::HEADER_SPACE])
    }

    /// Every record the account has room for, the ones past the node slots included.
    fn table(&self) -> &[RegistryNode] {
        bytemuck::cast_slice(&self.bytes()[Registry::HEADER_SPACE..])
    }

    fn record(&self, slot: usize) -> RegistryNode {
        self.table()[..usize::from(self.header().node_count)][slot]
    }

    fn node(&self, slot: usize) -> u32 {
        self.record(slot).member_id()
    }

    fn key(&self, slot: usize) -> Key {
        self.record(slot).xy()
    }

    /// Run `edit` on the account as the program borrows it.
    fn edit<R>(&mut self, edit: impl FnOnce(&mut RegistryMut<'_>) -> R) -> R {
        let info = self.info();
        let mut registry = RegistryMut::load(&info).unwrap();
        edit(&mut registry)
    }

    fn insert_node(&mut self, member_id: u32, key: Key) -> Result<u8> {
        self.edit(|registry| registry.insert_node(member_id, key))
    }

    fn replace_key(&mut self, member_id: u32, key: Key) -> Result<()> {
        self.edit(|registry| registry.replace_key(member_id, key))
    }

    fn remove_nodes(&mut self, member_ids: &[u32]) {
        self.edit(|registry| registry.remove_nodes(member_ids))
    }

    fn copy_from_previous(
        &mut self,
        previous: &mut Snapshot,
        grace_active_until: i64,
        active_from: i64,
        bump: u8,
    ) -> Result<()> {
        self.edit(|next| {
            previous.edit(|previous| {
                next.copy_from_previous(previous, grace_active_until, active_from, bump)
            })
        })
    }

    /// The next version: a copy of this one with room for `room` nodes.
    fn successor(&mut self, room: usize) -> Snapshot {
        let mut next = Snapshot::with_room(room);
        next.copy_from_previous(self, 1, 1, 0).unwrap();
        next
    }
}

/// `count` member ids. They start at 1: member 0 is the Molpha signer.
fn nodes(count: usize) -> Vec<u32> {
    (1..=count as u32).collect()
}

#[test]
fn snapshot_copy_and_remove_do_not_mutate_source() {
    let members = nodes(3);
    let mut source = Snapshot::of(&members);
    source.header_mut().version = 7;
    source.edit(|registry| registry.set_redundancy_buffer(2));
    source.header_mut().bump = 1;

    let mut next = Snapshot::with_room(3);
    next.copy_from_previous(&mut source, 8, 3, 2).unwrap();
    next.remove_nodes(&[members[1]]);

    assert_eq!(source.header().node_count, 3);
    assert_eq!(source.node(1), members[1]);
    assert_eq!(source.header().grace_active_until, 8);
    assert_eq!(next.header().version, 8);
    assert_eq!(next.header().active_from, 3);
    assert_eq!(next.header().grace_active_until, 0);
    assert_eq!(next.header().redundancy_buffer, 2);
    assert_eq!(next.header().bump, 2);
    // The removed member's slot is a hole; the last member did not move into it.
    assert_eq!(next.header().node_count, 3);
    assert!(next.table()[1].is_vacant());
    assert_eq!(next.table()[1].xy(), ([0; 32], [0; 32]));
    assert_eq!(next.node(0), members[0]);
    assert_eq!(next.node(2), members[2]);
}

#[test]
fn removing_the_last_member_trims_the_slot_count() {
    let members = nodes(3);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(3);
    next.remove_nodes(&[members[2]]);
    assert_eq!(next.header().node_count, 2);
    assert!(next.table()[2].is_vacant(), "the freed slot is cleared");
}

#[test]
fn trailing_holes_are_trimmed_back_to_the_last_live_member() {
    let members = nodes(5);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(5);

    // A hole in the middle stays; once the tail is removed the table ends on a live member.
    next.remove_nodes(&[members[3]]);
    assert_eq!(next.header().node_count, 5);
    next.remove_nodes(&[members[4]]);
    assert_eq!(next.header().node_count, 3);
    assert_eq!(next.node(2), members[2]);

    next.remove_nodes(&[members[1]]);
    next.remove_nodes(&[members[2]]);
    assert_eq!(next.header().node_count, 1);
    next.remove_nodes(&[members[0]]);
    assert_eq!(next.header().node_count, 0);
}

#[test]
fn remove_batch_leaves_every_other_member_in_its_slot() {
    let members = nodes(4);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(4);

    next.remove_nodes(&[members[0], members[3]]);
    // Slot 3 was the last, so the count trims; slot 0 is a hole, slots 1 and 2 did not move.
    assert_eq!(next.header().node_count, 3);
    assert!(next.table()[0].is_vacant());
    assert_eq!(next.node(1), members[1]);
    assert_eq!(next.node(2), members[2]);
    assert_eq!(next.key(1), key(2));
    assert_eq!(next.key(2), key(3));
    assert_eq!(current.header().node_count, 4);
}

#[test]
fn remove_batch_skips_absent_victim() {
    let mut current = Snapshot::of(&nodes(1));
    let mut next = current.successor(1);

    next.remove_nodes(&[STRANGER]);
    assert_eq!(next.header().node_count, 1);
}

/// A hole's record reads as member id 0, which is the Molpha signer's.
#[test]
fn member_zero_never_matches_a_hole() {
    let members = nodes(3);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(3);
    next.remove_nodes(&[members[1]]);
    assert_eq!(next.node(1), 0);

    next.remove_nodes(&[0]);
    assert!(next.replace_key(0, key(9)).is_err());
    assert!(next.replace_key(members[1], key(9)).is_err());
    assert_eq!(next.header().node_count, 3);
    assert!(next.table()[1].is_vacant());
    // So a node with that id would still be let in, once.
    assert_eq!(next.insert_node(0, key(9)).unwrap(), 1);
}

#[test]
fn a_registration_takes_the_lowest_hole_and_keeps_the_other_slots() {
    let members = nodes(6);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(6);
    next.remove_nodes(&[members[4], members[1]]);
    assert_eq!(next.header().node_count, 6);

    let first = 101;
    assert_eq!(next.insert_node(first, key(0x51)).unwrap(), 1);
    let second = 102;
    assert_eq!(next.insert_node(second, key(0x52)).unwrap(), 4);
    // No hole is left, so the next one goes past the last slot.
    let third = 103;
    let mut roomy = Snapshot::with_room(7);
    roomy.copy_from_previous(&mut next, 1, 1, 0).unwrap();
    assert_eq!(roomy.insert_node(third, key(0x53)).unwrap(), 6);
    assert_eq!(roomy.header().node_count, 7);

    assert_eq!(next.node(1), first);
    assert_eq!(next.node(4), second);
    assert_eq!(next.key(4), key(0x52));
    for i in [0usize, 2, 3, 5] {
        assert_eq!(next.node(i), members[i], "slot {i} moved");
        assert_eq!(next.key(i), key(i as u8 + 1), "slot {i} changed key");
    }
}

#[test]
fn a_registry_holds_at_most_64_nodes_and_refills_a_hole() {
    // More room than a node bitmap can address.
    let mut snapshot = Snapshot::with_room(NODE_SLOTS + 8);
    let all = nodes(NODE_SLOTS);
    for (i, node) in all.iter().enumerate() {
        snapshot.insert_node(*node, key(i as u8 + 1)).unwrap();
    }
    assert!(snapshot.insert_node(STRANGER, key(0xee)).is_err());

    snapshot.remove_nodes(&[all[40]]);
    assert_eq!(usize::from(snapshot.header().node_count), NODE_SLOTS);
    let newcomer = 1_000;
    let slot = snapshot.insert_node(newcomer, key(0xee));
    assert_eq!(slot.unwrap(), 40);
    assert_eq!(snapshot.node(40), newcomer);
    assert_eq!(snapshot.node(41), all[41]);
    assert!(snapshot.insert_node(STRANGER, key(0xef)).is_err());
}

#[test]
fn registry_is_active_until_grace_expires() {
    let registry = *Snapshot::with_room(0).header();
    assert!(registry.is_active(0));
    assert!(registry.is_active(i64::MAX));

    let mut expired = *Snapshot::with_room(0).header();
    expired.grace_active_until = 100;
    assert!(expired.is_active(99));
    assert!(!expired.is_active(100));
    assert!(!expired.is_active(101));

    expired.active_from = 20;
    assert!(!expired.is_active(19));
    assert!(expired.is_active(20));
}

#[test]
fn members_carry_their_keys() {
    let members = nodes(3);
    let snapshot = Snapshot::of(&members);
    for (i, node) in members.iter().enumerate() {
        assert_eq!(snapshot.node(i), *node);
        assert_eq!(snapshot.key(i), key(i as u8 + 1));
    }
}

#[test]
fn removal_does_not_move_a_members_key() {
    let members = nodes(3);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(3);
    next.remove_nodes(&[members[0]]);

    // Nobody fills the hole: every remaining member keeps its own slot and key.
    assert!(next.table()[0].is_vacant());
    assert_eq!(next.node(1), members[1]);
    assert_eq!(next.key(1), key(2));
    assert_eq!(next.node(2), members[2]);
    assert_eq!(next.key(2), key(3));
}

#[test]
fn replace_key_changes_one_member_and_keeps_its_index() {
    let members = nodes(3);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(3);

    next.replace_key(members[1], key(0x40)).unwrap();

    assert_eq!(next.header().node_count, 3);
    assert_eq!(next.node(1), members[1]);
    assert_eq!(next.key(1), key(0x40));
    // Neighbours are untouched, and the version it was copied from still names the old key.
    assert_eq!(next.key(0), key(1));
    assert_eq!(next.key(2), key(3));
    assert_eq!(current.key(1), key(2));
}

#[test]
fn replace_key_rejects_a_node_that_is_not_a_member() {
    let mut snapshot = Snapshot::of(&nodes(1));
    assert!(snapshot.replace_key(STRANGER, key(0x40)).is_err());
}

#[test]
fn a_node_cannot_appear_twice() {
    let members = nodes(1);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(2);
    assert!(next.insert_node(members[0], key(9)).is_err());
}

#[test]
fn appending_needs_room_in_the_table() {
    let members = nodes(2);
    let mut current = Snapshot::of(&members);

    // A successor sized for one more member takes it; one sized for the same count does not.
    let mut roomy = current.successor(3);
    roomy.insert_node(STRANGER, key(7)).unwrap();
    assert_eq!(roomy.header().node_count, 3);

    let mut tight = current.successor(2);
    assert!(tight.insert_node(STRANGER, key(7)).is_err());
}

#[test]
fn copying_needs_room_for_every_member() {
    let mut current = Snapshot::of(&nodes(3));
    let mut small = Snapshot::with_room(2);
    assert!(small.copy_from_previous(&mut current, 1, 1, 0).is_err());
    // The refused copy did not put an end to the version it was taken from.
    assert_eq!(current.header().grace_active_until, 0);
}

// ---------------------------------------------------------------------------
// reading and writing a snapshot through its account
// ---------------------------------------------------------------------------

#[test]
fn a_snapshot_written_to_an_account_reads_back_with_its_members() {
    let members = nodes(3);
    let mut account = Snapshot::of(&members);
    account.header_mut().version = 5;
    account.edit(|registry| registry.set_redundancy_buffer(2));
    assert_eq!(account.bytes()[..8], *Registry::DISCRIMINATOR);

    let info = account.info();
    let registry = RegistryRef::load(&info).unwrap();
    assert_eq!(registry.version, 5);
    assert_eq!(registry.node_count, 3);
    assert_eq!(registry.nodes().len(), 3);
    for (i, node) in members.iter().enumerate() {
        assert_eq!(registry.node(i).unwrap().member_id(), *node);
        assert_eq!(registry.node(i).unwrap().xy(), key(i as u8 + 1));
        assert_eq!(registry.slot_of(*node), Some(i));
    }
    assert!(registry.node(3).is_err(), "only nodes are readable");
    assert_eq!(registry.slot_of(STRANGER), None);

    // The verifier sees the same table in place.
    let view = registry.view();
    assert_eq!(view.version, 5);
    assert_eq!(view.node_count, 3);
    assert_eq!(view.redundancy_buffer, 2);
    assert_eq!(view.nodes.len(), 3);
    assert_eq!(view.nodes[2].id, members[2].to_le_bytes());
    assert_eq!(view.nodes[2].xy(), key(3));
    assert_eq!(view.live_count(), 3);
}

#[test]
fn a_hole_in_an_account_is_not_a_readable_member() {
    let members = nodes(4);
    let mut account = Snapshot::of(&members);
    account.remove_nodes(&[members[1]]);

    let info = account.info();
    let registry = RegistryRef::load(&info).unwrap();
    assert_eq!(registry.node_count, 4);
    assert_eq!(registry.nodes().len(), 4);
    assert!(registry.node(1).is_err(), "a hole is not a node");
    assert_eq!(registry.node(2).unwrap().member_id(), members[2]);
    assert_eq!(registry.slot_of(members[1]), None);
    assert_eq!(registry.slot_of(0), None);
    assert_eq!(registry.live_count(), 3);

    // The verifier sees the hole too, so a signer bit on it is refused and selection skips it.
    let view = registry.view();
    assert_eq!(view.node_count, 4);
    assert_eq!(view.live_slots().as_slice(), &[0, 2, 3]);
}

#[test]
fn an_account_is_initialised_as_a_registry_only_once() {
    let mut account = Snapshot::allocated(Registry::space(2));
    {
        let info = account.info();
        RegistryMut::load_init(&info).unwrap();
    }
    let info = account.info();
    assert!(RegistryMut::load_init(&info).is_err());
    assert!(RegistryMut::load(&info).is_ok());
}

#[test]
fn an_unwritten_account_is_not_a_registry() {
    let mut account = Snapshot::allocated(Registry::space(2));
    let info = account.info();
    assert!(RegistryRef::load(&info).is_err());
    assert!(RegistryMut::load(&info).is_err());
}

#[test]
fn a_registry_must_be_owned_by_the_program() {
    let mut account = Snapshot::of(&nodes(1));
    account.owner = Pubkey::new_unique();
    let info = account.info();
    assert!(RegistryRef::load(&info).is_err());
    assert!(RegistryMut::load(&info).is_err());
    assert!(RegistryMut::load_init(&info).is_err());
}

#[test]
fn a_registry_account_is_a_header_and_whole_member_records() {
    // Too short for a header, and a table that ends mid-record.
    for len in [
        0,
        8,
        Registry::HEADER_SPACE - 1,
        Registry::space(1) - 1,
        Registry::space(1) + 1,
    ] {
        let mut account = Snapshot::allocated(len);
        let info = account.info();
        assert!(RegistryMut::load_init(&info).is_err(), "length {len}");
    }

    // A header that claims more nodes than the account holds.
    let mut account = Snapshot::of(&nodes(2));
    account.bytes_mut()[8 + 20] = 3;
    let info = account.info();
    assert!(RegistryRef::load(&info).is_err());
}
