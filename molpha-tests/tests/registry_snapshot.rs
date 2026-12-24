//! Registry snapshot mechanics: strict version succession, `copy_from_previous` /
//! `remove_nodes` isolation, grace expiry via `is_active`, stable slots (a removal leaves a hole
//! that the next registration takes), the signing keys a snapshot carries, and what the verifier
//! sees of it.
//!
//! Pure unit tests — no VM.

use bytemuck::Zeroable;
use molpha::state::{Registry, NODE_SLOTS};

type Key = ([u8; 32], [u8; 32]);

fn key(seed: u8) -> Key {
    ([seed; 32], [seed.wrapping_add(0x80); 32])
}

/// A member id no snapshot here holds.
const STRANGER: u32 = 9_999;

/// A snapshot whose nodes are `ids`, each with a distinct key.
fn snapshot(ids: &[u32]) -> Registry {
    let mut registry = Registry::zeroed();
    for (i, id) in ids.iter().enumerate() {
        registry.insert_node(*id, key(i as u8 + 1)).unwrap();
    }
    registry
}

/// The next version: a copy of `current`.
fn successor(current: &mut Registry) -> Registry {
    let mut next = Registry::zeroed();
    next.copy_from_previous(current, 1, 1, 0);
    next
}

/// `count` member ids. They start at 1: member 0 is the Molpha signer.
fn nodes(count: usize) -> Vec<u32> {
    (1..=count as u32).collect()
}

#[test]
fn snapshot_copy_and_remove_do_not_mutate_source() {
    let members = nodes(3);
    let mut source = snapshot(&members);
    source.version = 7;
    source.redundancy_buffer = 2;
    source.bump = 1;

    let mut next = Registry::zeroed();
    next.copy_from_previous(&mut source, 8, 3, 2);
    next.remove_nodes(&[members[1]]);

    assert_eq!(source.node_count, 3);
    assert_eq!(source.nodes[1].member_id(), members[1]);
    assert_eq!(source.grace_active_until, 8);
    assert_eq!(next.version, 8);
    assert_eq!(next.active_from, 3);
    assert_eq!(next.grace_active_until, 0);
    assert_eq!(next.redundancy_buffer, 2);
    assert_eq!(next.bump, 2);
    // The removed member's slot is a hole; the last member did not move into it.
    assert_eq!(next.node_count, 3);
    assert!(next.nodes[1].is_vacant());
    assert_eq!(next.nodes[1].xy(), ([0; 32], [0; 32]));
    assert_eq!(next.nodes[0].member_id(), members[0]);
    assert_eq!(next.nodes[2].member_id(), members[2]);
}

#[test]
fn removing_the_last_member_trims_the_slot_count() {
    let members = nodes(3);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);
    next.remove_nodes(&[members[2]]);
    assert_eq!(next.node_count, 2);
    assert!(next.nodes[2].is_vacant(), "the freed slot is cleared");
}

#[test]
fn trailing_holes_are_trimmed_back_to_the_last_live_member() {
    let members = nodes(5);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);

    // A hole in the middle stays; once the tail is removed the table ends on a live member.
    next.remove_nodes(&[members[3]]);
    assert_eq!(next.node_count, 5);
    next.remove_nodes(&[members[4]]);
    assert_eq!(next.node_count, 3);
    assert_eq!(next.nodes[2].member_id(), members[2]);

    next.remove_nodes(&[members[1]]);
    next.remove_nodes(&[members[2]]);
    assert_eq!(next.node_count, 1);
    next.remove_nodes(&[members[0]]);
    assert_eq!(next.node_count, 0);
}

#[test]
fn remove_batch_leaves_every_other_member_in_its_slot() {
    let members = nodes(4);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);

    next.remove_nodes(&[members[0], members[3]]);
    // Slot 3 was the last, so the count trims; slot 0 is a hole, slots 1 and 2 did not move.
    assert_eq!(next.node_count, 3);
    assert!(next.nodes[0].is_vacant());
    assert_eq!(next.nodes[1].member_id(), members[1]);
    assert_eq!(next.nodes[2].member_id(), members[2]);
    assert_eq!(next.nodes[1].xy(), key(2));
    assert_eq!(next.nodes[2].xy(), key(3));
    assert_eq!(current.node_count, 4);
}

#[test]
fn remove_batch_skips_absent_victim() {
    let mut current = snapshot(&nodes(1));
    let mut next = successor(&mut current);

    next.remove_nodes(&[STRANGER]);
    assert_eq!(next.node_count, 1);
}

/// A hole's record reads as member id 0, which is the Molpha signer's.
#[test]
fn member_zero_never_matches_a_hole() {
    let members = nodes(3);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);
    next.remove_nodes(&[members[1]]);
    assert_eq!(next.nodes[1].member_id(), 0);

    next.remove_nodes(&[0]);
    assert!(next.replace_key(0, key(9)).is_err());
    assert!(next.replace_key(members[1], key(9)).is_err());
    assert_eq!(next.node_count, 3);
    assert!(next.nodes[1].is_vacant());
    // So a node with that id would still be let in, once.
    assert_eq!(next.insert_node(0, key(9)).unwrap(), 1);
}

#[test]
fn a_registration_takes_the_lowest_hole_and_keeps_the_other_slots() {
    let members = nodes(6);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);
    next.remove_nodes(&[members[4], members[1]]);
    assert_eq!(next.node_count, 6);

    let first = 101;
    assert_eq!(next.insert_node(first, key(0x51)).unwrap(), 1);
    let second = 102;
    assert_eq!(next.insert_node(second, key(0x52)).unwrap(), 4);
    // No hole is left, so the next one goes past the last slot.
    let third = 103;
    assert_eq!(next.insert_node(third, key(0x53)).unwrap(), 6);
    assert_eq!(next.node_count, 7);

    assert_eq!(next.nodes[1].member_id(), first);
    assert_eq!(next.nodes[4].member_id(), second);
    assert_eq!(next.nodes[4].xy(), key(0x52));
    for i in [0usize, 2, 3, 5] {
        assert_eq!(next.nodes[i].member_id(), members[i], "slot {i} moved");
        assert_eq!(next.nodes[i].xy(), key(i as u8 + 1), "slot {i} changed key");
    }
}

#[test]
fn a_registry_holds_at_most_64_nodes_and_refills_a_hole() {
    let all = nodes(NODE_SLOTS);
    let mut snapshot = snapshot(&all);
    assert!(snapshot.insert_node(STRANGER, key(0xee)).is_err());

    snapshot.remove_nodes(&[all[40]]);
    assert_eq!(usize::from(snapshot.node_count), NODE_SLOTS);
    let newcomer = 1_000;
    let slot = snapshot.insert_node(newcomer, key(0xee));
    assert_eq!(slot.unwrap(), 40);
    assert_eq!(snapshot.nodes[40].member_id(), newcomer);
    assert_eq!(snapshot.nodes[41].member_id(), all[41]);
    assert!(snapshot.insert_node(STRANGER, key(0xef)).is_err());
}

#[test]
fn registry_is_active_until_grace_expires() {
    let registry = Registry::zeroed();
    assert!(registry.is_active(0));
    assert!(registry.is_active(i64::MAX));

    let mut expired = Registry::zeroed();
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
    let snapshot = snapshot(&members);
    for (i, node) in members.iter().enumerate() {
        assert_eq!(snapshot.nodes[i].member_id(), *node);
        assert_eq!(snapshot.nodes[i].xy(), key(i as u8 + 1));
    }
}

#[test]
fn removal_does_not_move_a_members_key() {
    let members = nodes(3);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);
    next.remove_nodes(&[members[0]]);

    // Nobody fills the hole: every remaining member keeps its own slot and key.
    assert!(next.nodes[0].is_vacant());
    assert_eq!(next.nodes[1].member_id(), members[1]);
    assert_eq!(next.nodes[1].xy(), key(2));
    assert_eq!(next.nodes[2].member_id(), members[2]);
    assert_eq!(next.nodes[2].xy(), key(3));
}

#[test]
fn replace_key_changes_one_member_and_keeps_its_index() {
    let members = nodes(3);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);

    next.replace_key(members[1], key(0x40)).unwrap();

    assert_eq!(next.node_count, 3);
    assert_eq!(next.nodes[1].member_id(), members[1]);
    assert_eq!(next.nodes[1].xy(), key(0x40));
    // Neighbours are untouched, and the version it was copied from still names the old key.
    assert_eq!(next.nodes[0].xy(), key(1));
    assert_eq!(next.nodes[2].xy(), key(3));
    assert_eq!(current.nodes[1].xy(), key(2));
}

#[test]
fn replace_key_rejects_a_node_that_is_not_a_member() {
    let mut snapshot = snapshot(&nodes(1));
    assert!(snapshot.replace_key(STRANGER, key(0x40)).is_err());
}

#[test]
fn a_node_cannot_appear_twice() {
    let members = nodes(1);
    let mut current = snapshot(&members);
    let mut next = successor(&mut current);
    assert!(next.insert_node(members[0], key(9)).is_err());
}

#[test]
fn only_the_slots_in_use_are_read() {
    let members = nodes(4);
    let mut registry = snapshot(&members);
    registry.version = 5;
    registry.redundancy_buffer = 2;
    registry.remove_nodes(&[members[1]]);

    assert_eq!(registry.slots().len(), 4);
    assert_eq!(registry.node(2).unwrap().member_id(), members[2]);
    assert_eq!(registry.slot_of(members[2]), Some(2));
    assert!(registry.node(1).is_err(), "a hole is not a node");
    assert!(registry.node(4).is_err(), "nor is a slot past the last one");
    assert!(registry.node(NODE_SLOTS).is_err());
    assert_eq!(registry.slot_of(members[1]), None);
    assert_eq!(registry.slot_of(0), None);
    assert_eq!(registry.slot_of(STRANGER), None);

    // The verifier sees the same table in place, the hole too, so a signer bit on it is refused and
    // selection skips it.
    let view = registry.view();
    assert_eq!((view.version, view.node_count), (5, 4));
    assert_eq!(view.redundancy_buffer, 2);
    assert_eq!(view.nodes.len(), 4);
    assert_eq!(view.nodes[2].id, members[2].to_le_bytes());
    assert_eq!(view.nodes[2].xy(), key(3));
    assert_eq!(view.live_count(), 3);
    assert_eq!(view.live_slots().as_slice(), &[0, 2, 3]);
}
