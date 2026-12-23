//! Registry snapshot mechanics: strict version succession, `copy_from_previous` /
//! `remove_node(s)` isolation, grace expiry via `is_active`, stable slots (a removal leaves a hole
//! that the next registration takes), the signing keys a snapshot carries, and how a snapshot is
//! read from and written to its account.
//!
//! Pure unit tests — no VM.

use anchor_lang::prelude::{AccountInfo, Pubkey};
use anchor_lang::Discriminator;
use molpha::state::{
    Registry, RegistryBuilder, RegistryMember, RegistryMut, RegistryRef, MAX_PROVIDER_SLOTS,
    MAX_REGISTRY_NODES, NODE_SLOTS,
};

type Key = ([u8; 32], [u8; 32]);

fn key(seed: u8) -> Key {
    ([seed; 32], [seed.wrapping_add(0x80); 32])
}

const NO_MEMBER: RegistryMember = RegistryMember {
    node: [0; 32],
    x: [0; 32],
    y: [0; 32],
};

/// A snapshot held in memory: a header, and a member table with room for `members.len()`.
struct Snapshot {
    header: Registry,
    members: Vec<RegistryMember>,
}

impl Snapshot {
    fn with_room(room: usize) -> Self {
        Self {
            header: Registry {
                grace_active_until: 0,
                active_from: 0,
                version: 0,
                node_count: 0,
                provider_count: 0,
                redundancy_buffer: 0,
                bump: 0,
                root: [0; 32],
                min_signatures: 0,
                _padding: [0; 7],
            },
            members: vec![NO_MEMBER; room],
        }
    }

    /// A snapshot whose members are `nodes`, each with a distinct key, and no room to spare.
    fn of(nodes: &[Pubkey]) -> Self {
        let mut snapshot = Self::with_room(nodes.len());
        for (i, node) in nodes.iter().enumerate() {
            snapshot
                .builder()
                .insert_node(*node, key(i as u8 + 1))
                .unwrap();
        }
        snapshot
    }

    fn builder(&mut self) -> RegistryBuilder<'_> {
        RegistryBuilder {
            header: &mut self.header,
            members: &mut self.members,
        }
    }

    fn populated(&self) -> &[RegistryMember] {
        &self.members[..self.header.records()]
    }

    /// The record signing at `bit`: node slot `bit`, or provider slot `bit - 64` in the provider
    /// table after the nodes.
    fn record(&self, bit: usize) -> RegistryMember {
        let index = if bit < NODE_SLOTS {
            assert!(
                bit < usize::from(self.header.node_count),
                "no node slot {bit}"
            );
            bit
        } else {
            let slot = bit - NODE_SLOTS;
            assert!(
                slot < usize::from(self.header.provider_count),
                "no provider slot {slot}"
            );
            usize::from(self.header.node_count) + slot
        };
        self.populated()[index]
    }

    fn node(&self, bit: usize) -> Pubkey {
        Pubkey::new_from_array(self.record(bit).node)
    }

    fn key(&self, bit: usize) -> Key {
        self.record(bit).xy()
    }

    /// The next version: a copy of this one with room for `room` members.
    fn successor(&mut self, room: usize) -> Snapshot {
        let mut next = Snapshot::with_room(room);
        let count = self.header.records();
        next.builder()
            .copy_from_previous(&mut self.header, &self.members[..count], 1, 1, 0)
            .unwrap();
        next
    }
}

fn nodes(count: usize) -> Vec<Pubkey> {
    (0..count).map(|_| Pubkey::new_unique()).collect()
}

#[test]
fn snapshot_copy_and_remove_do_not_mutate_source() {
    let members = nodes(3);
    let mut source = Snapshot::of(&members);
    source.header.version = 7;
    source.header.redundancy_buffer = 2;
    source.header.bump = 1;

    let mut next = Snapshot::with_room(3);
    next.builder()
        .copy_from_previous(&mut source.header, &source.members, 8, 3, 2)
        .unwrap();
    next.builder().remove_member(members[1]).unwrap();

    assert_eq!(source.header.node_count, 3);
    assert_eq!(source.node(1), members[1]);
    assert_eq!(source.header.grace_active_until, 8);
    assert_eq!(next.header.version, 8);
    assert_eq!(next.header.active_from, 3);
    assert_eq!(next.header.grace_active_until, 0);
    assert_eq!(next.header.redundancy_buffer, 2);
    assert_eq!(next.header.bump, 2);
    // The removed member's slot is a hole; the last member did not move into it.
    assert_eq!(next.header.node_count, 3);
    assert!(next.members[1].is_vacant());
    assert_eq!(next.members[1].xy(), ([0; 32], [0; 32]));
    assert_eq!(next.node(0), members[0]);
    assert_eq!(next.node(2), members[2]);
}

#[test]
fn removing_the_last_member_trims_the_slot_count() {
    let members = nodes(3);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(3);
    next.builder().remove_member(members[2]).unwrap();
    assert_eq!(next.header.node_count, 2);
    assert!(next.members[2].is_vacant(), "the freed slot is cleared");
}

#[test]
fn trailing_holes_are_trimmed_back_to_the_last_live_member() {
    let members = nodes(5);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(5);

    // A hole in the middle stays; once the tail is removed the table ends on a live member.
    next.builder().remove_member(members[3]).unwrap();
    assert_eq!(next.header.node_count, 5);
    next.builder().remove_member(members[4]).unwrap();
    assert_eq!(next.header.node_count, 3);
    assert_eq!(next.node(2), members[2]);

    next.builder().remove_member(members[1]).unwrap();
    next.builder().remove_member(members[2]).unwrap();
    assert_eq!(next.header.node_count, 1);
    next.builder().remove_member(members[0]).unwrap();
    assert_eq!(next.header.node_count, 0);
}

#[test]
fn remove_batch_leaves_every_other_member_in_its_slot() {
    let members = nodes(4);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(4);

    next.builder()
        .remove_nodes(&[members[0], members[3]])
        .unwrap();
    // Slot 3 was the last, so the count trims; slot 0 is a hole, slots 1 and 2 did not move.
    assert_eq!(next.header.node_count, 3);
    assert!(next.members[0].is_vacant());
    assert_eq!(next.node(1), members[1]);
    assert_eq!(next.node(2), members[2]);
    assert_eq!(next.key(1), key(2));
    assert_eq!(next.key(2), key(3));
    assert_eq!(current.header.node_count, 4);
}

#[test]
fn remove_batch_skips_absent_victim() {
    let mut current = Snapshot::of(&nodes(1));
    let mut next = current.successor(1);

    next.builder()
        .remove_nodes(&[Pubkey::new_unique()])
        .unwrap();
    assert_eq!(next.header.node_count, 1);
}

#[test]
fn the_default_pubkey_never_matches_a_hole() {
    let members = nodes(3);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(3);
    next.builder().remove_member(members[1]).unwrap();

    assert!(next.builder().remove_member(Pubkey::default()).is_err());
    assert!(!next.builder().is_node_in_registry(Pubkey::default()));
    assert!(next.builder().get_index(Pubkey::default()).is_err());
    assert!(next.builder().get_index(members[1]).is_err());
    assert_eq!(next.header.node_count, 3);
}

#[test]
fn a_registration_takes_the_lowest_hole_and_keeps_the_other_slots() {
    let members = nodes(6);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(6);
    next.builder()
        .remove_nodes(&[members[4], members[1]])
        .unwrap();
    assert_eq!(next.header.node_count, 6);

    let first = Pubkey::new_unique();
    assert_eq!(next.builder().insert_node(first, key(0x51)).unwrap(), 1);
    let second = Pubkey::new_unique();
    assert_eq!(next.builder().insert_node(second, key(0x52)).unwrap(), 4);
    // No hole is left, so the next one goes past the last slot.
    let third = Pubkey::new_unique();
    let mut roomy = Snapshot::with_room(7);
    roomy
        .builder()
        .copy_from_previous(&mut next.header, &next.members, 1, 1, 0)
        .unwrap();
    assert_eq!(roomy.builder().insert_node(third, key(0x53)).unwrap(), 6);
    assert_eq!(roomy.header.node_count, 7);

    assert_eq!(next.node(1), first);
    assert_eq!(next.node(4), second);
    assert_eq!(next.key(4), key(0x52));
    for i in [0usize, 2, 3, 5] {
        assert_eq!(next.node(i), members[i], "slot {i} moved");
        assert_eq!(next.key(i), key(i as u8 + 1), "slot {i} changed key");
    }
}

#[test]
fn a_full_registry_with_a_hole_still_takes_a_node() {
    // Sixty-four node slots, and room for the providers beyond them.
    let mut snapshot = Snapshot::with_room(NODE_SLOTS);
    let mut all = Vec::new();
    for i in 0..NODE_SLOTS {
        let node = Pubkey::new_unique();
        all.push(node);
        snapshot.builder().insert_node(node, key(i as u8)).unwrap();
    }
    assert!(snapshot
        .builder()
        .insert_node(Pubkey::new_unique(), key(0xee))
        .is_err());

    snapshot.builder().remove_member(all[40]).unwrap();
    assert_eq!(usize::from(snapshot.header.node_count), NODE_SLOTS);
    let newcomer = Pubkey::new_unique();
    assert_eq!(
        snapshot.builder().insert_node(newcomer, key(0xee)).unwrap(),
        40
    );
    assert_eq!(snapshot.node(40), newcomer);
    assert_eq!(snapshot.node(41), all[41]);
    assert!(snapshot
        .builder()
        .insert_node(Pubkey::new_unique(), key(0xef))
        .is_err());
}

#[test]
fn a_registry_holds_at_most_64_nodes_and_192_provider_records() {
    assert_eq!(NODE_SLOTS, 64);
    assert_eq!(MAX_REGISTRY_NODES, 256);
    assert_eq!(MAX_PROVIDER_SLOTS, 192);

    // More room than a 256-bit signer bitmap can address.
    let mut snapshot = Snapshot::with_room(MAX_REGISTRY_NODES + 8);
    for i in 0..NODE_SLOTS {
        snapshot
            .builder()
            .insert_node(Pubkey::new_unique(), key(i as u8))
            .unwrap();
    }
    assert!(
        snapshot
            .builder()
            .insert_node(Pubkey::new_unique(), key(0xee))
            .is_err(),
        "the 65th node has no node bit"
    );

    // Providers take the lowest free slot from 1: slot 0 is the Molpha signer's.
    let signer = with_signer(&mut snapshot);
    for slot in 1..MAX_PROVIDER_SLOTS {
        let got = snapshot
            .builder()
            .insert_provider(Pubkey::new_unique(), key(slot as u8))
            .unwrap();
        assert_eq!(got, slot);
    }
    assert_eq!(usize::from(snapshot.header.node_count), NODE_SLOTS);
    assert_eq!(
        usize::from(snapshot.header.provider_count),
        MAX_PROVIDER_SLOTS
    );
    assert_eq!(snapshot.header.records(), MAX_REGISTRY_NODES);
    assert_eq!(snapshot.record(NODE_SLOTS).node, signer.to_bytes());
    assert!(
        snapshot
            .builder()
            .insert_provider(Pubkey::new_unique(), key(0xee))
            .is_err(),
        "the 192nd provider slot has no bit"
    );
}

#[test]
fn a_provider_takes_the_lowest_free_slot_and_leaves_holes_below_it() {
    let mut snapshot = Snapshot::with_room(NODE_SLOTS + 8);
    let node = Pubkey::new_unique();
    snapshot.builder().insert_node(node, key(1)).unwrap();
    assert_eq!(usize::from(snapshot.header.node_count), 1);
    let signer = with_signer(&mut snapshot);

    let a = Pubkey::new_unique();
    let b = Pubkey::new_unique();
    let c = Pubkey::new_unique();
    assert_eq!(snapshot.builder().insert_provider(a, key(0xa1)).unwrap(), 1);
    assert_eq!(snapshot.builder().insert_provider(b, key(0xb2)).unwrap(), 2);
    assert_eq!(snapshot.builder().insert_provider(c, key(0xc3)).unwrap(), 3);
    // The provider table follows the one node: slot 0 (the Molpha signer), a, b, c. Five records, no
    // padding up to bit 64.
    assert_eq!(
        (snapshot.header.node_count, snapshot.header.provider_count),
        (1, 4)
    );
    assert_eq!(snapshot.header.records(), 5);
    assert_eq!(snapshot.node(65), a);
    assert_eq!(Pubkey::new_from_array(snapshot.members[2].node), a);
    assert_eq!(snapshot.node(64), signer);

    // A hole in the middle is the next one taken; the others keep their slots and keys.
    snapshot.builder().remove_member(b).unwrap();
    assert!(snapshot.record(66).is_vacant());
    assert_eq!(snapshot.header.provider_count, 4);
    let d = Pubkey::new_unique();
    assert_eq!(snapshot.builder().insert_provider(d, key(0xd4)).unwrap(), 2);
    assert_eq!(snapshot.node(66), d);
    assert_eq!(snapshot.node(65), a);
    assert_eq!(snapshot.key(67), key(0xc3));

    // Removing the last provider trims back to the last live one, and to the Molpha signer at the
    // end, which cannot be removed.
    snapshot.builder().remove_member(c).unwrap();
    assert_eq!(snapshot.header.provider_count, 3);
    snapshot.builder().remove_member(d).unwrap();
    snapshot.builder().remove_member(a).unwrap();
    assert_eq!(
        (snapshot.header.node_count, snapshot.header.provider_count),
        (1, 1)
    );
    assert_eq!(snapshot.node(0), node);
    assert!(snapshot.builder().remove_member(signer).is_err());
    assert_eq!(snapshot.node(64), signer);
}

/// Slot 0 is the Molpha signer's, and it comes before any provider.
#[test]
fn the_molpha_signer_comes_before_any_provider_and_once() {
    let mut snapshot = Snapshot::with_room(NODE_SLOTS + 4);
    assert!(snapshot
        .builder()
        .insert_provider(Pubkey::new_unique(), key(1))
        .is_err());
    with_signer(&mut snapshot);
    assert!(snapshot
        .builder()
        .insert_molpha_signer(Pubkey::new_unique(), key(2))
        .is_err());
}

fn with_signer(snapshot: &mut Snapshot) -> Pubkey {
    let signer = Pubkey::new_unique();
    let slot = snapshot.builder().insert_molpha_signer(signer, key(0x51));
    assert_eq!(slot.unwrap(), 0);
    signer
}

#[test]
fn the_provider_table_moves_with_the_last_node_slot() {
    let mut snapshot = Snapshot::with_room(8);
    let n0 = Pubkey::new_unique();
    let n1 = Pubkey::new_unique();
    snapshot.builder().insert_node(n0, key(1)).unwrap();
    with_signer(&mut snapshot);
    let a = Pubkey::new_unique();
    assert_eq!(snapshot.builder().insert_provider(a, key(0xa1)).unwrap(), 1);
    // [n0 | signer a]

    // Appending a node slot moves the provider table one record on; nothing changes its bit.
    assert_eq!(snapshot.builder().insert_node(n1, key(2)).unwrap(), 1);
    assert_eq!(snapshot.header.records(), 4);
    assert_eq!(Pubkey::new_from_array(snapshot.members[3].node), a);
    assert_eq!((snapshot.node(1), snapshot.node(65)), (n1, a));
    assert_eq!(snapshot.key(65), key(0xa1));

    // Trimming trailing node slots moves it back and zeroes the records it leaves.
    snapshot.builder().remove_member(n1).unwrap();
    assert_eq!(
        (snapshot.header.node_count, snapshot.header.provider_count),
        (1, 2)
    );
    assert_eq!(snapshot.node(65), a);
    assert!(snapshot.members[3].is_vacant());
    snapshot.builder().remove_member(n0).unwrap();
    assert_eq!(
        (snapshot.header.node_count, snapshot.header.provider_count),
        (0, 2)
    );
    assert_eq!(Pubkey::new_from_array(snapshot.members[1].node), a);
    assert_eq!(snapshot.node(65), a);
    assert!(snapshot.members[2..].iter().all(|m| m.is_vacant()));

    // A node hole below the last live node is not trimmed, so nothing moves.
    let mut snapshot = Snapshot::with_room(8);
    let nodes = nodes(3);
    for (i, node) in nodes.iter().enumerate() {
        snapshot.builder().insert_node(*node, key(i as u8)).unwrap();
    }
    with_signer(&mut snapshot);
    snapshot.builder().insert_provider(a, key(0xa1)).unwrap();
    snapshot.builder().remove_member(nodes[1]).unwrap();
    assert_eq!(snapshot.header.records(), 5);
    assert_eq!(snapshot.node(65), a);

    // A full table refuses another node slot even though a provider slot would fit nowhere either.
    let mut tight = Snapshot::with_room(3);
    tight.builder().insert_node(n0, key(1)).unwrap();
    with_signer(&mut tight);
    tight.builder().insert_provider(a, key(0xa1)).unwrap();
    assert!(tight.builder().insert_node(n1, key(2)).is_err());
}

#[test]
fn a_node_batch_never_removes_a_provider() {
    let mut snapshot = Snapshot::with_room(NODE_SLOTS + 4);
    let node = Pubkey::new_unique();
    let provider = Pubkey::new_unique();
    snapshot.builder().insert_node(node, key(1)).unwrap();
    with_signer(&mut snapshot);
    snapshot
        .builder()
        .insert_provider(provider, key(2))
        .unwrap();

    assert!(snapshot.builder().remove_nodes(&[provider]).is_err());
    assert_eq!(snapshot.node(0), node);
    assert_eq!(snapshot.node(65), provider);
}

#[test]
fn registry_is_active_until_grace_expires() {
    let registry = Snapshot::with_room(0).header;
    assert!(registry.is_active(0));
    assert!(registry.is_active(i64::MAX));

    let mut expired = Snapshot::with_room(0).header;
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
    next.builder().remove_member(members[0]).unwrap();

    // Nobody fills the hole: every remaining member keeps its own slot and key.
    assert!(next.members[0].is_vacant());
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

    next.builder().replace_key(members[1], key(0x40)).unwrap();

    assert_eq!(next.header.node_count, 3);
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
    assert!(snapshot
        .builder()
        .replace_key(Pubkey::new_unique(), key(0x40))
        .is_err());
}

#[test]
fn a_node_cannot_appear_twice() {
    let members = nodes(1);
    let mut current = Snapshot::of(&members);
    let mut next = current.successor(2);
    assert!(next.builder().insert_node(members[0], key(9)).is_err());
}

#[test]
fn appending_needs_room_in_the_table() {
    let members = nodes(2);
    let mut current = Snapshot::of(&members);

    // A successor sized for one more member takes it; one sized for the same count does not.
    let mut roomy = current.successor(3);
    roomy
        .builder()
        .insert_node(Pubkey::new_unique(), key(7))
        .unwrap();
    assert_eq!(roomy.header.node_count, 3);

    let mut tight = current.successor(2);
    assert!(tight
        .builder()
        .insert_node(Pubkey::new_unique(), key(7))
        .is_err());
}

#[test]
fn copying_needs_room_for_every_member() {
    let mut current = Snapshot::of(&nodes(3));
    let mut small = Snapshot::with_room(2);
    assert!(small
        .builder()
        .copy_from_previous(&mut current.header, &current.members, 1, 1, 0)
        .is_err());
    // And the member slice must be the previous snapshot's own members.
    let mut next = Snapshot::with_room(3);
    assert!(next
        .builder()
        .copy_from_previous(&mut current.header, &current.members[..2], 1, 1, 0)
        .is_err());
}

// ---------------------------------------------------------------------------
// reading and writing a snapshot through its account
// ---------------------------------------------------------------------------

/// Owned state behind a registry `AccountInfo`. The data is backed by `u64`s so the header's
/// alignment is guaranteed, as it is for account data in the VM.
struct RegistryAccount {
    key: Pubkey,
    owner: Pubkey,
    lamports: u64,
    words: Vec<u64>,
    len: usize,
}

impl RegistryAccount {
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

    fn info(&mut self) -> AccountInfo<'_> {
        let bytes: &mut [u8] = anchor_lang::__private::bytemuck::cast_slice_mut(&mut self.words);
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

    fn bytes(&mut self) -> &mut [u8] {
        let bytes: &mut [u8] = anchor_lang::__private::bytemuck::cast_slice_mut(&mut self.words);
        &mut bytes[..self.len]
    }

    /// An initialised snapshot of `nodes`, written through `RegistryMut`.
    fn of(nodes: &[Pubkey]) -> Self {
        let mut account = Self::allocated(Registry::space(nodes.len()));
        {
            let info = account.info();
            let mut registry = RegistryMut::load_init(&info).unwrap();
            let mut builder = registry.builder();
            builder.header.version = 5;
            builder.header.redundancy_buffer = 2;
            for (i, node) in nodes.iter().enumerate() {
                builder.insert_node(*node, key(i as u8 + 1)).unwrap();
            }
        }
        account
    }
}

#[test]
fn a_snapshot_written_to_an_account_reads_back_with_its_members() {
    let members = nodes(3);
    let mut account = RegistryAccount::of(&members);
    assert_eq!(account.bytes()[..8], *Registry::DISCRIMINATOR);

    let info = account.info();
    let registry = RegistryRef::load(&info).unwrap();
    assert_eq!(registry.version, 5);
    assert_eq!(registry.node_count, 3);
    assert_eq!(registry.nodes().len(), 3);
    assert!(registry.providers().is_empty());
    for (i, node) in members.iter().enumerate() {
        assert_eq!(registry.node(i).unwrap(), *node);
        assert_eq!(registry.member(i).unwrap().xy(), key(i as u8 + 1));
        assert_eq!(registry.get_index(*node).unwrap(), i);
    }
    assert!(registry.member(3).is_err(), "only members are readable");
    assert!(registry.is_node_in_registry(members[2]));
    assert!(!registry.is_node_in_registry(Pubkey::new_unique()));
    assert!(registry.get_index(Pubkey::new_unique()).is_err());

    // The verifier sees the same table in place.
    let view = registry.view();
    assert_eq!(view.version, 5);
    assert_eq!(view.node_count, 3);
    assert_eq!(view.redundancy_buffer, 2);
    assert_eq!(view.nodes.len(), 3);
    assert_eq!(view.nodes[2].account, members[2].to_bytes());
    assert_eq!(view.nodes[2].xy(), key(3));
    assert_eq!(view.live_count(), 3);
}

#[test]
fn a_hole_in_an_account_is_not_a_readable_member() {
    let members = nodes(4);
    let mut account = RegistryAccount::of(&members);
    {
        let info = account.info();
        let mut registry = RegistryMut::load(&info).unwrap();
        registry.builder().remove_member(members[1]).unwrap();
    }

    let info = account.info();
    let registry = RegistryRef::load(&info).unwrap();
    assert_eq!(registry.node_count, 4);
    assert_eq!(registry.nodes().len(), 4);
    assert!(registry.member(1).is_err(), "a hole is not a member");
    assert!(registry.node(1).is_err());
    assert_eq!(registry.node(2).unwrap(), members[2]);
    assert!(!registry.is_node_in_registry(members[1]));
    assert_eq!(registry.live_count(), 3);

    // The verifier sees the hole too, so a signer bit on it is refused and selection skips it.
    let view = registry.view();
    assert_eq!(view.node_count, 4);
    assert_eq!(view.live_slots().as_slice(), &[0, 2, 3]);
    assert!(view.signer(1).is_err());
    assert!(view.signer(2).is_ok());
}

#[test]
fn an_account_is_initialised_as_a_registry_only_once() {
    let mut account = RegistryAccount::allocated(Registry::space(2));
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
    let mut account = RegistryAccount::allocated(Registry::space(2));
    let info = account.info();
    assert!(RegistryRef::load(&info).is_err());
    assert!(RegistryMut::load(&info).is_err());
}

#[test]
fn a_registry_must_be_owned_by_the_program() {
    let mut account = RegistryAccount::of(&nodes(1));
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
        let mut account = RegistryAccount::allocated(len);
        let info = account.info();
        assert!(RegistryMut::load_init(&info).is_err(), "length {len}");
    }

    // A header that claims more members than the account holds.
    let mut account = RegistryAccount::of(&nodes(2));
    account.bytes()[8 + 20..8 + 22].copy_from_slice(&3u16.to_le_bytes());
    let info = account.info();
    assert!(RegistryRef::load(&info).is_err());
}
