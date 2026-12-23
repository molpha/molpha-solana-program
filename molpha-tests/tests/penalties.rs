//! The fixed penalty table and the arithmetic `Penalty::apply` runs on a single node.
//!
//! Pure unit tests — no VM. `slash_offence` covers the same penalties end-to-end against the VM.

use anchor_lang::prelude::Pubkey;
use molpha::state::{Member, MemberKind, MemberStatus, MembershipAction, OffenceKind, Penalty};

fn node_fixture(locked: u64, rewards: u64, status: MemberStatus) -> Member {
    Member {
        id: 1,
        kind: MemberKind::Node,
        status,
        slot: 0,
        bump: 0,
        authority: Pubkey::new_unique(),
        x: [0; 32],
        y: [0; 32],
        ip: [0; 4],
        port: 0,
        p2p_key: [0; 32],
        registered_at: 0,
        matures_at: 0,
        key_rotated_at: 0,
        locked_amount: locked,
        claimable_rewards: rewards,
        withdrawable_slot: 0,
        frozen_until: 0,
        provider_key_ids: [0; 2],
    }
}

#[test]
fn penalties_are_pinned() {
    let equivocation = OffenceKind::Equivocation.penalty();
    assert_eq!(equivocation.slash_bps, 10_000);
    assert_eq!(equivocation.membership, MembershipAction::Tombstone);
    assert_eq!(equivocation.freeze_secs, None);

    let unsolicited = OffenceKind::UnsolicitedSigning.penalty();
    assert_eq!(unsolicited.slash_bps, 10_000);
    assert_eq!(unsolicited.membership, MembershipAction::Tombstone);
    assert_eq!(unsolicited.freeze_secs, None);

    let nonce_reuse = OffenceKind::NonceReuse.penalty();
    assert_eq!(nonce_reuse.slash_bps, 10_000);
    assert_eq!(nonce_reuse.membership, MembershipAction::Tombstone);
    assert_eq!(nonce_reuse.freeze_secs, None);

    let commitment_reuse = OffenceKind::CommitmentReuse.penalty();
    assert_eq!(commitment_reuse.slash_bps, 5_000);
    assert_eq!(commitment_reuse.membership, MembershipAction::Tombstone);
    assert_eq!(commitment_reuse.freeze_secs, None);

    let inactivity = OffenceKind::Inactivity.penalty();
    assert_eq!(inactivity.slash_bps, 0);
    assert_eq!(inactivity.membership, MembershipAction::Freeze);
    assert_eq!(
        inactivity.freeze_secs,
        Some(molpha::state::INACTIVITY_FREEZE_SECS)
    );
}

#[test]
fn full_slash_zeroes_balances_and_tombstones() {
    let mut node = node_fixture(1_000, 42, MemberStatus::Active);
    let penalty = Penalty {
        slash_bps: 10_000,
        membership: MembershipAction::Tombstone,
        freeze_secs: None,
    };
    let outcome = penalty.apply(&mut node, 100).unwrap();
    assert_eq!(outcome.slashed_locked, 1_000);
    assert_eq!(outcome.slashed_rewards, 42);
    assert_eq!(outcome.total(), 1_042);
    assert_eq!(node.locked_amount, 0);
    assert_eq!(node.claimable_rewards, 0);
    assert_eq!(node.status, MemberStatus::Tombstoned);
}

#[test]
fn partial_slash_rounds_down_and_freezes() {
    let mut node = node_fixture(999, 0, MemberStatus::Active);
    let penalty = Penalty {
        slash_bps: 2_500, // 25%
        membership: MembershipAction::Freeze,
        freeze_secs: Some(3_600),
    };
    let outcome = penalty.apply(&mut node, 500).unwrap();
    assert_eq!(outcome.slashed_locked, 249); // floor(999 * 0.25)
    assert_eq!(node.locked_amount, 750);
    assert_eq!(node.status, MemberStatus::Frozen);
    assert_eq!(node.frozen_until, 4_100);
}

#[test]
fn zero_bps_is_a_pure_status_transition() {
    let mut node = node_fixture(1_000, 1_000, MemberStatus::Active);
    let penalty = Penalty {
        slash_bps: 0,
        membership: MembershipAction::None,
        freeze_secs: None,
    };
    let outcome = penalty.apply(&mut node, 1).unwrap();
    assert_eq!(outcome.slashed_locked, 0);
    assert_eq!(outcome.slashed_rewards, 0);
    assert_eq!(node.locked_amount, 1_000);
    assert_eq!(node.status, MemberStatus::Active);
}

#[test]
fn half_slash_tombstones_and_leaves_the_remainder() {
    let mut node = node_fixture(100_000_001, 3, MemberStatus::Active);
    let penalty = Penalty {
        slash_bps: 5_000, // 50% — OffenceKind::CommitmentReuse
        membership: MembershipAction::Tombstone,
        freeze_secs: None,
    };
    let outcome = penalty.apply(&mut node, 100).unwrap();
    assert_eq!(outcome.slashed_locked, 50_000_000); // floor(100_000_001 * 0.5)
    assert_eq!(outcome.slashed_rewards, 1); // floor(3 * 0.5)
    assert_eq!(node.locked_amount, 50_000_001);
    assert_eq!(node.claimable_rewards, 2);
    assert_eq!(node.status, MemberStatus::Tombstoned);
    assert_eq!(node.frozen_until, 0);
}

#[test]
fn tombstoned_node_cannot_be_punished_again() {
    let mut node = node_fixture(0, 0, MemberStatus::Tombstoned);
    let penalty = Penalty {
        slash_bps: 10_000,
        membership: MembershipAction::Tombstone,
        freeze_secs: None,
    };
    assert!(penalty.apply(&mut node, 1).is_err());
}

/// A node can be punished twice, and the second penalty applies to what the first one left.
///
/// Each filing settles its own forfeiture, so there is no carried state for the two to collide
/// over and no way for the pair to forfeit more than the node ever deposited.
#[test]
fn a_second_penalty_accumulates_onto_an_uncranked_seizure() {
    let mut node = node_fixture(1_000, 0, MemberStatus::Active);
    let half = Penalty {
        slash_bps: 5_000,
        membership: MembershipAction::Freeze,
        freeze_secs: Some(60),
    };
    let first = half.apply(&mut node, 100).unwrap();
    assert_eq!(first.slashed_locked, 500);
    assert_eq!(node.locked_amount, 500);

    // Nothing has been settled yet, and the node offends again.
    node.status = MemberStatus::Active;
    let full = Penalty {
        slash_bps: 10_000,
        membership: MembershipAction::Tombstone,
        freeze_secs: None,
    };
    let second = full.apply(&mut node, 200).unwrap();

    assert_eq!(
        second.slashed_locked, 500,
        "the second penalty applies to what the first one left"
    );
    assert_eq!(node.locked_amount, 0);
    assert_eq!(
        first.slashed_locked + second.slashed_locked,
        1_000,
        "the two penalties together forfeit the whole deposit, and no more"
    );
    assert_eq!(node.status, MemberStatus::Tombstoned);
}
