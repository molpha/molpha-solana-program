//! `activate_member` on a frozen node: bringing it back into the registry. `registry_sync.rs` covers
//! new members and the admission delay.
//!
//! The node is frozen through a genuine epoch inactivity filing before each reinstatement.

use molpha::error::MolphaError;
use molpha::events::NodeReinstated;
use molpha::state::{Member, MemberStatus, OffenceKind};
use molpha_tests::env::{assert_anchor_error, assert_molpha_error, only_event};
use molpha_tests::scenario::Protocol;
use solana_signer::Signer;

const NODE_COUNT: usize = 4;

const INACTIVITY_FREEZE_SECS: i64 = OffenceKind::Inactivity
    .penalty()
    .freeze_secs
    .expect("freeze_secs is Some");

fn frozen_protocol() -> (Protocol, usize) {
    let mut p = Protocol::builder().min_availability_samples(3).start();
    p.register_nodes("reinstate", NODE_COUNT);
    let gateway = p.register_gateway();
    let index = 1;
    let node_pda = p.nodes[index].pda;
    p.freeze_via_inactivity(&gateway, &node_pda);
    assert_eq!(p.env.get::<Member>(&node_pda).status, MemberStatus::Frozen);
    (p, index)
}

#[test]
fn a_thawed_node_is_reinstated_by_anyone_and_rejoins_the_registry() {
    let (mut p, index) = frozen_protocol();
    let node_pda = p.nodes[index].pda;
    let owner = p.nodes[index].owner.pubkey();
    assert!(!p
        .env
        .registry(p.current_version())
        .nodes
        .contains(&node_pda));

    p.env.advance_seconds(INACTIVITY_FREEZE_SECS + 1);
    let stranger = p.env.keypair();
    let expected_version = p.current_version() + 1;
    let ix = p.activate_member_ix(&stranger.pubkey(), p.node_pda(&owner));
    let meta = p.env.send_ok(&[ix], &[&stranger]);

    let node: Member = p.env.get(&node_pda);
    assert_eq!(node.status, MemberStatus::Active);
    let registry = p.env.registry(expected_version);
    assert_eq!(registry.node_count as usize, NODE_COUNT);
    assert!(registry.nodes.contains(&node_pda));
    assert_eq!(p.current_version(), expected_version);

    let event: NodeReinstated = only_event(&meta);
    assert_eq!(event.node, node_pda);
    assert_eq!(event.node_authority, owner);
    assert_eq!(event.registry_version, expected_version);
    assert_eq!(event.registry_version, p.current_version());
}

#[test]
fn a_still_frozen_node_cannot_be_reinstated_by_a_stranger() {
    let (mut p, index) = frozen_protocol();
    let owner = p.nodes[index].owner.pubkey();
    let stranger = p.env.keypair();

    let ix = p.activate_member_ix(&stranger.pubkey(), p.node_pda(&owner));
    let failed = p.env.send_err(&[ix], &[&stranger]);
    assert_molpha_error(&failed, MolphaError::NodeStillFrozen);
    assert_eq!(
        p.env.get::<Member>(&p.nodes[index].pda).status,
        MemberStatus::Frozen
    );
}

#[test]
fn a_still_frozen_node_cannot_be_reinstated_early_by_its_owner() {
    let (mut p, index) = frozen_protocol();
    let owner = p.nodes[index].owner.insecure_clone();

    let ix = p.activate_member_ix(&owner.pubkey(), p.node_pda(&owner.pubkey()));
    let failed = p.env.send_err(&[ix], &[&owner]);
    assert_molpha_error(&failed, MolphaError::NodeStillFrozen);
    assert_eq!(
        p.env.get::<Member>(&p.nodes[index].pda).status,
        MemberStatus::Frozen
    );
}

#[test]
fn the_protocol_authority_may_thaw_a_node_early() {
    let (mut p, index) = frozen_protocol();
    let owner = p.nodes[index].owner.pubkey();
    let authority = p.authority.insecure_clone();

    let ix = p.activate_member_ix(&authority.pubkey(), p.node_pda(&owner));
    p.env.send_ok(&[ix], &[&authority]);
    assert_eq!(
        p.env.get::<Member>(&p.nodes[index].pda).status,
        MemberStatus::Active
    );
}

#[test]
fn an_active_node_has_nothing_to_reinstate() {
    let mut p = Protocol::start();
    p.register_nodes("reinstate-active", NODE_COUNT);
    let owner = p.nodes[0].owner.pubkey();
    let caller = p.env.keypair();

    let ix = p.activate_member_ix(&caller.pubkey(), p.node_pda(&owner));
    let failed = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&failed, MolphaError::AdditionNotPending);
}

#[test]
fn a_voluntarily_deactivated_node_is_not_reinstated_this_way() {
    let mut p = Protocol::start();
    p.register_nodes("reinstate-deactivated", NODE_COUNT);
    let owner = p.nodes[0].owner.insecure_clone();
    let ix = p.deactivate_node_ix(0, &owner.pubkey());
    p.env.send_ok(&[ix], &[&owner]);

    let caller = p.env.keypair();
    let ix = p.activate_member_ix(&caller.pubkey(), p.node_pda(&owner.pubkey()));
    let failed = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&failed, MolphaError::AdditionNotPending);
}

#[test]
fn a_tombstoned_node_is_never_reinstated_even_by_the_authority() {
    let mut p = Protocol::start();
    p.register_nodes("reinstate-tombstoned", NODE_COUNT);
    let owner = p.nodes[0].owner.insecure_clone();
    let ix = p.deactivate_node_ix(0, &owner.pubkey());
    p.env.send_ok(&[ix], &[&owner]);
    let node_pda = p.nodes[0].pda;
    p.overwrite_node(&node_pda, |node| {
        node.status = MemberStatus::Tombstoned;
    });

    let authority = p.authority.insecure_clone();
    let ix = p.activate_member_ix(&authority.pubkey(), p.node_pda(&owner.pubkey()));
    let failed = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&failed, MolphaError::AdditionNotPending);
}

#[test]
fn a_frozen_node_that_is_still_in_the_registry_is_not_added_twice() {
    let mut p = Protocol::start();
    p.register_nodes("reinstate-duplicate", NODE_COUNT);
    // Freeze in place, without removing the node from the registry first.
    let node_pda = p.nodes[0].pda;
    p.overwrite_node(&node_pda, |node| {
        node.status = MemberStatus::Frozen;
        node.frozen_until = 0;
    });

    let owner = p.nodes[0].owner.pubkey();
    let caller = p.env.keypair();
    let ix = p.activate_member_ix(&caller.pubkey(), p.node_pda(&owner));
    let failed = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&failed, MolphaError::NodeAlreadyInRegistry);
}

#[test]
fn reinstatement_requires_the_next_registry_version() {
    let (mut p, index) = frozen_protocol();
    p.env.advance_seconds(INACTIVITY_FREEZE_SECS + 1);
    let owner = p.nodes[index].owner.pubkey();
    let caller = p.env.keypair();

    let skipped = p.current_version() + 2;
    let ix = p.activate_node_at_ix(&caller.pubkey(), p.node_pda(&owner), skipped);

    let failed = p.env.send_err(&[ix], &[&caller]);
    assert_anchor_error(&failed, anchor_lang::error::ErrorCode::ConstraintSeeds);
}
