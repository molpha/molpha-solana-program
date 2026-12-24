//! How registry snapshot accounts are allocated.
//!
//! Every snapshot has room for all 64 slots: 4,416 bytes, which one instruction can create, so the
//! instruction that publishes a version always creates its account itself.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use anchor_lang::prelude::Pubkey;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::system_instruction;
use molpha::error::MolphaError;
use molpha::state::{EquivocationEvidence, Member, MemberStatus, Registry, NODE_SLOTS};
use molpha_tests::crypto::{self, NodeKey};
use molpha_tests::env::{assert_molpha_error, PACKET_DATA_SIZE};
use molpha_tests::pda;
use molpha_tests::scenario::{Duty, Protocol};
use solana_keypair::Keypair;
use solana_signer::Signer;

const MAX_COMPUTE_UNITS: u64 = 1_400_000;

fn protocol(domain: &str, count: usize) -> Protocol {
    let mut p = Protocol::start();
    p.register_nodes(domain, count);
    p
}

fn next_registry(p: &Protocol) -> Pubkey {
    pda::registry(p.current_version() + 1)
}

fn fresh_key(domain: &str) -> NodeKey {
    crypto::node_keys(domain, 1).remove(0)
}

/// A funded owner and the instructions that register a new node for it and activate it.
fn registration(p: &mut Protocol, domain: &str) -> (Keypair, [Instruction; 2]) {
    let key = fresh_key(domain);
    let owner = p.env.keypair();
    let deposit = p.args.minimum_node_deposit;
    p.fund_usdc(&owner.pubkey(), deposit * 4);
    let args = p.register_node_args(&owner.pubkey(), &key, 9_500);
    let ixs = p.register_and_activate_node_ixs(&owner.pubkey(), &args);
    (owner, ixs)
}

// ---------------------------------------------------------------------------
// size and rent
// ---------------------------------------------------------------------------

#[test]
fn every_version_has_room_for_all_slots_and_its_publisher_pays_the_rent() {
    let mut p = Protocol::start();
    p.register_nodes("fixed-size", 3);
    let owner = p.nodes[1].owner.insecure_clone();
    let before = p.env.lamports(&owner.pubkey());
    let ix = p.deactivate_node_ix(1, &owner.pubkey());
    p.env.send_ok(&[ix], &[&owner]);

    let rent = p.env.rent_minimum(Registry::SPACE);
    // The owner pays rent only; the transaction fee is the environment payer's.
    assert_eq!(before - p.env.lamports(&owner.pubkey()), rent);
    assert_eq!(p.current_version(), 4);
    for version in 0..=4 {
        assert_eq!(p.env.registry(version).data_len, 4_416);
        assert_eq!(p.env.lamports(&pda::registry(version)), rent);
    }
    assert_eq!(p.env.registry(4).live_slots(), vec![0, 2]);
}

/// Anyone can send lamports to an address, and `create_account` refuses an address that holds
/// any. The next version must not be blockable that way.
#[test]
fn lamports_sent_to_the_next_version_ahead_of_time_do_not_block_it() {
    let mut p = protocol("prefunded", 3);
    let griefer = p.env.keypair();

    // The least the runtime lets an address hold, which is less than a snapshot's rent: the
    // publisher tops it up.
    let rent = p.env.rent_minimum(Registry::SPACE);
    let dust = p.env.rent_minimum(0);
    assert!(dust < rent);
    let ix = system_instruction::transfer(&griefer.pubkey(), &next_registry(&p), dust);
    p.env.send_ok(&[ix], &[&griefer]);
    p.register_nodes("prefunded-a", 1);
    assert_eq!(p.env.lamports(&pda::registry(p.current_version())), rent);

    // More than rent: the publisher pays nothing, and the gift stays in the snapshot.
    let gift = 5_000_000_000;
    let ix = system_instruction::transfer(&griefer.pubkey(), &next_registry(&p), gift);
    p.env.send_ok(&[ix], &[&griefer]);
    let owner = p.nodes[0].owner.insecure_clone();
    let before = p.env.lamports(&owner.pubkey());
    let ix = p.deactivate_node_ix(0, &owner.pubkey());
    p.env.send_ok(&[ix], &[&owner]);
    assert_eq!(p.env.lamports(&owner.pubkey()), before);
    assert_eq!(p.env.lamports(&pda::registry(p.current_version())), gift);
}

// ---------------------------------------------------------------------------
// a full registry
// ---------------------------------------------------------------------------

#[test]
fn a_registry_fills_to_64_nodes_and_every_transition_still_works() {
    let mut p = protocol("full", NODE_SLOTS);
    let version = p.current_version();

    // A 65th node has no bit.
    let (owner, ixs) = registration(&mut p, "full-extra");
    let authority = p.authority.insecure_clone();
    let failed = p.env.send_err(&ixs, &[&authority, &owner]);
    assert_molpha_error(&failed, MolphaError::NodeCapExceeded);
    assert_eq!(p.current_version(), version);

    // Providers take no slot, so a full registry does not stop one.
    let provider = p.register_provider(fresh_key("full-provider"));
    assert_eq!(p.current_version(), version);

    // A rotation of the last node.
    let last = NODE_SLOTS - 1;
    let new_key = fresh_key("full-rotated");
    let meta = p.rotate_node_key(last, new_key.clone());
    println!(
        "FULL_REGISTRY rotate_node_key cu={}",
        meta.compute_units_consumed
    );
    assert_eq!(
        p.env.registry(p.current_version()).keys[last],
        (new_key.x, new_key.y)
    );

    // An attestation is verified against the snapshot with no signer accounts.
    let submitter = p.env.keypair();
    let duty = Duty::new(p.current_version(), 18).at_secs(p.env.unix_timestamp() as u64);
    let signed = p.sign_duty(duty);
    assert_eq!(signed.signer_pdas.len(), 20);
    let ix = p.submit_attestation_ix(&submitter.pubkey(), &signed);
    let meta = p.env.send_ok(&[ix], &[&submitter]);
    println!(
        "FULL_REGISTRY submit_attestation signers=20 cu={}",
        meta.compute_units_consumed
    );

    // Slashing evicts the guilty.
    let reporter = p.reporter();
    let duty = Duty::new(p.current_version(), 4).source_id([0x5a; 32]);
    let selection = p.selection_bits(&duty);
    let a = p.sign_duty_with_bits(duty.value([0x01; 32]), &selection[0..4], None);
    let b = p.sign_duty_with_bits(duty.value([0x02; 32]), &selection[2..6], None);
    let guilty: Vec<Pubkey> = [selection[2], selection[3]]
        .iter()
        .map(|bit| p.env.registry(duty.registry_version).nodes[*bit])
        .collect();
    let ix = p.slash_equivocation_ix(
        &reporter.pubkey(),
        EquivocationEvidence {
            attestation_a: a.attestation(),
            attestation_b: b.attestation(),
            coalition_key_a: a.coalition_key,
            coalition_key_b: b.coalition_key,
        },
    );
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    println!(
        "FULL_REGISTRY slash_offence cu={}",
        meta.compute_units_consumed
    );
    let after = p.env.registry(p.current_version());
    assert_eq!(after.live_slots().len(), NODE_SLOTS - 2);
    for node in &guilty {
        assert_eq!(p.env.get::<Member>(node).status, MemberStatus::Tombstoned);
        assert!(!after.nodes.contains(node));
    }

    // With two holes free the registry takes nodes again, into the holes.
    p.register_nodes("full-refill", 2);
    let refilled = p.env.registry(p.current_version());
    assert_eq!(refilled.live_slots().len(), NODE_SLOTS);
    assert_eq!(
        p.member(p.providers[provider].id).status,
        MemberStatus::Active
    );
}

/// An aggregate carries the 64 nodes and at most one provider key, so its verification always fits
/// the transaction's 1.4M compute units.
#[test]
fn the_largest_coalition_is_64_nodes_and_one_provider() {
    let mut p = Protocol::builder().redundancy_buffer(2).start();
    p.register_nodes("coalition-a", NODE_SLOTS);
    let provider = p.register_provider(fresh_key("coalition-b"));
    let gateway = p.register_gateway();
    let submitter = p.env.keypair();
    let nodes: Vec<usize> = (0..NODE_SLOTS).collect();
    // The provider is the last signer of the quorum: all 64 nodes sit at the top of the credit
    // bound `quorum - 1 + buffer`.
    let duty = p.live_duty((NODE_SLOTS - 1) as u8);
    let signed = p.sign_duty_with_provider(duty, &nodes, provider);

    let ix = p.submit_attestation_ix(&submitter.pubkey(), &signed);
    let meta = p.env.send_ok(&[ix], &[&submitter]);
    println!(
        "ATTESTATION_CU coalition={} cu={}",
        NODE_SLOTS + 1,
        meta.compute_units_consumed
    );
    assert!(meta.compute_units_consumed < MAX_COMPUTE_UNITS);

    // So does its ticket, in a legacy packet: it grows with the selected nodes, not the keys.
    let ixs = p.ticket_ixs(&submitter.pubkey(), &gateway, &signed);
    let size = p.env.transaction_size_as(&submitter.pubkey(), &ixs);
    println!("TICKET signers={} size={size}", NODE_SLOTS + 1);
    assert!(size <= PACKET_DATA_SIZE);
}
