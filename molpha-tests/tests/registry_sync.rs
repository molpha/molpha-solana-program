//! The root chain and the admission delay.
//!
//! The oracle is `molpha_verifier::registry_sync::MirrorState`, the reference for the EVM and
//! Starknet mirrors. [`follow`] does what a relayer does: it rebuilds each version's preimage from
//! public accounts and applies it. A version the mirror refuses, or whose root differs, would
//! leave every deployed mirror stuck.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use anchor_lang::solana_program::instruction::Instruction;
use molpha::error::MolphaError;
use molpha::events::{
    AdditionCancelled, AdditionQueued, AdmissionDelaySet, NodeRegistered, ProviderRegistered,
    RedundancyBufferStaged, RegistryAnchored, RegistryUpdated, RegistryVersionReason,
};
use molpha::instructions::{MemberEndpoint, UpdateConfigArgs};
use molpha::state::{
    AdmissionPolicy, EquivocationEvidence, Node, NodeStatus, OffenceKind, PendingAddition,
    Provider, ProviderStatus, RegistryHead, RegistryRoot, MAX_ADMISSION_DELAY_SECONDS,
};
use molpha_tests::crypto::{self, NodeKey};
use molpha_tests::env::{
    assert_anchor_error, assert_molpha_error, custom_error_code, events, only_event,
    set_compute_unit_limit,
};
use molpha_tests::pda;
use molpha_tests::scenario::{update_config_ix, Duty, Protocol};
use molpha_verifier::registry_sync::{
    registry_anchor, MirrorState, RegistryPreimage, SlotKey, SlotWrite, EMPTY_KEY,
};
use molpha_verifier::NodeEntry;
use solana_keypair::Keypair;
use solana_signer::Signer;

const NODES: usize = 4;
const PACKET_DATA_SIZE: usize = 1232;

fn key(domain: &str) -> NodeKey {
    crypto::node_keys(domain, 1).remove(0)
}

fn slot_keys(table: &[NodeEntry]) -> Vec<SlotKey> {
    table
        .iter()
        .map(|entry| {
            let mut key = EMPTY_KEY;
            key[..32].copy_from_slice(&entry.x);
            key[32..].copy_from_slice(&entry.y);
            key
        })
        .collect()
}

fn writes(before: &[NodeEntry], after: &[NodeEntry]) -> Vec<SlotWrite> {
    let (before, after) = (slot_keys(before), slot_keys(after));
    let at = |table: &[SlotKey], slot: usize| table.get(slot).copied().unwrap_or(EMPTY_KEY);
    (0..before.len().max(after.len()))
        .filter(|slot| at(&before, *slot) != at(&after, *slot))
        .map(|slot| SlotWrite {
            slot: slot as u8,
            key: at(&after, slot),
        })
        .collect()
}

fn root_of(p: &Protocol, version: u32) -> RegistryRoot {
    p.env.get(&pda::registry_root(version))
}

fn head_of(p: &Protocol) -> RegistryHead {
    p.env.get(&pda::registry_head())
}

/// A mirror deployed from `version`, which must have a root.
fn mirror_at(p: &Protocol, version: u32) -> MirrorState {
    let root = root_of(p, version);
    let snapshot = p.env.registry(version);
    let mirror = MirrorState::new(
        &root.previous_root,
        version,
        root.published_at,
        root.min_signatures,
        &slot_keys(&snapshot.node_entries),
        &slot_keys(&snapshot.provider_entries),
    )
    .expect("a mirror can be deployed from any version with a root");
    assert_eq!(mirror.root(), root.root);
    mirror
}

/// Bring `mirror` to the current version, checking every root on the way.
fn follow(p: &Protocol, mut mirror: MirrorState) -> MirrorState {
    for version in mirror.version() + 1..=p.current_version() {
        let (before, after) = (p.env.registry(version - 1), p.env.registry(version));
        let root = root_of(p, version);
        assert_eq!(root.version, version);
        assert_eq!(root.published_at, after.active_from as u64);
        assert_eq!(root.previous_root, mirror.root());
        let preimage = RegistryPreimage {
            version,
            published_at: root.published_at,
            min_signatures: root.min_signatures,
            node_writes: writes(&before.node_entries, &after.node_entries),
            provider_writes: writes(&before.provider_entries, &after.provider_entries),
        };
        mirror = mirror
            .apply(&RegistryPreimage::decode(&preimage.encode()).unwrap())
            .unwrap_or_else(|e| panic!("a mirror refuses version {version}: {e:?}"));
        assert_eq!(mirror.root(), root.root, "root of version {version}");
    }
    let head = head_of(p);
    assert_eq!(head.head_version, p.current_version());
    assert_eq!(head.head_root, mirror.root());
    mirror
}

fn with_signer() -> Protocol {
    let mut p = Protocol::builder().min_availability_samples(3).start();
    p.register_nodes("registry-sync", NODES);
    p.register_molpha_signer(key("molpha-signer"));
    p
}

fn anchored() -> Protocol {
    let mut p = with_signer();
    p.init_registry_head();
    p
}

fn deactivate(p: &mut Protocol, index: usize) {
    let owner = p.nodes[index].owner.insecure_clone();
    let ix = p.deactivate_node_ix(index, &owner.pubkey());
    p.env.send_ok(&[ix], &[&owner]);
}

fn config_args(p: &Protocol, min_signers: u8) -> UpdateConfigArgs {
    let c = p.config();
    UpdateConfigArgs {
        withdrawal_cooldown_slots: c.withdrawal_cooldown_slots,
        minimum_node_deposit: c.minimum_node_deposit,
        reward_per_signature: c.reward_per_signature,
        max_settlement_delay_seconds: c.max_settlement_delay_seconds,
        challenger_bounty_bps: c.challenger_bounty_bps,
        x402_round_base: c.x402_round_base,
        min_signers,
        epoch_len_seconds: c.epoch_len_seconds,
        ticket_grace_seconds: c.ticket_grace_seconds,
        target_tickets_per_epoch: c.target_tickets_per_epoch,
        min_availability_bps: c.min_availability_bps,
        min_availability_samples: c.min_availability_samples,
        protocol_fee_bps: c.protocol_fee_bps,
    }
}

fn set_min_signers(p: &mut Protocol, min_signers: u8) -> litesvm::types::TransactionMetadata {
    let args = config_args(p, min_signers);
    let authority = p.authority.insecure_clone();
    let ix = update_config_ix(&authority.pubkey(), &args, p.current_version());
    p.env.send_ok(&[ix], &[&authority])
}

/// A signed registration of a node or a provider, without the pending record.
struct Registration {
    owner: Keypair,
    key: NodeKey,
    member: anchor_lang::prelude::Pubkey,
    is_node: bool,
    ix: Instruction,
}

fn node_registration(p: &mut Protocol, domain: &str) -> Registration {
    let key = key(domain);
    let owner = p.env.keypair();
    let deposit = p.args.minimum_node_deposit;
    p.fund_usdc(&owner.pubkey(), deposit * 4);
    let args = p.register_node_args(&owner.pubkey(), &key, [0x51; 32], 9_600);
    let ix = p.register_node_ix(&owner.pubkey(), &args, &p.authority.pubkey());
    Registration {
        member: pda::node(&owner.pubkey()),
        owner,
        key,
        is_node: true,
        ix,
    }
}

fn provider_registration(p: &mut Protocol, domain: &str) -> Registration {
    let pending = p.prepare_provider(key(domain));
    Registration {
        member: pda::provider(pending.id),
        owner: pending.authority,
        key: pending.key,
        is_node: false,
        ix: pending.ix,
    }
}

impl Registration {
    fn delayed_ix(&self) -> Instruction {
        Protocol::with_pending_addition(self.ix.clone(), &self.key.x)
    }

    fn queue(&self, p: &mut Protocol) -> litesvm::types::TransactionMetadata {
        let authority = p.authority.insecure_clone();
        p.env
            .send_ok(&[self.delayed_ix()], &[&authority, &self.owner])
    }

    fn activate(&self, p: &mut Protocol, caller: &Keypair) -> litesvm::types::TransactionResult {
        let ix = p.activate_addition_ix(
            &caller.pubkey(),
            &self.key.x,
            &self.owner.pubkey(),
            self.member,
            self.is_node,
        );
        p.env.send(&[ix], &[caller])
    }

    fn cancel(&self, p: &mut Protocol, caller: &Keypair) -> litesvm::types::TransactionResult {
        let ix = p.cancel_addition_ix(
            &caller.pubkey(),
            &self.key.x,
            &self.owner.pubkey(),
            self.member,
            self.is_node,
        );
        p.env.send(&[ix], &[caller])
    }
}

// ---------------------------------------------------------------------------
// the anchor
// ---------------------------------------------------------------------------

/// Nodes read `head_version` and `head_root` from these offsets, on a deployed `REGISTRY_SOURCE`
/// that cannot change.
#[test]
fn the_head_keeps_its_frozen_byte_layout() {
    let p = anchored();
    let data = p.env.account_data(&pda::registry_head());
    let root = root_of(&p, p.current_version());
    assert_eq!(
        pda::registry_head(),
        anchor_lang::prelude::Pubkey::find_program_address(&[b"molpha_registry_head"], &molpha::ID)
            .0
    );
    assert_eq!(data[8..12], p.current_version().to_le_bytes());
    assert_eq!(data[12..44], root.root);
}

#[test]
fn the_chain_starts_at_the_current_version_from_the_programs_anchor_value() {
    let mut p = with_signer();
    let meta = p.init_registry_head();
    let version = p.current_version();
    let mirror = mirror_at(&p, version);
    follow(&p, mirror.clone());

    let root = root_of(&p, version);
    assert_eq!(root.previous_root, registry_anchor(&molpha::ID.to_bytes()));
    let event: RegistryAnchored = only_event(&meta);
    assert_eq!((event.version, event.root), (version, mirror.root()));
    assert_eq!(event.previous_root, root.previous_root);
    assert_eq!(event.min_signatures, p.config().min_signers);
    assert_eq!(event.published_at, root.published_at);
}

#[test]
fn the_chain_needs_the_molpha_signer_first_and_starts_once() {
    let mut p = Protocol::start();
    p.register_nodes("registry-sync-anchor", NODES);
    // An ordinary provider leaves the reserved slot 0 empty.
    p.register_provider(key("ordinary-provider"));
    let authority = p.authority.insecure_clone();
    let ix = p.init_registry_head_ix(&authority.pubkey());
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::MolphaSignerMissing);

    p.register_molpha_signer(key("molpha-signer"));
    let stranger = p.env.keypair();
    let ix = p.init_registry_head_ix(&stranger.pubkey());
    let err = p.env.send_err(&[ix], &[&stranger]);
    assert_anchor_error(&err, anchor_lang::error::ErrorCode::ConstraintHasOne);

    p.init_registry_head();
    let before = p.env.account_data(&pda::registry_head());
    let ix = p.init_registry_head_ix(&authority.pubkey());
    p.env.send_err(&[ix], &[&authority]);
    p.register_nodes("registry-sync-anchor-later", 1);
    let ix = p.init_registry_head_ix(&authority.pubkey());
    p.env.send_err(&[ix], &[&authority]);
    assert_ne!(before, p.env.account_data(&pda::registry_head()));
    follow(&p, mirror_at(&p, p.current_version() - 1));
}

#[test]
fn versions_before_the_anchor_have_no_root() {
    let p = with_signer();
    for version in 0..=p.current_version() {
        assert!(!p.env.account_exists(&pda::registry_root(version)));
    }
    assert!(!p.env.account_exists(&pda::registry_head()));
}

// ---------------------------------------------------------------------------
// the Molpha signer
// ---------------------------------------------------------------------------

#[test]
fn the_molpha_signer_takes_the_reserved_slot_beside_existing_providers() {
    let mut p = Protocol::start();
    p.register_nodes("molpha-signer-slot", NODES);
    let ordinary = p.register_provider(key("ordinary-provider"));
    let next_id = p.next_provider_id();
    let signer = p.register_molpha_signer(key("molpha-signer"));

    assert_eq!(p.providers[ordinary].slot, Some(1));
    assert_eq!(p.providers[signer].bit(), 64);
    assert_eq!(p.next_provider_id(), next_id, "id 0 is reserved for it");
    let snapshot = p.env.registry(p.current_version());
    assert_eq!(snapshot.nodes[64], pda::provider(0));
    assert_eq!(snapshot.nodes[65], p.providers[ordinary].pda);
}

#[test]
fn the_molpha_signer_registers_once_with_the_authority_and_a_valid_proof() {
    let mut p = Protocol::start();
    p.register_nodes("molpha-signer-once", NODES);
    let signer = p.env.keypair();
    let stranger = p.env.keypair();
    let authority = p.authority.insecure_clone();
    let k = key("molpha-signer");
    let p2p = p.p2p_key();
    let args = p.register_provider_args(&signer.pubkey(), &k, p2p);

    let ix = p.register_molpha_signer_ix(&stranger.pubkey(), &signer.pubkey(), &args);
    let err = p.env.send_err(&[ix], &[&stranger, &signer]);
    assert_anchor_error(&err, anchor_lang::error::ErrorCode::ConstraintHasOne);

    // The proof is bound to the authority that registers the key.
    let ix = p.register_molpha_signer_ix(&authority.pubkey(), &stranger.pubkey(), &args);
    let err = p.env.send_err(&[ix], &[&authority, &stranger]);
    assert_molpha_error(&err, MolphaError::InvalidPoP);

    let mut wrong = args.clone();
    wrong.endpoint = MemberEndpoint::Node {
        ip: [127, 0, 0, 1],
        port: 1,
    };
    let ix = p.register_molpha_signer_ix(&authority.pubkey(), &signer.pubkey(), &wrong);
    let err = p.env.send_err(&[ix], &[&authority, &signer]);
    assert_molpha_error(&err, MolphaError::MemberKindMismatch);

    let ix = p.register_molpha_signer_ix(&authority.pubkey(), &signer.pubkey(), &args);
    let meta = p.env.send_ok(&[ix], &[&authority, &signer]);
    let event: ProviderRegistered = only_event(&meta);
    assert_eq!((event.id, event.slot), (0, 0));

    let other = p.register_provider_args(&signer.pubkey(), &key("another-signer"), p2p);
    let ix = p.register_molpha_signer_ix(&authority.pubkey(), &signer.pubkey(), &other);
    p.env.send_err(&[ix], &[&authority, &signer]);
}

#[test]
fn the_molpha_signer_rotates_but_never_leaves() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    let authority = p.providers[0].authority.insecure_clone();
    let ix = p.eject_provider_ix(&authority.pubkey(), 0);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::MolphaSignerNotRemovable);

    p.rotate_provider_key(0, key("molpha-signer-2"));
    let mirror = follow(&p, mirror);
    assert_eq!(mirror.key_at(64).unwrap()[..32], p.providers[0].key.x);
}

// ---------------------------------------------------------------------------
// every publishing path
// ---------------------------------------------------------------------------

/// One mirror, deployed at the anchor, follows every kind of version the program publishes.
#[test]
fn a_mirror_follows_every_way_a_version_is_published() {
    let mut p = anchored();
    let anchor = mirror_at(&p, p.current_version());
    let start = p.current_version();

    p.register_nodes("registry-sync-more", 3);
    p.register_provider(key("provider-1"));
    p.register_provider(key("provider-2"));
    p.env.advance_seconds(30);
    p.rotate_node_key(1, key("rotated-node"));
    p.rotate_provider_key(1, key("rotated-provider"));
    deactivate(&mut p, 2);
    p.eject_provider(1);
    // The hole is taken again.
    p.register_nodes("registry-sync-refill", 1);
    set_min_signers(&mut p, 4);
    p.rotate_provider_key(0, key("rotated-molpha-signer"));
    assert_eq!(p.current_version(), start + 12);
    let middle = follow(&p, anchor.clone());

    // Frozen out, then reinstated.
    let gateway = p.register_gateway();
    let frozen = p.nodes[0].pda;
    let frozen_owner = p.nodes[0].owner.pubkey();
    p.freeze_via_inactivity(&gateway, &frozen);
    p.env
        .advance_seconds(OffenceKind::Inactivity.penalty().freeze_secs.unwrap() + 1);
    let stranger = p.env.keypair();
    let ix = p.reinstate_node_ix(&stranger.pubkey(), &frozen_owner);
    p.env.send_ok(&[ix], &[&stranger]);

    assert_eq!(p.current_version(), start + 14);
    let end = follow(&p, middle);
    assert_eq!(end, follow(&p, anchor));
    assert_eq!(end.min_signatures(), 4);

    // A mirror deployed late reaches the same state.
    assert_eq!(end.root(), mirror_at(&p, p.current_version()).root());
    assert_eq!(end.root(), follow(&p, mirror_at(&p, start + 5)).root());
}

/// The caller cannot publish off the chain: every publishing instruction pins the head, the new
/// root and, for a registration, the admission policy to their own addresses.
#[test]
fn a_version_cannot_be_published_around_the_chain() {
    let refuse = |p: &mut Protocol, name: &str, ix: &Instruction, signers: &[&Keypair]| {
        let next = p.current_version() + 1;
        let mut pinned = vec![pda::registry_head(), pda::registry_root(next)];
        if name.starts_with("register_node") {
            pinned.push(pda::admission_policy());
        }
        for account in pinned {
            let slot = ix
                .accounts
                .iter()
                .position(|a| a.pubkey == account)
                .unwrap_or_else(|| panic!("{name} does not take {account}"));
            let mut ix = ix.clone();
            ix.accounts[slot].pubkey = Signer::pubkey(&p.env.keypair());
            let err = p.env.send_err(&[ix], signers);
            assert_eq!(
                custom_error_code(&err),
                u32::from(anchor_lang::error::ErrorCode::ConstraintSeeds),
                "{name}"
            );
        }
        assert_eq!(p.current_version() + 1, next, "{name}");
    };

    let mut p = Protocol::start();
    p.register_nodes("around-the-chain", 8);
    let authority = p.authority.insecure_clone();
    let signer = p.env.keypair();
    let p2p = p.p2p_key();
    let args = p.register_provider_args(&signer.pubkey(), &key("molpha-signer"), p2p);
    let ix = p.register_molpha_signer_ix(&authority.pubkey(), &signer.pubkey(), &args);
    refuse(
        &mut p,
        "register_molpha_signer",
        &ix,
        &[&authority, &signer],
    );

    p.register_molpha_signer(key("molpha-signer"));
    p.init_registry_head();
    let owner = p.nodes[0].owner.insecure_clone();
    let ix = p.deactivate_node_ix(0, &owner.pubkey());
    refuse(&mut p, "deactivate_node", &ix, &[&owner]);
    let proof = p.key_rotation_proof(0, &key("around-rotation"));
    let ix = p.rotate_node_key_ix(0, proof);
    refuse(&mut p, "rotate_node_key", &ix, &[&owner]);
    let ix = p.reinstate_node_ix(&owner.pubkey(), &owner.pubkey());
    refuse(&mut p, "reinstate_node", &ix, &[&owner]);
    let args = config_args(&p, 4);
    let ix = update_config_ix(&authority.pubkey(), &args, p.current_version());
    refuse(&mut p, "update_config", &ix, &[&authority]);
    let ix = p.update_registry_policy_ix(&authority.pubkey(), p.current_version() + 1, 3);
    refuse(&mut p, "update_registry_policy", &ix, &[&authority]);

    let duty = Duty::new(p.current_version(), 4);
    let selection = p.selection_bits(&duty);
    let a = p.sign_duty_with_bits(duty.value([1; 32]), &selection[0..4], None);
    let b = p.sign_duty_with_bits(duty.value([2; 32]), &selection[0..4], None);
    let evidence = EquivocationEvidence {
        attestation_a: a.attestation(),
        attestation_b: b.attestation(),
        coalition_key_a: a.coalition_key,
        coalition_key_b: b.coalition_key,
    };
    let reporter = p.reporter();
    let ix = p.slash_equivocation_ix(&reporter.pubkey(), evidence);
    refuse(&mut p, "slash_offence", &ix, &[&reporter]);

    let node = node_registration(&mut p, "around-node");
    let ix = node.ix.clone();
    refuse(
        &mut p,
        "register_node, node",
        &ix,
        &[&authority, &node.owner],
    );
    let provider = provider_registration(&mut p, "around-provider");
    let ix = provider.ix.clone();
    refuse(
        &mut p,
        "register_node, provider",
        &ix,
        &[&authority, &provider.owner],
    );

    p.set_admission_delay(1);
    node.queue(&mut p);
    p.env.advance_seconds(1);
    let caller = p.env.keypair();
    let ix = p.activate_addition_ix(
        &caller.pubkey(),
        &node.key.x,
        &node.owner.pubkey(),
        node.member,
        true,
    );
    refuse(&mut p, "activate_addition", &ix, &[&caller]);
}

/// Lamports sent to the next root's address must not block the registry.
#[test]
fn a_prefunded_root_address_does_not_block_publishing() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    let rent = p.env.rent_minimum(RegistryRoot::SPACE);
    for lamports in [1_000_000, rent, rent * 3] {
        let griefer = p.env.keypair();
        let address = pda::registry_root(p.current_version() + 1);
        let ix = anchor_lang::solana_program::system_instruction::transfer(
            &griefer.pubkey(),
            &address,
            lamports.max(p.env.rent_minimum(0)),
        );
        p.env.send_ok(&[ix], &[&griefer]);
        p.register_nodes(&format!("prefunded-{lamports}"), 1);
        assert!(p.env.lamports(&address) >= rent);
        assert_eq!(p.env.account_data(&address).len(), RegistryRoot::SPACE);
    }
    follow(&p, mirror);
}

/// `publishedAt` never goes back, even if the cluster clock does: a mirror would refuse it.
#[test]
fn published_at_does_not_follow_the_clock_backwards() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    p.env.advance_seconds(100);
    p.register_nodes("clock-forward", 1);
    let latest = p.env.registry(p.current_version()).active_from;
    p.env.advance_seconds(-50);
    p.register_nodes("clock-back", 1);
    assert_eq!(p.env.registry(p.current_version()).active_from, latest);
    follow(&p, mirror);
}

// ---------------------------------------------------------------------------
// versions a mirror could not follow
// ---------------------------------------------------------------------------

/// A node can be punished on old evidence after it left. That used to publish a copy of the
/// current version, which no mirror can apply.
#[test]
fn punishing_nodes_that_already_left_publishes_nothing() {
    let mut p = Protocol::start();
    p.register_nodes("departed", 8);
    p.register_molpha_signer(key("molpha-signer"));
    p.init_registry_head();
    let mirror = mirror_at(&p, p.current_version());

    let duty = Duty::new(p.current_version(), 4);
    let selection = p.selection_bits(&duty);
    let a = p.sign_duty_with_bits(duty.value([1; 32]), &selection[0..4], None);
    let b = p.sign_duty_with_bits(duty.value([2; 32]), &selection[2..6], None);
    let guilty = [selection[2], selection[3]];
    let evidence = EquivocationEvidence {
        attestation_a: a.attestation(),
        attestation_b: b.attestation(),
        coalition_key_a: a.coalition_key,
        coalition_key_b: b.coalition_key,
    };
    for bit in guilty {
        deactivate(&mut p, bit);
    }

    let version = p.current_version();
    let vault = p.node_deposit_balance();
    let reporter = p.reporter();
    let ix = p.slash_equivocation_ix(&reporter.pubkey(), evidence);
    let meta = p.env.send_ok(&[ix], &[&reporter]);

    assert_eq!(p.current_version(), version);
    assert!(!p.env.account_exists(&pda::registry(version + 1)));
    assert!(events::<RegistryUpdated>(&meta).is_empty());
    // They are punished all the same.
    for bit in guilty {
        let node: Node = p.env.get(&p.nodes[bit].pda);
        assert_eq!(
            (node.status, node.locked_amount),
            (NodeStatus::Tombstoned, 0)
        );
    }
    assert_eq!(
        p.node_deposit_balance(),
        vault - 2 * p.args.minimum_node_deposit
    );
    p.assert_solvent();

    // And the chain goes on.
    p.register_nodes("after-departed", 1);
    follow(&p, mirror);
}

#[test]
fn a_new_min_signers_publishes_a_version_and_other_settings_do_not() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    let version = p.current_version();
    let before = p.env.registry(version);

    let mut args = config_args(&p, p.config().min_signers);
    args.x402_round_base += 1;
    let authority = p.authority.insecure_clone();
    let ix = update_config_ix(&authority.pubkey(), &args, version);
    let meta = p.env.send_ok(&[ix], &[&authority]);
    assert_eq!(p.current_version(), version);
    assert!(events::<RegistryUpdated>(&meta).is_empty());

    let meta = set_min_signers(&mut p, 4);
    assert_eq!(p.current_version(), version + 1);
    let after = p.env.registry(version + 1);
    assert_eq!(after.node_entries, before.node_entries);
    assert_eq!(after.provider_entries, before.provider_entries);
    assert_eq!(after.redundancy_buffer, before.redundancy_buffer);
    let event: RegistryUpdated = only_event(&meta);
    assert_eq!(event.new_version, version + 1);
    assert!(matches!(event.reason, RegistryVersionReason::PolicyChanged));
    assert_eq!(usize::from(event.node_count), NODES);
    assert_eq!(event.provider_count, 1);
    assert_eq!(follow(&p, mirror).min_signatures(), 4);
}

/// The buffer is not in the root, so a version that changed only the buffer would be empty to a
/// mirror. The next version published for another reason carries it.
#[test]
fn a_redundancy_buffer_change_waits_for_the_next_version() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    let version = p.current_version();
    let in_force = p.env.registry(version).redundancy_buffer;
    let authority = p.authority.insecure_clone();
    let stage = |p: &mut Protocol, buffer: u8| {
        let ix = p.update_registry_policy_ix(&authority.pubkey(), p.current_version() + 1, buffer);
        p.env.send(&[ix], &[&authority])
    };

    let meta = stage(&mut p, in_force + 1).unwrap();
    let event: RedundancyBufferStaged = only_event(&meta);
    assert_eq!(event.redundancy_buffer, in_force + 1);
    assert_eq!(p.current_version(), version);
    assert_eq!(p.env.registry(version).redundancy_buffer, in_force);
    assert_molpha_error(
        &stage(&mut p, in_force + 1).unwrap_err(),
        MolphaError::RegistryPolicyUnchanged,
    );
    for bad in [0, 9] {
        assert_molpha_error(
            &stage(&mut p, bad).unwrap_err(),
            MolphaError::InvalidRedundancyBuffer,
        );
    }

    // Back to the value in force: nothing waits any more.
    stage(&mut p, in_force).unwrap();
    assert_eq!(head_of(&p).staged_redundancy_buffer, 0);
    p.register_nodes("buffer-unstaged", 1);
    assert_eq!(
        p.env.registry(p.current_version()).redundancy_buffer,
        in_force
    );

    stage(&mut p, in_force + 2).unwrap();
    // Punished nodes leave under the staged buffer too, and the event says so.
    let gateway = p.register_gateway();
    let victim = p.nodes[0].pda;
    let epoch = p.run_epoch_missing(&gateway, &victim, 3);
    let reporter = p.reporter();
    let ix = p.slash_inactivity_ix(&reporter.pubkey(), epoch, &victim);
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    let event: RegistryUpdated = only_event(&meta);
    assert_eq!(event.redundancy_buffer, in_force + 2);
    assert_eq!(
        p.env.registry(p.current_version()).redundancy_buffer,
        in_force + 2
    );
    assert_eq!(head_of(&p).staged_redundancy_buffer, 0);
    p.register_nodes("buffer-kept", 1);
    assert_eq!(
        p.env.registry(p.current_version()).redundancy_buffer,
        in_force + 2
    );
    follow(&p, mirror);
}

// ---------------------------------------------------------------------------
// the admission delay
// ---------------------------------------------------------------------------

#[test]
fn without_a_delay_a_registration_publishes_at_once() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    let authority = p.authority.insecure_clone();
    for configured in [false, true] {
        if configured {
            p.set_admission_delay(0);
        }
        let r = node_registration(&mut p, &format!("no-delay-{configured}"));
        // A pending record is refused when nothing has to wait.
        let err = p.env.send_err(&[r.delayed_ix()], &[&authority, &r.owner]);
        assert_molpha_error(&err, MolphaError::PendingAdditionMismatch);
        let version = p.current_version();
        p.env
            .send_ok(std::slice::from_ref(&r.ix), &[&authority, &r.owner]);
        assert_eq!(p.current_version(), version + 1);
        assert_eq!(p.env.get::<Node>(&r.member).status, NodeStatus::Active);
    }
    follow(&p, mirror);
}

#[test]
fn a_delayed_member_waits_and_then_anyone_activates_it() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    p.set_admission_delay(3_600);
    let stranger = p.env.keypair();
    let authority = p.authority.insecure_clone();

    for is_node in [true, false] {
        let r = if is_node {
            node_registration(&mut p, "delayed-node")
        } else {
            provider_registration(&mut p, "delayed-provider")
        };
        let version = p.current_version();
        // The delay cannot be skipped by leaving the record out.
        let err = p
            .env
            .send_err(std::slice::from_ref(&r.ix), &[&authority, &r.owner]);
        assert_molpha_error(&err, MolphaError::PendingAdditionMismatch);

        let now = p.env.unix_timestamp();
        let meta = r.queue(&mut p);
        assert_eq!(p.current_version(), version);
        assert!(!p.env.account_exists(&pda::registry(version + 1)));
        let pending: PendingAddition = p.env.get(&pda::pending_addition(&r.key.x));
        assert_eq!(pending.member, r.member);
        assert_eq!(pending.matures_at, now + 3_600);
        let event: AdditionQueued = only_event(&meta);
        assert_eq!((event.member, event.matures_at), (r.member, now + 3_600));
        assert_eq!((event.pubkey_x, event.pubkey_y), (r.key.x, r.key.y));
        assert_eq!(event.authority, r.owner.pubkey());
        if is_node {
            let node: Node = p.env.get(&r.member);
            assert_eq!(node.status, NodeStatus::Pending);
            assert_eq!(node.locked_amount, p.args.minimum_node_deposit);
        } else {
            let provider: Provider = p.env.get(&r.member);
            assert_eq!(provider.status, ProviderStatus::Pending);
            assert_eq!(provider.slot, Provider::NO_SLOT);
        }

        p.env.warp_to(now + 3_599);
        let err = r.activate(&mut p, &stranger).unwrap_err();
        assert_molpha_error(&err, MolphaError::AdditionNotMature);

        p.env.warp_to(now + 3_600);
        let owner_lamports = p.env.lamports(&r.owner.pubkey());
        let meta = r.activate(&mut p, &stranger).unwrap();
        assert_eq!(p.current_version(), version + 1);
        assert!(!p.env.account_exists(&pda::pending_addition(&r.key.x)));
        assert_eq!(
            p.env.lamports(&r.owner.pubkey()),
            owner_lamports + p.env.rent_minimum(PendingAddition::SPACE)
        );
        let snapshot = p.env.registry(version + 1);
        let bit = usize::from(snapshot.index_of(&r.member).unwrap());
        assert_eq!(snapshot.keys[bit], (r.key.x, r.key.y));
        if is_node {
            assert_eq!(p.env.get::<Node>(&r.member).status, NodeStatus::Active);
            let event: NodeRegistered = only_event(&meta);
            assert_eq!(event.registry_version, version + 1);
            assert_eq!(event.owner, r.owner.pubkey());
            assert_eq!(event.index as usize, bit);
        } else {
            let provider: Provider = p.env.get(&r.member);
            assert_eq!(provider.status, ProviderStatus::Active);
            assert_eq!(usize::from(provider.slot) + 64, bit);
            let event: ProviderRegistered = only_event(&meta);
            assert_eq!(usize::from(event.slot) + 64, bit);
            assert_eq!(event.registry_version, version + 1);
        }
        r.activate(&mut p, &stranger).unwrap_err();
    }
    p.assert_solvent();
    follow(&p, mirror);
}

#[test]
fn a_waiting_member_can_do_nothing_else() {
    let mut p = anchored();
    p.set_admission_delay(3_600);
    let r = node_registration(&mut p, "waiting-node");
    r.queue(&mut p);

    let ix = p.deactivate_node_raw_ix(&r.owner.pubkey(), &r.owner.pubkey());
    let err = p.env.send_err(&[ix], &[&r.owner]);
    assert_molpha_error(&err, MolphaError::NodeNotActive);
    let ix = p.withdraw_node_deposit_ix(&r.owner.pubkey());
    p.env.send_err(&[ix], &[&r.owner]);
    let ix = p.reinstate_node_ix(&p.authority.pubkey(), &r.owner.pubkey());
    let authority = p.authority.insecure_clone();
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::NodeNotFrozen);

    let r = provider_registration(&mut p, "waiting-provider");
    r.queue(&mut p);
    let ix = p.eject_provider_ix(&r.owner.pubkey(), p.next_provider_id() - 1);
    p.env.send_err(&[ix], &[&r.owner]);
}

#[test]
fn an_addition_is_cancelled_by_its_owner_or_the_protocol_authority() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    p.set_admission_delay(3_600);
    let version = p.current_version();
    let stranger = p.env.keypair();
    let authority = p.authority.insecure_clone();

    for (i, by_authority) in [true, false].into_iter().enumerate() {
        let node = node_registration(&mut p, &format!("cancel-node-{i}"));
        node.queue(&mut p);
        let provider = provider_registration(&mut p, &format!("cancel-provider-{i}"));
        provider.queue(&mut p);
        for r in [&node, &provider] {
            let err = r.cancel(&mut p, &stranger).unwrap_err();
            assert_molpha_error(&err, MolphaError::UnauthorizedNodeAuthority);
            let caller = if by_authority { &authority } else { &r.owner };
            let meta = r.cancel(&mut p, caller).unwrap();
            let event: AdditionCancelled = only_event(&meta);
            assert_eq!(
                (event.member, event.cancelled_by),
                (r.member, caller.pubkey())
            );
            assert!(!p.env.account_exists(&pda::pending_addition(&r.key.x)));
            r.activate(&mut p, &stranger).unwrap_err();
        }
        assert_eq!(
            p.env.get::<Provider>(&provider.member).status,
            ProviderStatus::Removed
        );

        // The deposit comes back at once: the node never signed anything.
        let usdc = pda::ata(&node.owner.pubkey(), &p.usdc_mint);
        let before = p.env.token_balance(&usdc);
        let ix = p.withdraw_node_deposit_ix(&node.owner.pubkey());
        p.env.send_ok(&[ix], &[&node.owner]);
        assert_eq!(
            p.env.token_balance(&usdc),
            before + p.args.minimum_node_deposit
        );
    }
    assert_eq!(p.current_version(), version);
    p.assert_solvent();
    p.env.advance_seconds(3_600);
    follow(&p, mirror);
}

/// The record names its member, and only that member can be activated or cancelled with it.
#[test]
fn a_pending_record_works_for_its_own_member_only() {
    let mut p = anchored();
    p.set_admission_delay(60);
    let early = node_registration(&mut p, "matured");
    early.queue(&mut p);
    p.env.advance_seconds(60);
    let late = node_registration(&mut p, "not-matured");
    late.queue(&mut p);
    let provider = provider_registration(&mut p, "waiting-provider");
    provider.queue(&mut p);
    let caller = p.env.keypair();

    let ix = p.activate_addition_ix(
        &caller.pubkey(),
        &early.key.x,
        &early.owner.pubkey(),
        late.member,
        true,
    );
    let err = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&err, MolphaError::InvalidNodeAccount);
    let ix = p.activate_addition_ix(
        &caller.pubkey(),
        &early.key.x,
        &early.owner.pubkey(),
        provider.member,
        false,
    );
    let err = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&err, MolphaError::InvalidNodeAccount);
    let ix = p.cancel_addition_ix(
        &late.owner.pubkey(),
        &early.key.x,
        &early.owner.pubkey(),
        late.member,
        true,
    );
    let err = p.env.send_err(&[ix], &[&late.owner]);
    assert_molpha_error(&err, MolphaError::InvalidNodeAccount);

    // Neither member, and rent sent to someone else.
    let mut ix = p.activate_addition_ix(
        &caller.pubkey(),
        &early.key.x,
        &early.owner.pubkey(),
        early.member,
        true,
    );
    let node = ix.accounts.iter().position(|a| a.pubkey == early.member);
    ix.accounts[node.unwrap()].pubkey = molpha::ID;
    ix.accounts[node.unwrap()].is_writable = false;
    let err = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&err, MolphaError::ExactlyOneMember);
    let ix = p.activate_addition_ix(
        &caller.pubkey(),
        &early.key.x,
        &caller.pubkey(),
        early.member,
        true,
    );
    let err = p.env.send_err(&[ix], &[&caller]);
    assert_molpha_error(&err, MolphaError::InvalidRentReceiver);

    early.activate(&mut p, &caller).unwrap();
}

/// A stolen authority key can raise the delay but not switch it off in time to matter.
#[test]
fn the_delay_rises_at_once_and_falls_only_after_itself() {
    let mut p = anchored();
    let authority = p.authority.insecure_clone();
    let stranger = p.env.keypair();
    let ix = p.set_admission_delay_ix(&stranger.pubkey(), 1);
    let err = p.env.send_err(&[ix], &[&stranger]);
    assert_anchor_error(&err, anchor_lang::error::ErrorCode::ConstraintHasOne);
    let ix = p.set_admission_delay_ix(&authority.pubkey(), MAX_ADMISSION_DELAY_SECONDS + 1);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::InvalidAdmissionDelay);

    p.set_admission_delay(1_000);
    let queued = node_registration(&mut p, "keeps-its-time");
    queued.queue(&mut p);
    let matures_at = p.env.unix_timestamp() + 1_000;

    let now = p.env.unix_timestamp();
    let meta = p.set_admission_delay(0);
    let event: AdmissionDelaySet = only_event(&meta);
    assert_eq!(event.delay_seconds, 1_000);
    assert_eq!(
        (event.next_delay_seconds, event.next_effective_at),
        (0, now + 1_000)
    );
    p.env.warp_to(now + 999);
    let r = node_registration(&mut p, "still-delayed");
    let err = p
        .env
        .send_err(std::slice::from_ref(&r.ix), &[&authority, &r.owner]);
    assert_molpha_error(&err, MolphaError::PendingAdditionMismatch);
    p.env.warp_to(now + 1_000);
    p.env
        .send_ok(std::slice::from_ref(&r.ix), &[&authority, &r.owner]);

    // Neither change moved the member that was already waiting.
    let pending: PendingAddition = p.env.get(&pda::pending_addition(&queued.key.x));
    assert_eq!(pending.matures_at, matures_at);
    queued.activate(&mut p, &stranger).unwrap();
    let policy: AdmissionPolicy = p.env.get(&pda::admission_policy());
    assert_eq!(policy.current(p.env.unix_timestamp()), 0);
}

// ---------------------------------------------------------------------------
// limits
// ---------------------------------------------------------------------------

#[test]
fn a_delayed_registration_fits_a_legacy_packet() {
    let mut p = anchored();
    p.set_admission_delay(60);
    for r in [
        node_registration(&mut p, "size-node"),
        provider_registration(&mut p, "size-provider"),
    ] {
        let authority = p.authority.insecure_clone();
        let size = p.env.transaction_size(
            &[set_compute_unit_limit(600_000), r.delayed_ix()],
            &[&authority, &r.owner],
        );
        println!("register_node, delayed: {size} bytes");
        assert!(size <= PACKET_DATA_SIZE);
    }
}

/// What the chain adds to a publish. The hashes cover both full tables whatever the registry
/// holds, so this does not grow with it.
#[test]
fn the_root_chain_costs_a_bounded_amount_of_compute() {
    let measure = |anchor: bool| {
        let mut p = with_signer();
        if anchor {
            p.init_registry_head();
        }
        let owner = p.nodes[0].owner.insecure_clone();
        let ix = p.deactivate_node_ix(0, &owner.pubkey());
        p.env.send_ok(&[ix], &[&owner]).compute_units_consumed
    };
    let (without, with) = (measure(false), measure(true));
    println!("deactivate_node: {without} CU without a root chain, {with} CU with it");
    assert!(with - without < 60_000, "{} CU", with - without);
}

/// A full registry: the heaviest publish there is, on the default heap.
#[test]
fn a_full_registry_still_publishes_with_a_root() {
    let mut p = Protocol::start();
    p.register_nodes("full-sync", 64);
    p.register_molpha_signer(key("molpha-signer"));
    p.init_registry_head();
    let mirror = mirror_at(&p, p.current_version());
    p.add_active_providers("full-sync-providers", 191);
    assert_eq!(p.env.registry(p.current_version()).live_slots().len(), 256);

    let owner = p.nodes[3].owner.insecure_clone();
    let mut ixs = p.registry_extend_ixs(&owner.pubkey(), 256);
    ixs.push(p.deactivate_node_ix(3, &owner.pubkey()));
    let meta = p.env.send_ok(&ixs, &[&owner]);
    println!(
        "deactivate_node, 256 members, default heap: {} CU",
        meta.compute_units_consumed
    );
    follow(&p, mirror);
}
