//! The root chain, the provider log and the admission delay.
//!
//! The oracles are `MirrorState` and `ProviderLog` in `molpha_verifier::registry_sync`, the
//! reference for the EVM and Starknet mirrors. [`follow`] and [`follow_log`] do what a relayer
//! does: they rebuild each version's preimage and each log entry from public accounts and apply
//! them. A version or an entry the mirror refuses, or whose root differs, would leave every
//! deployed mirror stuck.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use anchor_lang::solana_program::instruction::Instruction;
use molpha::error::MolphaError;
use molpha::events::{
    AdditionCancelled, AdditionQueued, AdmissionDelaySet, NodeRegistered, ProviderKeyAdded,
    ProviderKeyRevoked, ProviderRegistered, RedundancyBufferStaged, RegistryAnchored,
    RegistryUpdated, RegistryVersionReason,
};
use molpha::instructions::UpdateConfigArgs;
use molpha::state::{
    EquivocationEvidence, Member, MemberEndpoint, MemberKind, MemberStatus, OffenceKind,
    MAX_ADMISSION_DELAY_SECONDS,
};
use molpha_tests::crypto::{self, NodeKey};
use molpha_tests::env::{
    assert_anchor_error, assert_molpha_error, custom_error_code, events, only_event,
    set_compute_unit_limit,
};
use molpha_tests::pda;
use molpha_tests::scenario::{update_config_ix, Duty, Protocol};
use molpha_verifier::registry_sync::{
    provider_log_anchor, registry_anchor, MirrorState, ProviderEntry, ProviderLog,
    RegistryPreimage, SlotKey, SlotWrite, EMPTY_KEY,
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

/// The root `version` extends: the previous snapshot's, or this program's anchor value.
fn previous_root(p: &Protocol, version: u32) -> [u8; 32] {
    match p.env.registry(version - 1).root {
        root if root == [0; 32] => registry_anchor(&molpha::ID.to_bytes()),
        root => root,
    }
}

/// A mirror deployed from `version`, which must have a root.
fn mirror_at(p: &Protocol, version: u32) -> MirrorState {
    let snapshot = p.env.registry(version);
    let mirror = MirrorState::new(
        &previous_root(p, version),
        version,
        snapshot.active_from as u64,
        snapshot.min_signatures,
        &slot_keys(&snapshot.entries),
    )
    .expect("a mirror can be deployed from any version with a root");
    assert_eq!(mirror.root(), snapshot.root);
    mirror
}

/// Bring `mirror` to the current version, checking every root on the way.
fn follow(p: &Protocol, mut mirror: MirrorState) -> MirrorState {
    for version in mirror.version() + 1..=p.current_version() {
        let (before, after) = (p.env.registry(version - 1), p.env.registry(version));
        assert_eq!(after.version, version);
        assert_eq!(before.root, mirror.root());
        let preimage = RegistryPreimage {
            version,
            published_at: after.active_from as u64,
            min_signatures: after.min_signatures,
            node_writes: writes(&before.entries, &after.entries),
        };
        mirror = mirror
            .apply(&RegistryPreimage::decode(&preimage.encode()).unwrap())
            .unwrap_or_else(|e| panic!("a mirror refuses version {version}: {e:?}"));
        assert_eq!(mirror.root(), after.root, "root of version {version}");
    }
    let state = p.registry_state();
    assert_eq!(state.current_version, mirror.version());
    assert_eq!(state.root, mirror.root());
    mirror
}

/// The provider log, rebuilt from the `ProviderKey` accounts alone: each holds its own two entries
/// and where they stand.
fn follow_log(p: &Protocol) -> ProviderLog {
    let state = p.registry_state();
    let mut entries = Vec::new();
    for key_id in 1..state.next_provider_key_id {
        let record = p.provider_key(key_id);
        assert_eq!(record.key_id, key_id);
        let mut key = EMPTY_KEY;
        key[..32].copy_from_slice(&record.x);
        key[32..].copy_from_slice(&record.y);
        entries.push((
            record.added_seq,
            ProviderEntry::Add {
                key_id,
                active_from: record.active_from as u64,
                member_id: record.member_id,
                key,
            },
        ));
        assert_eq!(record.revoked_seq == 0, record.revoked_at == 0);
        if record.revoked_seq != 0 {
            entries.push((
                record.revoked_seq,
                ProviderEntry::Revoke {
                    key_id,
                    revoked_at: record.revoked_at as u64,
                },
            ));
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);

    let mut log = ProviderLog::new(&molpha::ID.to_bytes());
    for (i, (seq, entry)) in entries.iter().enumerate() {
        assert_eq!(*seq as usize, i + 1, "the log has no gaps");
        log.apply(&ProviderEntry::decode(&entry.encode()).unwrap())
            .unwrap_or_else(|e| panic!("a mirror refuses entry {seq}: {e:?}"));
    }
    assert_eq!(log.entries(), state.provider_log_seq);
    assert_eq!(log.root(), state.provider_log_root);
    log
}

fn anchored() -> Protocol {
    let mut p = Protocol::builder().min_availability_samples(3).start();
    p.register_nodes("registry-sync", NODES);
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

/// A registration of a node or a provider, not sent yet.
struct Registration {
    owner: Keypair,
    key: NodeKey,
    member: anchor_lang::prelude::Pubkey,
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
        member: pda::member(p.next_member_id()),
        owner,
        key,
        ix,
    }
}

fn provider_registration(p: &mut Protocol, domain: &str) -> Registration {
    let pending = p.prepare_provider(key(domain));
    Registration {
        member: pda::member(pending.id),
        owner: pending.authority,
        key: pending.key,
        ix: pending.ix,
    }
}

impl Registration {
    fn send(&self, p: &mut Protocol) -> litesvm::types::TransactionMetadata {
        let authority = p.authority.insecure_clone();
        p.env
            .send_ok(std::slice::from_ref(&self.ix), &[&authority, &self.owner])
    }

    fn activate(&self, p: &mut Protocol, caller: &Keypair) -> litesvm::types::TransactionResult {
        let ix = p.activate_addition_ix(&caller.pubkey(), self.member);
        p.env.send(&[ix], &[caller])
    }

    fn cancel(&self, p: &mut Protocol, caller: &Keypair) -> litesvm::types::TransactionResult {
        let ix = p.cancel_addition_ix(&caller.pubkey(), self.member);
        p.env.send(&[ix], &[caller])
    }
}

// ---------------------------------------------------------------------------
// the anchor
// ---------------------------------------------------------------------------

/// Nodes read `current_version` and `root` from these offsets, on a deployed `REGISTRY_SOURCE`
/// that cannot change.
#[test]
fn the_head_root_keeps_its_byte_layout() {
    let p = anchored();
    let data = p.env.account_data(&pda::registry_state());
    let root = p.env.registry(p.current_version()).root;
    assert_eq!(
        pda::registry_state(),
        anchor_lang::prelude::Pubkey::find_program_address(&[b"molpha_registry"], &molpha::ID).0
    );
    assert_ne!(root, [0; 32]);
    assert_eq!(data[8..12], p.current_version().to_le_bytes());
    assert_eq!(data[12..44], root);
}

/// The sync source for providers reads the log's root the same way.
#[test]
fn the_provider_log_root_keeps_its_byte_layout() {
    let mut p = Protocol::builder().without_molpha_signer().start();
    let data = p.env.account_data(&pda::registry_state());
    assert_eq!(data[44..76], provider_log_anchor(&molpha::ID.to_bytes()));
    p.register_molpha_signer(key("molpha-signer"));
    let data = p.env.account_data(&pda::registry_state());
    assert_eq!(data[44..76], follow_log(&p).root());
}

/// The first node starts the chain, so every version but the empty genesis one has a root.
#[test]
fn the_first_node_starts_the_chain_from_the_programs_anchor_value() {
    let mut p = Protocol::start();
    let genesis = p.env.registry(0);
    assert_eq!((genesis.root, genesis.min_signatures), ([0; 32], 0));
    assert_eq!(p.registry_state().root, [0; 32]);

    let node = node_registration(&mut p, "first-node");
    let meta = node.send(&mut p);
    let mirror = mirror_at(&p, 1);
    let snapshot = p.env.registry(1);
    let event: RegistryAnchored = only_event(&meta);
    assert_eq!((event.version, event.root), (1, mirror.root()));
    assert_eq!(event.previous_root, registry_anchor(&molpha::ID.to_bytes()));
    assert_eq!(event.min_signatures, p.config().min_signers);
    assert_eq!(event.published_at, snapshot.active_from as u64);

    let node = node_registration(&mut p, "second-node");
    let meta = node.send(&mut p);
    assert!(events::<RegistryAnchored>(&meta).is_empty());
    follow(&p, mirror);
}

/// The Molpha signer's first key starts the provider log.
#[test]
fn the_molpha_signer_starts_the_provider_log() {
    let mut p = Protocol::builder().without_molpha_signer().start();
    assert_eq!(p.registry_state().provider_log_seq, 0);
    let meta = p.register_molpha_signer(key("molpha-signer"));
    assert_eq!((p.current_version(), p.next_member_id()), (0, 1));
    let event: ProviderRegistered = only_event(&meta);
    assert_eq!(event.id, 0);
    let event: ProviderKeyAdded = only_event(&meta);
    assert_eq!((event.key_id, event.provider_id, event.seq), (1, 0, 1));
    assert_eq!(event.active_from, p.env.unix_timestamp());
    let log = follow_log(&p);
    assert_eq!(event.provider_log_root, log.root());
    let signer = p.molpha_signer.as_ref().unwrap();
    assert_eq!(log.key(1).unwrap().x, signer.key.x);
}

// ---------------------------------------------------------------------------
// the Molpha signer
// ---------------------------------------------------------------------------

#[test]
fn the_molpha_signer_is_the_first_member_and_the_only_one() {
    let mut p = Protocol::builder().without_molpha_signer().start();
    let authority = p.authority.insecure_clone();
    for r in [
        node_registration(&mut p, "too-early-node"),
        provider_registration(&mut p, "too-early-provider"),
    ] {
        let err = p.env.send_err(&[r.ix], &[&authority, &r.owner]);
        assert_molpha_error(&err, MolphaError::MolphaSignerMissing);
    }
    assert_eq!((p.current_version(), p.next_member_id()), (0, 0));

    p.register_molpha_signer(key("molpha-signer"));
    let owner = p.env.keypair();
    let p2p = p.p2p_key();
    let args = p.molpha_signer_args(&owner.pubkey(), &key("another-signer"), p2p);
    let ix = p.register_provider_ix(&owner.pubkey(), &args);
    let err = p.env.send_err(&[ix], &[&authority, &owner]);
    assert_molpha_error(&err, MolphaError::MolphaSignerAlreadyRegistered);
}

#[test]
fn the_molpha_signer_registers_with_the_authority_and_a_valid_proof() {
    let mut p = Protocol::builder().without_molpha_signer().start();
    let (signer, stranger) = (p.env.keypair(), p.env.keypair());
    let authority = p.authority.insecure_clone();
    let p2p = p.p2p_key();
    let args = p.molpha_signer_args(&signer.pubkey(), &key("molpha-signer"), p2p);

    let mut ix = p.register_provider_ix(&signer.pubkey(), &args);
    ix.accounts[0].pubkey = stranger.pubkey();
    let err = p.env.send_err(&[ix], &[&stranger, &signer]);
    assert_anchor_error(&err, anchor_lang::error::ErrorCode::ConstraintHasOne);

    // The proof is bound to the authority that registers the key.
    let ix = p.register_provider_ix(&stranger.pubkey(), &args);
    let err = p.env.send_err(&[ix], &[&authority, &stranger]);
    assert_molpha_error(&err, MolphaError::InvalidPoP);

    let mut wrong = args.clone();
    wrong.endpoint = MemberEndpoint::MolphaSigner { p2p_key: [0; 32] };
    let ix = p.register_provider_ix(&signer.pubkey(), &wrong);
    let err = p.env.send_err(&[ix], &[&authority, &signer]);
    assert_molpha_error(&err, MolphaError::InvalidP2pKey);

    let ix = p.register_provider_ix(&signer.pubkey(), &args);
    p.env.send_ok(&[ix], &[&authority, &signer]);
}

#[test]
fn the_molpha_signer_rotates_but_never_leaves() {
    let mut p = anchored();
    let version = p.current_version();
    let authority = p.molpha_signer.as_ref().unwrap().authority.insecure_clone();
    let ix = p.eject_provider_ix(&authority.pubkey(), 0);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::MolphaSignerNotRemovable);

    // Nor can it be left without a key.
    let ix = p.revoke_provider_key_ix(&authority.pubkey(), 0, 1);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::LastProviderKey);

    let meta = p.rotate_molpha_signer_key(key("molpha-signer-2"));
    let log = follow_log(&p);
    let signer = p.molpha_signer.as_ref().unwrap();
    assert_eq!(signer.key_id, 2);
    assert_eq!(log.key(2).unwrap().x, signer.key.x);
    assert_eq!(p.member(0).provider_key_ids, [0, 2]);
    let event: ProviderKeyRevoked = only_event(&meta);
    assert_eq!((event.key_id, event.provider_id, event.seq), (1, 0, 3));
    assert_eq!(event.provider_log_root, log.root());
    assert_eq!(p.current_version(), version, "no registry version");
}

/// A delay set before the first member applies to it as to any other. No provider key is recorded
/// before its own, and it cannot be cancelled, which would leave the protocol without a signer.
#[test]
fn a_delayed_molpha_signer_still_comes_first() {
    let mut p = Protocol::builder().without_molpha_signer().start();
    p.set_admission_delay(60);
    let authority = p.authority.insecure_clone();
    let early = provider_registration(&mut p, "ahead-of-the-signer");
    let err = p.env.send_err(&[early.ix], &[&authority, &early.owner]);
    assert_molpha_error(&err, MolphaError::MolphaSignerMissing);

    p.register_molpha_signer(key("molpha-signer"));
    assert_eq!(p.member(0).status, MemberStatus::Pending);
    let provider = provider_registration(&mut p, "behind-the-signer");
    provider.send(&mut p);
    let ix = p.cancel_addition_ix(&authority.pubkey(), pda::member(0));
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::MolphaSignerNotRemovable);

    p.env.advance_seconds(60);
    let caller = p.env.keypair();
    let err = provider.activate(&mut p, &caller).unwrap_err();
    assert_molpha_error(&err, MolphaError::MolphaSignerMissing);
    assert_eq!(p.registry_state().provider_log_seq, 0);

    let ix = p.activate_addition_ix(&caller.pubkey(), pda::member(0));
    p.env.send_ok(&[ix], &[&caller]);
    provider.activate(&mut p, &caller).unwrap();
    let log = follow_log(&p);
    assert_eq!(log.key(1).unwrap().member_id, 0);
    assert_eq!(log.key(2).unwrap().x, provider.key.x);
}

/// Settings can change before the first node. There is no version to publish yet; the first one
/// takes them.
#[test]
fn policy_set_before_the_first_node_applies_to_it() {
    let mut p = Protocol::start();
    let min_signers = p.config().min_signers + 1;
    let meta = set_min_signers(&mut p, min_signers);
    assert!(events::<RegistryUpdated>(&meta).is_empty());
    let authority = p.authority.insecure_clone();
    let buffer = p.env.registry(0).redundancy_buffer + 1;
    let ix = p.update_registry_policy_ix(&authority.pubkey(), buffer);
    p.env.send_ok(&[ix], &[&authority]);
    assert_eq!(p.current_version(), 0);

    p.register_nodes("policy-first", 1);
    let first = p.env.registry(1);
    assert_eq!(
        (first.min_signatures, first.redundancy_buffer),
        (min_signers, buffer)
    );
    mirror_at(&p, 1);
}

// ---------------------------------------------------------------------------
// one account for every kind
// ---------------------------------------------------------------------------

/// Only a node locks a deposit, earns rewards or is reinstated, whatever state another kind is in.
#[test]
fn node_only_instructions_refuse_the_other_kinds() {
    let mut p = anchored();
    let index = p.register_provider(key("kind-provider"));
    let gateway = p.register_gateway();
    let provider = p.providers[index].pda;
    let owner = p.providers[index].authority.insecure_clone();
    p.fund_usdc(&owner.pubkey(), 0);
    // States and balances no instruction gives a provider, so that only the kind stops them.
    let refuse = |p: &mut Protocol, status: MemberStatus, ix: Instruction| {
        p.overwrite_node(&provider, |m| {
            m.status = status;
            m.locked_amount = 1;
            m.claimable_rewards = 1;
        });
        let err = p.env.send_err(&[ix], &[&owner]);
        assert_molpha_error(&err, MolphaError::MemberKindMismatch);
    };
    let ix = p.claim_member_rewards_ix(&owner.pubkey(), provider);
    refuse(&mut p, MemberStatus::Active, ix);
    let ix = p.withdraw_member_deposit_ix(&owner.pubkey(), provider);
    refuse(&mut p, MemberStatus::Deactivated, ix);
    let ix = p.reinstate_member_ix(&owner.pubkey(), provider, p.current_version() + 1);
    refuse(&mut p, MemberStatus::Frozen, ix);
    p.overwrite_node(&provider, |m| {
        m.status = MemberStatus::Active;
        m.locked_amount = 0;
        m.claimable_rewards = 0;
    });

    // Slashing takes the guilty nodes' accounts from the caller, too.
    let victim = p.nodes[0].pda;
    let epoch = p.run_epoch_missing(&gateway, &victim, 3);
    let reporter = p.reporter();
    let mut ix = p.slash_inactivity_ix(&reporter.pubkey(), epoch, &victim);
    for account in &mut ix.accounts {
        if account.pubkey == victim {
            account.pubkey = provider;
        }
    }
    p.env.send_err(&[ix], &[&reporter]);
    assert_eq!(p.member(p.providers[index].id).status, MemberStatus::Active);
}

/// Nobody acts on another member's account, and an endpoint is of its member's kind.
#[test]
fn members_are_told_apart_by_their_authority_and_kind() {
    let mut p = anchored();
    let index = p.register_provider(key("apart-provider"));
    let provider = p.providers[index].pda;
    let node_owner = p.nodes[0].owner.insecure_clone();
    let (id, key_id) = (p.providers[index].id, p.providers[index].key_id);
    let proof = p.providers[index].new_key_proof(&key("apart-rotation"));
    let p2p_key = p.p2p_key();
    p.fund_usdc(&node_owner.pubkey(), 0);
    for ix in [
        p.deactivate_member_ix(&node_owner.pubkey(), provider),
        p.add_provider_key_ix(&node_owner.pubkey(), id, key_id, proof),
        p.revoke_provider_key_ix(&node_owner.pubkey(), id, key_id),
        p.update_endpoint_raw_ix(
            &node_owner.pubkey(),
            provider,
            MemberEndpoint::Provider { p2p_key },
        ),
        p.claim_member_rewards_ix(&node_owner.pubkey(), p.nodes[1].pda),
        p.withdraw_member_deposit_ix(&node_owner.pubkey(), p.nodes[1].pda),
    ] {
        let err = p.env.send_err(&[ix], &[&node_owner]);
        assert_molpha_error(&err, MolphaError::UnauthorizedNodeAuthority);
    }

    let node = MemberEndpoint::Node {
        ip: [127, 0, 0, 1],
        port: 1,
    };
    let provider_owner = p.providers[index].authority.insecure_clone();
    let signer_owner = p.molpha_signer.as_ref().unwrap().authority.insecure_clone();
    for (owner, member, endpoint) in [
        (
            &node_owner,
            p.nodes[0].pda,
            MemberEndpoint::Provider { p2p_key },
        ),
        (&provider_owner, provider, node),
        (
            &provider_owner,
            provider,
            MemberEndpoint::MolphaSigner { p2p_key },
        ),
        (
            &signer_owner,
            pda::member(0),
            MemberEndpoint::Provider { p2p_key },
        ),
    ] {
        let ix = p.update_endpoint_raw_ix(&owner.pubkey(), member, endpoint);
        let err = p.env.send_err(&[ix], &[owner]);
        assert_molpha_error(&err, MolphaError::MemberKindMismatch);
    }
    let ix = p.update_endpoint_raw_ix(
        &signer_owner.pubkey(),
        pda::member(0),
        MemberEndpoint::MolphaSigner { p2p_key },
    );
    p.env.send_ok(&[ix], &[&signer_owner]);
    assert_eq!(p.member(0).p2p_key, p2p_key);
}

/// One counter numbers every kind, and one owner can hold several members.
#[test]
fn member_ids_are_shared_and_an_owner_can_hold_several() {
    let mut p = anchored();
    let id = p.next_member_id();
    assert_eq!(id as usize, 1 + NODES);
    let owner = p.env.keypair();
    let deposit = p.args.minimum_node_deposit;
    p.fund_usdc(&owner.pubkey(), deposit * 2);
    let authority = p.authority.insecure_clone();
    for (i, domain) in ["several-0", "several-1"].into_iter().enumerate() {
        let args = p.register_node_args(&owner.pubkey(), &key(domain), [0x52; 32], 9_700);
        let ix = p.register_node_ix(&owner.pubkey(), &args, &authority.pubkey());
        p.env.send_ok(&[ix], &[&authority, &owner]);
        let member = p.member(id + i as u32);
        assert_eq!((member.id, member.kind), (id + i as u32, MemberKind::Node));
        assert_eq!(usize::from(member.slot), NODES + i);
    }
    let index = p.register_provider(key("shared-ids"));
    assert_eq!(p.providers[index].id, id + 2);
    assert_eq!(p.member(id + 2).kind, MemberKind::Provider);

    // Leaving with one of them does not touch the other.
    let ix = p.deactivate_member_ix(&owner.pubkey(), pda::member(id));
    p.env.send_ok(&[ix], &[&owner]);
    assert_eq!(p.member(id).status, MemberStatus::Deactivated);
    assert_eq!(p.member(id + 1).status, MemberStatus::Active);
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
    p.env.advance_seconds(30);
    p.rotate_node_key(1, key("rotated-node"));
    deactivate(&mut p, 2);
    // The hole is taken again.
    p.register_nodes("registry-sync-refill", 1);
    set_min_signers(&mut p, 4);
    assert_eq!(p.current_version(), start + 7);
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

    assert_eq!(p.current_version(), start + 9);
    let end = follow(&p, middle);
    assert_eq!(end, follow(&p, anchor));
    assert_eq!(end.min_signatures(), 4);

    // A mirror deployed late reaches the same state.
    assert_eq!(end.root(), mirror_at(&p, p.current_version()).root());
    assert_eq!(end.root(), follow(&p, mirror_at(&p, start + 5)).root());
}

/// The log follows every way a key is added or revoked, and none of them publishes a version.
#[test]
fn a_mirror_follows_every_change_to_a_provider_key() {
    let mut p = anchored();
    let version = p.current_version();
    let first = p.register_provider(key("log-first"));
    let second = p.register_provider(key("log-second"));
    p.env.advance_seconds(30);
    // The planned way: a second key, then the end of the old one.
    p.add_provider_key(first, key("log-first-2"));
    follow_log(&p);
    p.env.advance_seconds(3_600);
    let old = p.providers[first].older_keys[0].0;
    p.revoke_provider_key(first, old);
    // A stolen key: both at once.
    p.rotate_provider_key(second, key("log-second-2"));
    p.add_molpha_signer_key(key("log-signer-2"));
    // Leaving revokes both keys of a provider that has two.
    p.add_provider_key(first, key("log-first-3"));
    p.eject_provider(first);
    let log = follow_log(&p);
    // Three registrations, four additions and four revocations.
    assert_eq!(log.entries(), 11);
    assert_eq!(p.current_version(), version);

    let now = p.env.unix_timestamp() as u64;
    for key_id in 1..p.next_provider_key_id() {
        let record = p.provider_key(key_id);
        let mirrored = log.key(key_id).unwrap();
        assert_eq!((mirrored.x, mirrored.y), (record.x, record.y));
        assert_eq!(mirrored.member_id, record.member_id);
        assert!(record.active_from as u64 <= now);
    }
}

/// The caller cannot publish off the chain: every publishing instruction pins the registry state,
/// which holds the head root and the admission delay, and the snapshots.
#[test]
fn a_version_cannot_be_published_around_the_chain() {
    let refuse = |p: &mut Protocol, name: &str, ix: &Instruction, signers: &[&Keypair]| {
        let next = p.current_version() + 1;
        // A foreign account is refused by its owner, before its address is compared.
        let seeds = anchor_lang::error::ErrorCode::ConstraintSeeds;
        let foreign = anchor_lang::error::ErrorCode::AccountOwnedByWrongProgram;
        for (account, expected) in [
            (pda::registry_state(), foreign),
            (pda::registry(next - 1), foreign),
            (pda::registry(next), seeds),
        ] {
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
                u32::from(expected),
                "{name}: {account}"
            );
        }
        assert_eq!(p.current_version() + 1, next, "{name}");
    };

    let mut p = Protocol::start();
    let authority = p.authority.insecure_clone();
    p.register_nodes("around-the-chain", 8);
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
    p.set_admission_delay(1);
    node.send(&mut p);
    p.env.advance_seconds(1);
    let caller = p.env.keypair();
    let ix = p.activate_addition_ix(&caller.pubkey(), node.member);
    refuse(&mut p, "activate_addition", &ix, &[&caller]);
}

/// The same for the provider log. The number of the next key comes from the registry state, so a
/// record cannot be written anywhere else either.
#[test]
fn a_provider_key_cannot_be_changed_around_the_log() {
    let mut p = Protocol::builder().without_molpha_signer().start();
    let authority = p.authority.insecure_clone();
    let refuse = |p: &mut Protocol, name: &str, ix: &Instruction, signers: &[&Keypair], new| {
        let before = p.registry_state();
        let seeds = anchor_lang::error::ErrorCode::ConstraintSeeds;
        let foreign = anchor_lang::error::ErrorCode::AccountOwnedByWrongProgram;
        let mut accounts = vec![(pda::registry_state(), foreign)];
        if new {
            accounts.push((pda::provider_key(before.next_provider_key_id), seeds));
        }
        for (account, expected) in accounts {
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
                u32::from(expected),
                "{name}: {account}"
            );
        }
        let after = p.registry_state();
        assert_eq!(after.provider_log_root, before.provider_log_root, "{name}");
    };

    let signer = p.env.keypair();
    let p2p = p.p2p_key();
    let args = p.molpha_signer_args(&signer.pubkey(), &key("molpha-signer"), p2p);
    let ix = p.register_provider_ix(&signer.pubkey(), &args);
    refuse(&mut p, "signer", &ix, &[&authority, &signer], true);
    p.register_molpha_signer(key("molpha-signer"));

    let r = provider_registration(&mut p, "around-provider");
    refuse(&mut p, "provider", &r.ix, &[&authority, &r.owner], true);
    let index = p.register_provider(key("around-provider-2"));
    let owner = p.providers[index].authority.insecure_clone();
    let (id, key_id) = (p.providers[index].id, p.providers[index].key_id);
    let proof = p.providers[index].new_key_proof(&key("around-new-key"));
    let ix = p.add_provider_key_ix(&owner.pubkey(), id, key_id, proof);
    refuse(&mut p, "add_provider_key", &ix, &[&owner], true);
    p.add_provider_key(index, key("around-new-key"));
    let ix = p.revoke_provider_key_ix(&owner.pubkey(), id, key_id);
    refuse(&mut p, "revoke_provider_key", &ix, &[&owner], false);
    let ix = p.eject_provider_ix(&owner.pubkey(), id);
    refuse(&mut p, "deactivate_node", &ix, &[&owner], false);

    p.set_admission_delay(1);
    let r = provider_registration(&mut p, "around-delayed");
    r.send(&mut p);
    p.env.advance_seconds(1);
    let caller = p.env.keypair();
    let ix = p.activate_addition_ix(&caller.pubkey(), r.member);
    refuse(&mut p, "activate_addition", &ix, &[&caller], true);
    follow_log(&p);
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
        let node: Member = p.env.get(&p.nodes[bit].pda);
        assert_eq!(
            (node.status, node.locked_amount),
            (MemberStatus::Tombstoned, 0)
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
    assert_eq!(after.entries, before.entries);
    assert_eq!(after.redundancy_buffer, before.redundancy_buffer);
    let event: RegistryUpdated = only_event(&meta);
    assert_eq!(event.new_version, version + 1);
    assert!(matches!(event.reason, RegistryVersionReason::PolicyChanged));
    assert_eq!(usize::from(event.node_count), NODES);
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
        let ix = p.update_registry_policy_ix(&authority.pubkey(), buffer);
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
    assert_eq!(p.registry_state().staged_redundancy_buffer, 0);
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
    assert_eq!(p.registry_state().staged_redundancy_buffer, 0);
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
fn without_a_delay_a_node_is_published_at_once() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    for configured in [false, true] {
        if configured {
            p.set_admission_delay(0);
        }
        let r = node_registration(&mut p, &format!("no-delay-{configured}"));
        let version = p.current_version();
        let meta = r.send(&mut p);
        assert_eq!(p.current_version(), version + 1);
        assert!(events::<AdditionQueued>(&meta).is_empty());
        let member: Member = p.env.get(&r.member);
        assert_eq!(member.status, MemberStatus::Active);
    }
    follow(&p, mirror);
}

#[test]
fn a_delayed_member_waits_and_then_anyone_activates_it() {
    let mut p = anchored();
    let mirror = mirror_at(&p, p.current_version());
    p.set_admission_delay(3_600);
    let stranger = p.env.keypair();

    for kind in [MemberKind::Node, MemberKind::Provider] {
        let r = if kind == MemberKind::Node {
            node_registration(&mut p, "delayed-node")
        } else {
            provider_registration(&mut p, "delayed-provider")
        };
        let version = p.current_version();
        let now = p.env.unix_timestamp();
        let meta = r.send(&mut p);
        assert_eq!(p.current_version(), version);
        assert!(!p.env.account_exists(&pda::registry(version + 1)));
        // The key of a waiting provider is in its `Member` and nowhere else.
        assert!(!p.env.account_exists(&pda::provider_key(2)));
        assert_eq!(p.registry_state().provider_log_seq, 1);
        let member: Member = p.env.get(&r.member);
        assert_eq!((member.x, member.y), (r.key.x, r.key.y));
        assert_eq!((member.kind, member.status), (kind, MemberStatus::Pending));
        assert_eq!(
            (member.slot, member.matures_at),
            (Member::NO_SLOT, now + 3_600)
        );
        let event: AdditionQueued = only_event(&meta);
        assert_eq!(
            (event.member, event.id, event.kind),
            (r.member, member.id, kind)
        );
        assert_eq!(event.matures_at, now + 3_600);
        assert_eq!((event.pubkey_x, event.pubkey_y), (r.key.x, r.key.y));
        assert_eq!(event.authority, r.owner.pubkey());
        if kind == MemberKind::Node {
            assert_eq!(member.locked_amount, p.args.minimum_node_deposit);
        }

        p.env.warp_to(now + 3_599);
        let err = r.activate(&mut p, &stranger).unwrap_err();
        assert_molpha_error(&err, MolphaError::AdditionNotMature);

        p.env.warp_to(now + 3_600);
        let meta = r.activate(&mut p, &stranger).unwrap();
        let member: Member = p.env.get(&r.member);
        assert_eq!(member.status, MemberStatus::Active);
        if kind == MemberKind::Node {
            assert_eq!(p.current_version(), version + 1);
            let snapshot = p.env.registry(version + 1);
            let slot = usize::from(snapshot.index_of(&r.member).unwrap());
            assert_eq!(snapshot.keys[slot], (r.key.x, r.key.y));
            assert_eq!(usize::from(member.slot), slot);
            let event: NodeRegistered = only_event(&meta);
            assert_eq!(event.registry_version, version + 1);
            assert_eq!((event.owner, event.id), (r.owner.pubkey(), member.id));
            assert_eq!(event.index as usize, slot);
        } else {
            assert_eq!(p.current_version(), version);
            let event: ProviderRegistered = only_event(&meta);
            assert_eq!(event.id, member.id);
            let event: ProviderKeyAdded = only_event(&meta);
            assert_eq!((event.key_id, event.provider_id), (2, member.id));
            assert_eq!((event.pubkey_x, event.pubkey_y), (r.key.x, r.key.y));
            // The key works from now on, not from the registration.
            assert_eq!(event.active_from, now + 3_600);
            assert_eq!(member.provider_key_ids, [2, 0]);
            assert_eq!((member.x, member.y), ([0; 32], [0; 32]));
        }
        let err = r.activate(&mut p, &stranger).unwrap_err();
        assert_molpha_error(&err, MolphaError::AdditionNotPending);
    }
    p.assert_solvent();
    follow(&p, mirror);
    follow_log(&p);
}

#[test]
fn a_waiting_member_can_do_nothing_else() {
    let mut p = anchored();
    p.set_admission_delay(3_600);
    let r = node_registration(&mut p, "waiting-node");
    r.send(&mut p);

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
    r.send(&mut p);
    let id = p.next_member_id() - 1;
    let ix = p.eject_provider_ix(&r.owner.pubkey(), id);
    let err = p.env.send_err(&[ix], &[&r.owner]);
    assert_molpha_error(&err, MolphaError::NodeNotActive);
    let proof = crypto::key_rotation_proof(&molpha::ID, &r.member, &r.key, &key("waiting-key"));
    let ix = p.add_provider_key_ix(&r.owner.pubkey(), id, 1, proof);
    let err = p.env.send_err(&[ix], &[&r.owner]);
    assert_molpha_error(&err, MolphaError::NodeNotActive);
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
        node.send(&mut p);
        let provider = provider_registration(&mut p, &format!("cancel-provider-{i}"));
        provider.send(&mut p);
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
            let err = r.activate(&mut p, &stranger).unwrap_err();
            assert_molpha_error(&err, MolphaError::AdditionNotPending);
        }
        assert_eq!(
            p.env.get::<Member>(&provider.member).status,
            MemberStatus::Deactivated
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
    queued.send(&mut p);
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
    r.send(&mut p);
    let member: Member = p.env.get(&r.member);
    assert_eq!(member.status, MemberStatus::Pending);
    assert_eq!(member.matures_at, now + 999 + 1_000);
    p.env.warp_to(now + 1_000);
    let r = node_registration(&mut p, "not-delayed");
    r.send(&mut p);
    assert_eq!(p.env.get::<Member>(&r.member).status, MemberStatus::Active);

    // Neither change moved the member that was already waiting.
    let member: Member = p.env.get(&queued.member);
    assert_eq!(member.matures_at, matures_at);
    queued.activate(&mut p, &stranger).unwrap();
    let delay = p.registry_state().admission_delay;
    assert_eq!(delay.current(p.env.unix_timestamp()), 0);
}

// ---------------------------------------------------------------------------
// limits
// ---------------------------------------------------------------------------

#[test]
fn a_registration_fits_a_legacy_packet() {
    let mut p = anchored();
    for r in [
        node_registration(&mut p, "size-node"),
        provider_registration(&mut p, "size-provider"),
    ] {
        let authority = p.authority.insecure_clone();
        let size = p.env.transaction_size(
            &[set_compute_unit_limit(600_000), r.ix],
            &[&authority, &r.owner],
        );
        println!("register_node: {size} bytes");
        assert!(size <= PACKET_DATA_SIZE);
    }
}

/// A full registry: the heaviest publish there is, on the default heap.
#[test]
fn a_full_registry_still_publishes_with_a_root() {
    let mut p = Protocol::start();
    p.register_nodes("full-sync", 64);
    let mirror = mirror_at(&p, p.current_version());

    let owner = p.nodes[3].owner.insecure_clone();
    let ix = p.deactivate_node_ix(3, &owner.pubkey());
    let meta = p.env.send_ok(&[ix], &[&owner]);
    println!(
        "deactivate_node, 64 nodes, default heap: {} CU",
        meta.compute_units_consumed
    );
    follow(&p, mirror);
}
