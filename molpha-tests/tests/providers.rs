//! Providers: registration through `register_node`, ejection, and what a provider's signature does
//! and does not do. A provider co-signs the aggregate, and the attestation names its key by number;
//! it counts toward the quorum like a node (at most one per attestation, so a provider round is
//! `required - 1` nodes plus the provider). It is never part of the registry, the selection, a
//! credit or a punishment. `provider_keys.rs` covers adding and revoking keys.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use molpha::error::MolphaError;
use molpha::events::{
    ProviderEjected, ProviderKeyAdded, ProviderKeyRevoked, ProviderP2pKeyUpdated,
    ProviderRegistered, RegistryUpdated,
};
use molpha::state::{Feed, KeyXClaim, Member, MemberKind, MemberStatus};
use molpha_tests::crypto::{self, NodeKey};
use molpha_tests::env::{assert_anchor_error, assert_molpha_error, events, only_event};
use molpha_tests::pda;
use molpha_tests::scenario::{Duty, Protocol};
use solana_keypair::Keypair;
use solana_signer::Signer;

const NODE_COUNT: usize = 8;
/// The first provider's member id: the Molpha signer and the nodes registered before it.
const FIRST_ID: u32 = 1 + NODE_COUNT as u32;
/// The first provider's key: key 1 is the Molpha signer's.
const FIRST_KEY: u32 = 2;

fn fresh_key(domain: &str) -> NodeKey {
    crypto::node_keys(domain, 1).remove(0)
}

fn protocol() -> Protocol {
    let mut p = Protocol::start();
    p.register_nodes("providers", NODE_COUNT);
    p
}

/// The key with the same x coordinate and the other parity: `-P`, whose secret is `n - k`.
fn negated(key: &NodeKey) -> NodeKey {
    NodeKey::from_secret(crypto::negate_mod_n(&key.secret))
}

/// A duty at the clock now, against the current version, with the default source.
fn live(p: &Protocol, required: u8) -> Duty {
    p.live_duty(required)
}

// ---------------------------------------------------------------------------
// registration: `register_node` with a provider endpoint
// ---------------------------------------------------------------------------

/// Send a provider registration signed by the protocol authority and the provider authority.
fn send_registration(
    p: &mut Protocol,
    authority: &Keypair,
    ix: anchor_lang::solana_program::instruction::Instruction,
) -> litesvm::types::TransactionResult {
    let protocol_authority = p.authority.insecure_clone();
    p.env.send(&[ix], &[&protocol_authority, authority])
}

#[test]
fn registering_records_the_provider_and_its_key_and_leaves_the_registry_alone() {
    let mut p = protocol();
    let key = fresh_key("register");
    let authority = p.env.keypair();
    let p2p = p.p2p_key();
    let args = p.register_provider_args(&authority.pubkey(), &key, p2p);
    assert_eq!(p.next_member_id(), FIRST_ID);
    let version = p.current_version();
    let deposits = p.node_deposit_balance();
    let ix = p.register_provider_ix(&authority.pubkey(), &args);
    let meta = send_registration(&mut p, &authority, ix).unwrap();

    let provider: Member = p.env.get(&pda::member(FIRST_ID));
    assert_eq!(provider.id, FIRST_ID);
    assert_eq!(provider.authority, authority.pubkey());
    assert_eq!(provider.p2p_key, p2p);
    assert_eq!(provider.status, MemberStatus::Active);
    assert_eq!(provider.key_rotated_at, 0);
    assert_eq!(provider.kind, MemberKind::Provider);
    assert_eq!(provider.locked_amount, 0);
    assert_eq!(provider.slot, Member::NO_SLOT);
    // Its key lives in its own account, and the member only names it.
    assert_eq!((provider.x, provider.y), ([0; 32], [0; 32]));
    assert_eq!(provider.provider_key_ids, [FIRST_KEY, 0]);
    let now = p.env.unix_timestamp();
    let record = p.provider_key(FIRST_KEY);
    assert_eq!((record.key_id, record.member_id), (FIRST_KEY, FIRST_ID));
    assert_eq!(record.xy(), (key.x, key.y));
    assert_eq!((record.active_from, record.revoked_at), (now, 0));
    assert_eq!((record.added_seq, record.revoked_seq), (2, 0));

    assert_eq!(p.current_version(), version, "no registry version");
    assert!(events::<RegistryUpdated>(&meta).is_empty());

    // The key's x is reserved for the provider, and no deposit was taken.
    let claim: KeyXClaim = p.env.get(&pda::key_x_claim(&key.x));
    assert_eq!(claim.owner, pda::member(FIRST_ID));
    assert_eq!(p.next_member_id(), FIRST_ID + 1);
    assert_eq!(p.next_provider_key_id(), FIRST_KEY + 1);
    assert_eq!(p.node_deposit_balance(), deposits);

    let event: ProviderRegistered = only_event(&meta);
    assert_eq!((event.id, event.authority), (FIRST_ID, authority.pubkey()));
    assert_eq!((event.p2p_key, event.registered_at), (p2p, now));
    let event: ProviderKeyAdded = only_event(&meta);
    assert_eq!((event.key_id, event.provider_id), (FIRST_KEY, FIRST_ID));
    assert_eq!((event.pubkey_x, event.pubkey_y), (key.x, key.y));
    assert_eq!((event.active_from, event.seq), (now, 2));
}

#[test]
fn registering_a_provider_needs_the_protocol_authority() {
    let mut p = protocol();
    let key = fresh_key("register-auth");
    let authority = p.env.keypair();
    let p2p = p.p2p_key();
    let args = p.register_provider_args(&authority.pubkey(), &key, p2p);
    let mut ix = p.register_provider_ix(&authority.pubkey(), &args);
    let impostor = p.env.keypair();
    ix.accounts[0].pubkey = impostor.pubkey();
    let failed = p.env.send_err(&[ix], &[&impostor, &authority]);
    assert_anchor_error(&failed, anchor_lang::error::ErrorCode::ConstraintHasOne);
    assert!(!p.env.account_exists(&pda::member(FIRST_ID)));
}

#[test]
fn provider_ids_are_assigned_in_order_and_never_reused() {
    let mut p = protocol();
    let a = p.register_provider(fresh_key("id-a"));
    let b = p.register_provider(fresh_key("id-b"));
    assert_eq!(
        (p.providers[a].id, p.providers[b].id),
        (FIRST_ID, FIRST_ID + 1)
    );

    // Ejecting frees no id, of a member or of a key: the next registration gets the one after.
    p.eject_provider(a);
    let c = p.register_provider(fresh_key("id-c"));
    assert_eq!(p.providers[c].id, FIRST_ID + 2);
    assert_eq!(
        [a, b, c].map(|i| p.providers[i].key_id),
        [FIRST_KEY, FIRST_KEY + 1, FIRST_KEY + 2]
    );
    assert_eq!(p.member(FIRST_ID).status, MemberStatus::Deactivated);
}

/// A provider proves possession with the node construction: `MOLPHA_NODE_POP_V1` over the node id
/// of the registering authority, its key and its salt.
#[test]
fn the_proof_of_possession_is_the_node_one_bound_to_the_registering_authority() {
    let mut p = protocol();
    let key = fresh_key("pop");
    let other_key = fresh_key("pop-other");
    let authority = p.env.keypair();
    let p2p = p.p2p_key();
    let args = p.register_provider_args(&authority.pubkey(), &key, p2p);

    // A proof made by someone who does not hold the key (the rogue-key case).
    let node_id = crypto::derive_node_id(
        &authority.pubkey(),
        &key.compressed,
        &args.registration_salt,
    );
    let mut forged = args.clone();
    (forged.pop_sig_r, forged.pop_sig_s) = crypto::sign_pop_with(
        &molpha::ID,
        &node_id,
        &key.compressed,
        &other_key.secret,
        &[7; 32],
    );
    let ix = p.register_provider_ix(&authority.pubkey(), &forged);
    let failed = send_registration(&mut p, &authority, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::InvalidPoP);

    // A genuine proof, replayed by another authority: the node id names the authority.
    let thief = p.env.keypair();
    let ix = p.register_provider_ix(&thief.pubkey(), &args);
    let failed = send_registration(&mut p, &thief, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::InvalidPoP);

    // The same proof under another salt.
    let mut resalted = args.clone();
    resalted.registration_salt[31] ^= 1;
    let ix = p.register_provider_ix(&authority.pubkey(), &resalted);
    let failed = send_registration(&mut p, &authority, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::InvalidPoP);

    // A zero salt is refused before the proof is checked, as for a node.
    let mut zero_salt = args.clone();
    zero_salt.registration_salt = [0; 32];
    let ix = p.register_provider_ix(&authority.pubkey(), &zero_salt);
    let failed = send_registration(&mut p, &authority, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::InvalidRegistrationSalt);

    assert_eq!(p.next_member_id(), FIRST_ID);
    assert!(!p.env.account_exists(&pda::member(FIRST_ID)));
    assert!(!p.env.account_exists(&pda::key_x_claim(&key.x)));
}

#[test]
fn a_key_that_is_not_a_curve_point_is_refused() {
    let mut p = protocol();
    let key = fresh_key("off-curve");
    let authority = p.env.keypair();
    let p2p = p.p2p_key();
    let mut args = p.register_provider_args(&authority.pubkey(), &key, p2p);
    args.secp256k1_pubkey_compressed[0] = 0x05;
    let ix = p.register_provider_ix(&authority.pubkey(), &args);
    let failed = send_registration(&mut p, &authority, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::PubkeyNotOnCurve);
}

#[test]
fn the_p2p_key_must_be_an_ed25519_point() {
    let mut p = protocol();
    let key = fresh_key("p2p");
    let authority = p.env.keypair();
    // All zeros is not a key, and neither is a 32-byte string that does not decompress.
    let not_a_point = (0u8..=255)
        .map(|y| {
            let mut bytes = [0u8; 32];
            bytes[0] = y;
            bytes
        })
        .find(|bytes| !anchor_lang::prelude::Pubkey::new_from_array(*bytes).is_on_curve())
        .expect("some small y is off the curve");
    for bad in [[0u8; 32], not_a_point] {
        let args = p.register_provider_args(&authority.pubkey(), &key, bad);
        let ix = p.register_provider_ix(&authority.pubkey(), &args);
        let failed = send_registration(&mut p, &authority, ix).unwrap_err();
        assert_molpha_error(&failed, MolphaError::InvalidP2pKey);
    }
    assert_eq!(p.next_member_id(), FIRST_ID);
}

/// The endpoint's variant names the kind, and the accounts have to match it: a node cannot be
/// registered without the registry and the deposit accounts, nor a provider without its key's.
#[test]
fn a_member_brings_the_accounts_of_its_kind() {
    let mut p = protocol();
    let key = fresh_key("kind");
    let authority = p.env.keypair();
    p.fund_usdc(&authority.pubkey(), p.args.minimum_node_deposit * 4);
    let p2p = p.p2p_key();
    let version = p.current_version();
    let deposits = p.node_deposit_balance();

    let node = p.register_node_args(&authority.pubkey(), &key, [5; 32], 9_000);
    let ix = p.register_provider_ix(&authority.pubkey(), &node);
    let failed = send_registration(&mut p, &authority, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::MemberAccountsMissing);
    let provider = p.register_provider_args(&authority.pubkey(), &key, p2p);
    let ix = p.register_node_ix(&authority.pubkey(), &provider, &p.authority.pubkey());
    let failed = send_registration(&mut p, &authority, ix).unwrap_err();
    assert_molpha_error(&failed, MolphaError::MemberAccountsMissing);

    assert_eq!(p.current_version(), version);
    assert!(!p.env.account_exists(&pda::key_x_claim(&key.x)));
    assert_eq!(p.node_deposit_balance(), deposits);
}

#[test]
fn a_duplicate_or_negated_key_cannot_be_registered_by_a_node_or_a_provider() {
    let mut p = protocol();
    let key = fresh_key("x-only");
    p.register_provider(key.clone());
    let authority = p.env.keypair();
    let p2p = p.p2p_key();

    // The same key again, and its negation: same x, other parity. A claim on the compressed
    // bytes would miss the negation.
    let negation = negated(&key);
    assert_eq!(negation.x, key.x);
    assert_ne!(negation.compressed, key.compressed);
    for taken in [key.clone(), negation] {
        let args = p.register_provider_args(&authority.pubkey(), &taken, p2p);
        let ix = p.register_provider_ix(&authority.pubkey(), &args);
        let failed = send_registration(&mut p, &authority, ix).unwrap_err();
        assert!(
            failed
                .meta
                .logs
                .iter()
                .any(|line| line.contains("already in use")),
            "{:?}",
            failed.meta.logs
        );
    }
    assert_eq!(p.next_member_id(), FIRST_ID + 1);

    // A node registering the provider's key, or its negation, is refused for the same reason.
    for node_key in [key.clone(), negated(&key)] {
        let owner = p.env.keypair();
        p.fund_usdc(&owner.pubkey(), p.args.minimum_node_deposit * 4);
        let args = p.register_node_args(&owner.pubkey(), &node_key, [3; 32], 9_100);
        let ix = p.register_node_ix(&owner.pubkey(), &args, &p.authority.pubkey());
        let failed = send_registration(&mut p, &owner, ix).unwrap_err();
        assert!(failed
            .meta
            .logs
            .iter()
            .any(|l| l.contains("already in use")));
    }

    // And a provider registering a node's key, or its negation.
    let node_key = p.nodes[0].key.clone();
    for provider_key in [node_key.clone(), negated(&node_key)] {
        let args = p.register_provider_args(&authority.pubkey(), &provider_key, p2p);
        let ix = p.register_provider_ix(&authority.pubkey(), &args);
        let failed = send_registration(&mut p, &authority, ix).unwrap_err();
        assert!(failed
            .meta
            .logs
            .iter()
            .any(|l| l.contains("already in use")));
    }
    assert_eq!(p.next_member_id(), FIRST_ID + 1);
}

#[test]
fn a_rotated_node_cannot_rotate_to_a_providers_key() {
    let mut p = protocol();
    let key = fresh_key("rotate-to-provider-key");
    p.register_provider(key.clone());
    let owner = p.nodes[0].owner.insecure_clone();
    let proof = p.key_rotation_proof(0, &key);
    let ix = p.rotate_node_key_ix(0, proof);
    let failed = p.env.send_err(&[ix], &[&owner]);
    assert!(failed
        .meta
        .logs
        .iter()
        .any(|l| l.contains("already in use")));
}

#[test]
fn nodes_and_providers_do_not_take_each_others_places() {
    let mut p = protocol();
    let version = p.current_version();
    let before = p.env.registry(version);
    p.register_providers("apart", 3);
    assert_eq!(p.current_version(), version);
    assert_eq!(p.env.registry(version), before);

    // The next node still takes the next node slot, although its member id skips the providers'.
    p.register_node_with_key(fresh_key("node-after-node"));
    let registry = p.env.registry(p.current_version());
    assert_eq!(usize::from(p.nodes[NODE_COUNT].index), NODE_COUNT);
    assert_eq!(registry.nodes[NODE_COUNT], p.nodes[NODE_COUNT].pda);
    assert_eq!(registry.nodes[NODE_COUNT], pda::member(FIRST_ID + 3));
    assert_eq!(usize::from(registry.node_count), NODE_COUNT + 1);
}

// ---------------------------------------------------------------------------
// eject_provider and the authority
// ---------------------------------------------------------------------------

#[test]
fn only_the_provider_authority_can_eject_it() {
    let mut p = protocol();
    let index = p.register_provider(fresh_key("eject-auth"));
    let id = p.providers[index].id;
    let version = p.current_version();

    // Not a stranger, not the protocol authority that admitted it.
    let stranger = p.env.keypair();
    let protocol_authority = p.authority.insecure_clone();
    for who in [&stranger, &protocol_authority] {
        let ix = p.eject_provider_ix(&who.pubkey(), id);
        let failed = p.env.send_err(&[ix], &[who]);
        assert_molpha_error(&failed, MolphaError::UnauthorizedNodeAuthority);
    }

    assert_eq!(p.member(id).status, MemberStatus::Active);
    assert_eq!(p.current_version(), version);
}

#[test]
fn ejecting_revokes_every_key_and_publishes_no_version() {
    let mut p = protocol();
    let a = p.register_provider(fresh_key("eject-a"));
    let b = p.register_provider(fresh_key("eject-b"));
    let first = p.providers[a].key_id;
    p.add_provider_key(a, fresh_key("eject-a-2"));
    let second = p.providers[a].key_id;
    let version = p.current_version();
    let id = p.providers[a].id;
    let authority = p.providers[a].authority.insecure_clone();

    // Both keys have to be there: one left behind would keep signing.
    let mut ix = p.eject_provider_ix(&authority.pubkey(), id);
    for key_id in [first, second] {
        let slot = ix
            .accounts
            .iter()
            .position(|a| a.pubkey == pda::provider_key(key_id))
            .unwrap();
        let mut short = ix.clone();
        short.accounts[slot] = anchor_lang::prelude::AccountMeta::new_readonly(molpha::ID, false);
        let failed = p.env.send_err(&[short], &[&authority]);
        assert_molpha_error(&failed, MolphaError::MemberAccountsMissing);
    }
    // Another provider's key is not a replacement.
    let slot = ix
        .accounts
        .iter()
        .position(|a| a.pubkey == pda::provider_key(second))
        .unwrap();
    let own = std::mem::replace(
        &mut ix.accounts[slot].pubkey,
        pda::provider_key(p.providers[b].key_id),
    );
    let failed = p.env.send_err(&[ix.clone()], &[&authority]);
    assert_molpha_error(&failed, MolphaError::UnauthorizedNodeAuthority);
    ix.accounts[slot].pubkey = own;

    let meta = p.env.send_ok(&[ix], &[&authority]);
    let now = p.env.unix_timestamp();
    assert_eq!(p.current_version(), version);
    let member = p.member(id);
    assert_eq!(member.status, MemberStatus::Deactivated);
    assert_eq!(member.provider_key_ids, [0, 0]);
    let mut revoked: Vec<_> = events::<ProviderKeyRevoked>(&meta)
        .iter()
        .map(|e| (e.key_id, e.provider_id, e.revoked_at))
        .collect();
    revoked.sort_unstable();
    assert_eq!(revoked, [(first, id, now), (second, id, now)]);
    for key_id in [first, second] {
        assert_eq!(p.provider_key(key_id).revoked_at, now);
    }
    let event: ProviderEjected = only_event(&meta);
    assert_eq!((event.id, event.ejected_at), (id, now));
    assert_eq!(p.provider_key(p.providers[b].key_id).revoked_at, 0);

    // Terminal.
    let ix = p.eject_provider_ix(&authority.pubkey(), id);
    let failed = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&failed, MolphaError::NodeNotActive);
}

/// The protocol authority admits nodes and providers, but has no lane that removes either.
#[test]
fn the_protocol_authority_removes_no_one() {
    let mut p = protocol();
    let provider = p.register_provider(fresh_key("authority-removes-no-one"));
    let version = p.current_version();
    let authority = p.authority.insecure_clone();

    let ix = p.deactivate_node_ix(0, &authority.pubkey());
    let failed = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&failed, MolphaError::UnauthorizedNodeAuthority);

    let ix = p.eject_provider_ix(&authority.pubkey(), p.providers[provider].id);
    let failed = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&failed, MolphaError::UnauthorizedNodeAuthority);

    assert_eq!(p.current_version(), version);
    assert_eq!(
        p.env.get::<molpha::state::Member>(&p.nodes[0].pda).status,
        MemberStatus::Active
    );
    assert_eq!(
        p.member(p.providers[provider].id).status,
        MemberStatus::Active
    );
}

// ---------------------------------------------------------------------------
// `update_node_endpoint` for a provider: the p2p key
// ---------------------------------------------------------------------------

#[test]
fn the_authority_changes_the_p2p_key() {
    let mut p = protocol();
    let index = p.register_provider(fresh_key("p2p-rotate"));
    let id = p.providers[index].id;
    let version = p.current_version();
    let authority = p.providers[index].authority.insecure_clone();
    let old = p.providers[index].p2p_key;
    let new = p.p2p_key();

    let ix = p.update_provider_p2p_key_ix(&authority.pubkey(), id, new);
    let meta = p.env.send_ok(&[ix], &[&authority]);
    assert_eq!(p.member(id).p2p_key, new);
    assert_eq!(p.current_version(), version);
    let event: ProviderP2pKeyUpdated = only_event(&meta);
    assert_eq!((event.old_p2p_key, event.new_p2p_key), (old, new));

    // Not for anyone else, not to a non-key, and not once removed.
    let stranger = p.env.keypair();
    let ix = p.update_provider_p2p_key_ix(&stranger.pubkey(), id, new);
    let failed = p.env.send_err(&[ix], &[&stranger]);
    assert_molpha_error(&failed, MolphaError::UnauthorizedNodeAuthority);
    let ix = p.update_provider_p2p_key_ix(&authority.pubkey(), id, [0u8; 32]);
    let failed = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&failed, MolphaError::InvalidP2pKey);
    p.eject_provider(index);
    let ix = p.update_provider_p2p_key_ix(&authority.pubkey(), id, old);
    let failed = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&failed, MolphaError::NodeNotActive);
}

// ---------------------------------------------------------------------------
// attestations a provider co-signed
// ---------------------------------------------------------------------------

fn submit(p: &mut Protocol, signed: &molpha_tests::scenario::SignedAttestation) -> Keypair {
    let submitter = p.env.keypair();
    let ix = p.submit_attestation_ix(&submitter.pubkey(), signed);
    p.env.send_ok(&[ix], &[&submitter]);
    submitter
}

/// A provider round under a live duty: `required - 1` nodes of the round's own committee, plus the
/// provider.
fn with_provider(
    p: &Protocol,
    provider: usize,
    duty: Duty,
) -> molpha_tests::scenario::SignedAttestation {
    let bits = p.provider_selection_bits(&duty);
    let k = usize::from(duty.signatures_required) - 1;
    p.sign_duty_with_provider(duty, &bits[..k], provider)
}

#[test]
fn a_provider_round_verifies_and_the_feed_names_the_key() {
    let mut p = protocol();
    let provider = p.register_provider(fresh_key("att-ok"));
    let duty = live(&p, 3);
    let signed = with_provider(&p, provider, duty);
    assert_eq!(signed.node_bitmap.count_ones(), 2);

    let submitter = submit(&mut p, &signed);
    let feed: Feed = p
        .env
        .get(&pda::feed(&duty.source_id, 3, &submitter.pubkey()));
    assert_eq!(feed.node_bitmap, signed.node_bitmap);
    assert_eq!(feed.provider_key_id, FIRST_KEY);

    // The next round without the provider clears it.
    p.env.advance_seconds(1);
    let signed = p.sign_canonical(live(&p, 3));
    let ix = p.submit_attestation_ix(&submitter.pubkey(), &signed);
    p.env.send_ok(&[ix], &[&submitter]);
    let feed: Feed = p
        .env
        .get(&pda::feed(&duty.source_id, 3, &submitter.pubkey()));
    assert_eq!(feed.provider_key_id, 0);
}

#[test]
fn a_provider_counts_toward_the_quorum() {
    let mut p = protocol();
    let a = p.register_provider(fresh_key("quorum-a"));
    let duty = live(&p, 4);
    let bits = p.provider_selection_bits(&duty);
    let submitter = p.env.keypair();

    // Two nodes and the provider are three signers for a quorum of four: one short.
    let signed = p.sign_duty_with_provider(duty, &bits[..2], a);
    let ix = p.submit_attestation_ix(&submitter.pubkey(), &signed);
    let failed = p.env.send_err(&[ix], &[&submitter]);
    assert_molpha_error(&failed, MolphaError::QuorumBelowThreshold);

    // Three nodes and the provider are four signers.
    let signed = p.sign_duty_with_provider(duty, &bits[..3], a);
    submit(&mut p, &signed);
}

#[test]
fn a_provider_alone_is_refused() {
    let mut p = protocol();
    let a = p.register_provider(fresh_key("only-a"));
    let duty = live(&p, 3);
    let signed = p.sign_duty_with_provider(duty, &[], a);
    let submitter = p.env.keypair();
    let ix = p.submit_attestation_ix(&submitter.pubkey(), &signed);
    let failed = p.env.send_err(&[ix], &[&submitter]);
    assert_molpha_error(&failed, MolphaError::QuorumBelowThreshold);
}

#[test]
fn a_provider_does_not_use_up_the_redundancy_buffer() {
    let mut p = protocol();
    let provider = p.register_provider(fresh_key("buffer"));
    let duty = live(&p, 3);
    // A provider round of quorum 3 has a node quorum of 2; the buffer of 2 allows four node bits,
    // and the provider rides along on top of them.
    let nodes = p.provider_selection_bits(&duty);
    assert_eq!(nodes.len(), 4);
    let signed = p.sign_duty_with_provider(duty, &nodes, provider);
    submit(&mut p, &signed);

    // A fifth node bit is still too many, provider or not.
    let fifth = (0..NODE_COUNT).find(|bit| !nodes.contains(bit)).unwrap();
    let mut bits = nodes.clone();
    bits.push(fifth);
    let duty = duty.source_id([0x77; 32]);
    let signed = p.sign_duty_with_provider(duty, &bits, provider);
    let submitter = p.env.keypair();
    let ix = p.submit_attestation_ix(&submitter.pubkey(), &signed);
    let failed = p.env.send_err(&[ix], &[&submitter]);
    assert_molpha_error(&failed, MolphaError::CreditedExceedsSelection);
}

#[test]
fn the_named_key_must_exist_and_be_in_the_signed_sum() {
    let mut p = protocol();
    let a = p.register_provider(fresh_key("sum-a"));
    let b = p.register_provider(fresh_key("sum-b"));
    let duty = live(&p, 3);
    let nodes = p.selection_bits(&duty)[..3].to_vec();
    let submitter = p.env.keypair();
    let retarget = |p: &Protocol, signed: &molpha_tests::scenario::SignedAttestation, key_id| {
        let mut args = signed.submit_args();
        args.attestation.signature.provider_key_id = key_id;
        args.coalition_key = p.coalition_key_for(&args.attestation);
        p.submit_attestation_ix_with_args(&submitter.pubkey(), args)
    };

    // The nodes signed; the provider did not. Naming its key afterwards breaks the signature.
    let without = p.sign_duty_with_bits(duty, &nodes, None);
    let ix = retarget(&p, &without, p.providers[a].key_id);
    let failed = p.env.send_err(&[ix], &[&submitter]);
    assert_molpha_error(&failed, MolphaError::InvalidAggregateSignature);

    // So does dropping the provider that signed, or naming another one's key.
    let with = p.sign_duty_with_provider(duty, &nodes, a);
    for key_id in [0, p.providers[b].key_id] {
        let ix = retarget(&p, &with, key_id);
        let failed = p.env.send_err(&[ix], &[&submitter]);
        assert_molpha_error(&failed, MolphaError::InvalidAggregateSignature);
    }

    // A number no key has yet: there is no account to pass for it.
    let ix = retarget(&p, &with, p.next_provider_key_id());
    let failed = p.env.send_err(&[ix], &[&submitter]);
    assert_molpha_error(&failed, MolphaError::UnknownProviderKey);
}

/// The account has to be the named key's own, passed exactly when a key is named.
#[test]
fn the_provider_key_account_must_match_the_attestation() {
    let mut p = protocol();
    let a = p.register_provider(fresh_key("account-a"));
    let b = p.register_provider(fresh_key("account-b"));
    let duty = live(&p, 3);
    let submitter = p.env.keypair();
    let none = anchor_lang::prelude::AccountMeta::new_readonly(molpha::ID, false);
    let some = |key: anchor_lang::prelude::Pubkey| {
        anchor_lang::prelude::AccountMeta::new_readonly(key, false)
    };

    let with = with_provider(&p, a, duty);
    let ix = p.submit_attestation_ix(&submitter.pubkey(), &with);
    let slot = ix
        .accounts
        .iter()
        .position(|m| m.pubkey == pda::provider_key(p.providers[a].key_id))
        .unwrap();
    // Another key, another kind of account, a foreign account, and nothing at all.
    for (meta, error) in [
        (
            some(pda::provider_key(p.providers[b].key_id)),
            MolphaError::UnknownProviderKey,
        ),
        (some(p.providers[a].pda), MolphaError::UnknownProviderKey),
        (some(submitter.pubkey()), MolphaError::UnknownProviderKey),
        (none, MolphaError::UnknownProviderKey),
    ] {
        let mut ix = ix.clone();
        ix.accounts[slot] = meta;
        let failed = p.env.send_err(&[ix], &[&submitter]);
        assert_molpha_error(&failed, error);
    }

    // A round without a provider takes no key account.
    let without = p.sign_canonical(duty);
    let mut ix = p.submit_attestation_ix(&submitter.pubkey(), &without);
    ix.accounts[slot] = some(pda::provider_key(p.providers[a].key_id));
    let failed = p.env.send_err(&[ix], &[&submitter]);
    assert_molpha_error(&failed, MolphaError::UnexpectedProviderKey);
}

// ---------------------------------------------------------------------------
// tickets see nodes only
// ---------------------------------------------------------------------------

#[test]
fn a_ticket_credits_only_nodes() {
    let mut p = Protocol::builder()
        .epoch_len_seconds(molpha::state::MAX_EPOCH_LEN_SECONDS)
        .start();
    p.register_nodes("ticket-nodes", NODE_COUNT);
    let provider = p.register_provider(fresh_key("ticket-provider"));
    let gateway = p.register_gateway();
    let submitter = p.env.keypair();
    let duty = p.live_duty(3);
    // A provider round of quorum 3: two nodes of its own draw (2 + buffer) and the provider.
    let selection = p.provider_selection_bits(&duty);
    let signed = p.sign_duty_with_provider(duty, &selection[..2], provider);

    p.submit_ticket(&submitter, &gateway, &signed);

    let epoch = p.open_epoch();
    let state = p.env.epoch(epoch);
    assert_eq!(state.tickets, 1);
    // Every selected node is counted as selected; only the two that signed as signed; the
    // provider is in no counter and not in the roster.
    assert_eq!(state.sum_selected as usize, selection.len());
    assert_eq!(state.sum_signed, 2);
    assert_eq!(usize::from(state.roster_len), selection.len());
    let provider_id = p.providers[provider].id;
    assert!((0..usize::from(state.roster_len)).all(|i| state.roster_id(i).unwrap() != provider_id));
}

// ---------------------------------------------------------------------------
// slashing sees nodes only
// ---------------------------------------------------------------------------

#[test]
fn a_provider_riding_along_is_not_an_unsolicited_signer() {
    let mut p = Protocol::start();
    p.register_nodes("slash-unsolicited", NODE_COUNT);
    let provider = p.register_provider(fresh_key("slash-unsolicited-provider"));
    let reporter = p.reporter();
    let duty = Duty::new(p.current_version(), 4).at_secs(p.env.unix_timestamp() as u64);
    let selection = p.provider_selection_bits(&duty);

    // Everyone selected for the provider round plus the provider: nobody is unsolicited.
    let signed = p.sign_duty_with_provider(duty, &selection, provider);
    let ix = p.slash_unsolicited_signing_ix(
        &reporter.pubkey(),
        molpha::state::UnsolicitedSigningEvidence {
            attestation: signed.attestation(),
            coalition_key: signed.coalition_key,
        },
    );
    let failed = p.env.send_err(&[ix], &[&reporter]);
    assert_molpha_error(&failed, MolphaError::SignersFullySelected);

    // With an intruder node beside the provider, only the node is guilty.
    let duty = duty.source_id([0x21; 32]);
    let selection = p.provider_selection_bits(&duty);
    let intruder = (0..NODE_COUNT)
        .find(|bit| !selection.contains(bit))
        .unwrap();
    let mut bits = selection[..3].to_vec();
    bits.push(intruder);
    let signed = p.sign_duty_with_provider(duty, &bits, provider);
    let intruder_pda = p.env.registry(signed.duty.registry_version).nodes[intruder];
    let ix = p.slash_unsolicited_signing_ix(
        &reporter.pubkey(),
        molpha::state::UnsolicitedSigningEvidence {
            attestation: signed.attestation(),
            coalition_key: signed.coalition_key,
        },
    );
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    let proven: molpha::events::OffenceProven = only_event(&meta);
    assert_eq!(proven.guilty_bitmap, crypto::bitmap_from_bits(&[intruder]));
    assert_eq!(
        p.env.get::<molpha::state::Member>(&intruder_pda).status,
        MemberStatus::Tombstoned
    );
    assert_eq!(
        p.member(p.providers[provider].id).status,
        MemberStatus::Active
    );
}

#[test]
fn equivocation_punishes_the_shared_nodes_and_never_a_shared_provider() {
    let mut p = Protocol::start();
    p.register_nodes("slash-equivocation", NODE_COUNT);
    let provider = p.register_provider(fresh_key("slash-equivocation-provider"));
    let reporter = p.reporter();
    let duty = Duty::new(p.current_version(), 4)
        .source_id([0x5a; 32])
        .at_secs(p.env.unix_timestamp() as u64);
    let selection = p.selection_bits(&duty);

    // Two values for one duty: nodes 0..3 and 2..5 of the selection, the provider in both.
    let a = p.sign_duty_with_provider(duty.value([1; 32]), &selection[0..4], provider);
    let b = p.sign_duty_with_provider(duty.value([2; 32]), &selection[2..5], provider);
    let evidence = molpha::state::EquivocationEvidence {
        attestation_a: a.attestation(),
        attestation_b: b.attestation(),
        coalition_key_a: a.coalition_key,
        coalition_key_b: b.coalition_key,
    };
    let ix = p.slash_equivocation_ix(&reporter.pubkey(), evidence);
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    let proven: molpha::events::OffenceProven = only_event(&meta);
    assert_eq!(
        proven.guilty_bitmap,
        crypto::bitmap_from_bits(&selection[2..4])
    );
    assert_eq!(
        p.member(p.providers[provider].id).status,
        MemberStatus::Active
    );
    assert_eq!(p.provider_key(p.providers[provider].key_id).revoked_at, 0);

    // Two attestations with disjoint nodes that share only the provider prove no node guilty.
    let duty = duty.source_id([0x5b; 32]);
    let selection = p.selection_bits(&duty);
    let a = p.sign_duty_with_provider(duty.value([1; 32]), &selection[0..2], provider);
    let b = p.sign_duty_with_provider(duty.value([2; 32]), &selection[2..4], provider);
    let evidence = molpha::state::EquivocationEvidence {
        attestation_a: a.attestation(),
        attestation_b: b.attestation(),
        coalition_key_a: a.coalition_key,
        coalition_key_b: b.coalition_key,
    };
    let ix = p.slash_equivocation_ix(&reporter.pubkey(), evidence);
    let failed = p.env.send_err(&[ix], &[&reporter]);
    assert_molpha_error(&failed, MolphaError::GuiltySetEmpty);
}

#[test]
fn commitment_reuse_punishes_the_shared_nodes_and_never_the_provider() {
    const SHARED_NONCE: [u8; 32] = [0x5c; 32];
    let mut p = Protocol::start();
    p.register_nodes("slash-commitment", NODE_COUNT);
    let provider = p.register_provider(fresh_key("slash-commitment-provider"));
    let reporter = p.reporter();
    let now = p.env.unix_timestamp() as u64;
    let a_duty = Duty::new(p.current_version(), 4)
        .source_id([0x11; 32])
        .at_secs(now);
    let selection_a = p.provider_selection_bits(&a_duty);
    // Provider rounds of quorum 4 draw 3 + buffer nodes: find a second duty whose draw shares at
    // least the three nodes the coalition needs.
    let (b_duty, shared) = (0x22u8..=0xff)
        .find_map(|i| {
            let b_duty = Duty::new(p.current_version(), 4)
                .source_id([i; 32])
                .value([0xbb; 32])
                .at_secs(now);
            let selection_b = p.provider_selection_bits(&b_duty);
            let shared: Vec<usize> = selection_a
                .iter()
                .copied()
                .filter(|bit| selection_b.contains(bit))
                .collect();
            (shared.len() >= 3).then_some((b_duty, shared))
        })
        .expect("two duties whose provider draws share three nodes");

    // One coalition, provider included, signing two duties under one nonce: three nodes and the
    // provider are the four signers of the quorum.
    let key_id = p.providers[provider].key_id;
    let a = p.sign_duty_as(a_duty, &shared[..3], key_id, Some(SHARED_NONCE));
    let b = p.sign_duty_as(b_duty, &shared[..3], key_id, Some(SHARED_NONCE));
    assert_eq!(a.signature.commitment, b.signature.commitment);

    let evidence = molpha::state::CommitmentReuseEvidence {
        attestation_a: a.attestation(),
        attestation_b: b.attestation(),
        coalition_key_a: a.coalition_key,
        coalition_key_b: b.coalition_key,
    };
    let ix = p.slash_commitment_reuse_ix(&reporter.pubkey(), evidence);
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    let proven: molpha::events::OffenceProven = only_event(&meta);
    assert_eq!(proven.guilty_bitmap, crypto::bitmap_from_bits(&shared[..3]));
    assert_eq!(
        p.member(p.providers[provider].id).status,
        MemberStatus::Active
    );
    assert_eq!(p.provider_key(key_id).revoked_at, 0);
}

#[test]
fn a_provider_round_ticket_with_too_few_nodes_is_refused() {
    let mut p = Protocol::builder()
        .epoch_len_seconds(molpha::state::MAX_EPOCH_LEN_SECONDS)
        .start();
    p.register_nodes("ticket-short", NODE_COUNT);
    let provider = p.register_provider(fresh_key("ticket-short-provider"));
    let gateway = p.register_gateway();
    let submitter = p.env.keypair();
    let duty = p.live_duty(4);
    let selection = p.provider_selection_bits(&duty);

    // Two nodes and the provider are three signers for a quorum of four.
    let signed = p.sign_duty_with_provider(duty, &selection[..2], provider);
    let ixs = p.ticket_ixs(&submitter.pubkey(), &gateway, &signed);
    let failed = p.env.send_err(&ixs, &[&submitter]);
    assert_molpha_error(&failed, MolphaError::QuorumBelowThreshold);

    assert_eq!(p.env.epoch(p.open_epoch()).tickets, 0);
}

/// The draw of `required - 1` nodes is not inside the draw of `required`: a provider round must be
/// ticketed and policed against its own draw, or the honest nodes of a provider round would read
/// as unsolicited and the committee's as selected.
#[test]
fn a_provider_round_is_policed_against_its_own_node_quorum_draw() {
    let mut p = Protocol::builder()
        .epoch_len_seconds(molpha::state::MAX_EPOCH_LEN_SECONDS)
        .start();
    p.register_nodes("policing", NODE_COUNT);
    let provider = p.register_provider(fresh_key("policing-provider"));
    let gateway = p.register_gateway();
    let reporter = p.reporter();
    let submitter = p.env.keypair();
    let base = p.live_duty(3);

    // A duty where the draws differ both ways: `only_provider` is selected by the provider round
    // alone, `only_committee` by the committee round alone.
    let (duty, only_provider, only_committee) = (0u8..=255)
        .find_map(|i| {
            let duty = base.source_id([i; 32]);
            let committee = p.selection_bits(&duty);
            let provider_draw = p.provider_selection_bits(&duty);
            let x = provider_draw
                .iter()
                .copied()
                .find(|b| !committee.contains(b))?;
            let y = committee
                .iter()
                .copied()
                .find(|b| !provider_draw.contains(b))?;
            Some((duty, x, y))
        })
        .expect("a source whose draws differ both ways");
    let provider_draw = p.provider_selection_bits(&duty);
    let partner = provider_draw
        .iter()
        .copied()
        .find(|b| *b != only_provider)
        .unwrap();
    let honest = p.sign_duty_with_provider(duty, &[only_provider, partner], provider);
    let intruder = p.sign_duty_with_provider(duty, &[only_committee, partner], provider);

    // A ticket of the committee's node is refused: it is outside the provider round's draw.
    let ixs = p.ticket_ixs(&submitter.pubkey(), &gateway, &intruder);
    let failed = p.env.send_err(&ixs, &[&submitter]);
    assert_molpha_error(&failed, MolphaError::SignersNotSubsetOfSelection);

    // The provider round's own node is accepted, although the committee round did not select it.
    p.submit_ticket(&submitter, &gateway, &honest);

    // Unsolicited-signing evidence agrees: nobody signed outside the provider round's draw ...
    let filing = |signed: &molpha_tests::scenario::SignedAttestation| {
        molpha::state::UnsolicitedSigningEvidence {
            attestation: signed.attestation(),
            coalition_key: signed.coalition_key,
        }
    };
    let ix = p.slash_unsolicited_signing_ix(&reporter.pubkey(), filing(&honest));
    let failed = p.env.send_err(&[ix], &[&reporter]);
    assert_molpha_error(&failed, MolphaError::SignersFullySelected);

    // ... except the committee's node, which is the only one guilty.
    let ix = p.slash_unsolicited_signing_ix(&reporter.pubkey(), filing(&intruder));
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    let proven: molpha::events::OffenceProven = only_event(&meta);
    assert_eq!(
        proven.guilty_bitmap,
        crypto::bitmap_from_bits(&[only_committee])
    );
}
