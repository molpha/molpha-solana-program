//! A provider's keys: `add_provider_key` and `revoke_provider_key`. A key is active from its
//! `active_from` until its `revoked_at`, judged by the time a round was stamped with, so a round is
//! as valid later as when it was signed. `registry_sync.rs` checks the log the mirrors follow.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use molpha::error::MolphaError;
use molpha::events::{ProviderKeyAdded, ProviderKeyRevoked};
use molpha::state::{KeyXClaim, MemberStatus};
use molpha_tests::crypto::{self, NodeKey};
use molpha_tests::env::{assert_anchor_error, assert_molpha_error, only_event};
use molpha_tests::pda;
use molpha_tests::scenario::{Protocol, SignedAttestation};
use solana_signer::Signer;

const NODE_COUNT: usize = 8;

fn fresh_key(domain: &str) -> NodeKey {
    crypto::node_keys(domain, 1).remove(0)
}

fn negated(key: &NodeKey) -> NodeKey {
    NodeKey::from_secret(crypto::negate_mod_n(&key.secret))
}

/// A protocol with eight nodes and one provider, at index 0.
fn protocol() -> Protocol {
    let mut p = Protocol::start();
    p.register_nodes("provider-keys", NODE_COUNT);
    p.register_provider(fresh_key("provider"));
    p
}

/// A round of quorum 3 stamped now: two nodes and provider key `key_id`.
fn round(p: &Protocol, key_id: u32) -> SignedAttestation {
    round_at(p, key_id, p.env.unix_timestamp())
}

fn round_at(p: &Protocol, key_id: u32, seconds: i64) -> SignedAttestation {
    let duty = p.live_duty(3).at_secs(seconds as u64);
    let bits = p.provider_selection_bits(&duty);
    p.sign_duty_as(duty, &bits[..2], key_id, None)
}

fn submit(p: &mut Protocol, signed: &SignedAttestation) -> Result<(), MolphaErrorCode> {
    let submitter = p.env.keypair();
    let ix = p.submit_attestation_ix(&submitter.pubkey(), signed);
    p.env
        .send(&[ix], &[&submitter])
        .map(|_| ())
        .map_err(|e| molpha_tests::env::custom_error_code(&e))
}

fn submit_round(p: &mut Protocol, key_id: u32) -> Result<(), MolphaErrorCode> {
    let signed = round(p, key_id);
    submit(p, &signed)
}

fn submit_round_at(p: &mut Protocol, key_id: u32, seconds: i64) -> Result<(), MolphaErrorCode> {
    let signed = round_at(p, key_id, seconds);
    submit(p, &signed)
}

type MolphaErrorCode = u32;

const NOT_ACTIVE: Result<(), MolphaErrorCode> = Err(code(MolphaError::ProviderKeyNotActive));
const REVOKED: Result<(), MolphaErrorCode> = Err(code(MolphaError::ProviderKeyRevoked));

const fn code(error: MolphaError) -> MolphaErrorCode {
    anchor_lang::error::ERROR_CODE_OFFSET + error as u32
}

#[test]
fn a_second_key_signs_next_to_the_first_until_that_one_is_revoked() {
    let mut p = protocol();
    let (id, member) = (p.providers[0].id, p.providers[0].pda);
    let old = p.providers[0].key_id;
    let version = p.current_version();
    let new_key = fresh_key("provider-2");

    p.env.advance_seconds(60);
    let meta = p.add_provider_key(0, new_key.clone());
    let added_at = p.env.unix_timestamp();
    let new = p.providers[0].key_id;
    assert_eq!(new, old + 1);
    assert_eq!(p.member(id).provider_key_ids, [old, new]);
    let record = p.provider_key(new);
    assert_eq!((record.key_id, record.member_id), (new, id));
    assert_eq!(record.xy(), (new_key.x, new_key.y));
    assert_eq!((record.active_from, record.revoked_at), (added_at, 0));
    let claim: KeyXClaim = p.env.get(&pda::key_x_claim(&new_key.x));
    assert_eq!(claim.owner, member);
    let event: ProviderKeyAdded = only_event(&meta);
    assert_eq!((event.key_id, event.provider_id), (new, id));
    assert_eq!((event.pubkey_x, event.pubkey_y), (new_key.x, new_key.y));
    assert_eq!(event.active_from, added_at);
    assert_eq!(
        event.provider_log_root,
        p.registry_state().provider_log_root
    );

    for key_id in [old, new] {
        submit_round(&mut p, key_id).unwrap();
    }

    p.env.advance_seconds(60);
    let last_old_round = round(&p, old);
    p.env.advance_seconds(1);
    let meta = p.revoke_provider_key(0, old);
    let revoked_at = p.env.unix_timestamp();
    assert_eq!(p.member(id).provider_key_ids, [0, new]);
    let record = p.provider_key(old);
    assert_eq!(record.revoked_at, revoked_at);
    let event: ProviderKeyRevoked = only_event(&meta);
    assert_eq!((event.key_id, event.provider_id), (old, id));
    assert_eq!(
        (event.revoked_at, event.seq),
        (revoked_at, record.revoked_seq)
    );
    // The claim on its x stays: a revoked key never comes back.
    let claim: KeyXClaim = p
        .env
        .get(&pda::key_x_claim(&p.providers[0].older_keys[0].1.x));
    assert_eq!(claim.owner, member);

    submit(&mut p, &last_old_round).unwrap();
    assert_eq!(submit_round(&mut p, old), REVOKED);
    submit_round(&mut p, new).unwrap();
    assert_eq!(p.current_version(), version, "no registry version");
}

/// The bounds of a key's life, to the second: from `active_from` on, up to and not including
/// `revoked_at`.
#[test]
fn a_key_is_judged_at_the_time_the_round_was_stamped_with() {
    let mut p = protocol();
    let first = p.providers[0].key_id;
    p.env.advance_seconds(60);
    p.add_provider_key(0, fresh_key("provider-2"));
    let second = p.providers[0].key_id;
    let added = p.env.unix_timestamp();
    let too_early = round_at(&p, second, added - 1);
    assert_eq!(submit(&mut p, &too_early), NOT_ACTIVE);
    submit_round_at(&mut p, second, added).unwrap();

    p.env.advance_seconds(60);
    p.revoke_provider_key(0, first);
    let revoked = p.env.unix_timestamp();
    submit_round_at(&mut p, first, revoked - 1).unwrap();
    assert_eq!(submit_round_at(&mut p, first, revoked), REVOKED);
}

/// A stolen key: the new one goes in and the old one out in one transaction, and there is no
/// cooldown to wait out.
#[test]
fn a_key_is_replaced_in_one_transaction_as_often_as_needed() {
    let mut p = protocol();
    let id = p.providers[0].id;
    for i in 2..5 {
        let stolen = p.providers[0].key_id;
        p.rotate_provider_key(0, fresh_key(&format!("provider-{i}")));
        let key_id = p.providers[0].key_id;
        assert_eq!(p.member(id).active_provider_keys(), 1);
        assert_eq!(submit_round(&mut p, stolen), REVOKED);
        submit_round(&mut p, key_id).unwrap();
    }
}

#[test]
fn a_provider_has_one_or_two_active_keys() {
    let mut p = protocol();
    let id = p.providers[0].id;
    let authority = p.providers[0].authority.insecure_clone();
    let only = p.providers[0].key_id;
    let ix = p.revoke_provider_key_ix(&authority.pubkey(), id, only);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::LastProviderKey);

    p.add_provider_key(0, fresh_key("provider-2"));
    let third = fresh_key("provider-3");
    let proof = p.providers[0].new_key_proof(&third);
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, p.providers[0].key_id, proof);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::TooManyProviderKeys);
    assert!(!p.env.account_exists(&pda::key_x_claim(&third.x)));

    // Revoking the newer key of the two works as well: it may be the one that leaked.
    let newer = p.providers[0].key_id;
    p.revoke_provider_key(0, newer);
    assert_eq!(p.member(id).provider_key_ids, [only, 0]);
    let ix = p.revoke_provider_key_ix(&authority.pubkey(), id, newer);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::ProviderKeyRevoked);
    submit_round(&mut p, only).unwrap();
}

#[test]
fn a_new_key_needs_the_authority_the_current_key_and_the_new_key() {
    let mut p = protocol();
    let other = p.register_provider(fresh_key("other"));
    let (id, key_id) = (p.providers[0].id, p.providers[0].key_id);
    let authority = p.providers[0].authority.insecure_clone();
    let new_key = fresh_key("provider-2");
    let good = p.providers[0].new_key_proof(&new_key);
    let before = p.registry_state().provider_log_root;

    // Not a stranger, and not the protocol authority that admitted the provider.
    let stranger = p.env.keypair();
    let admin = p.authority.insecure_clone();
    for who in [&stranger, &admin] {
        let ix = p.add_provider_key_ix(&who.pubkey(), id, key_id, good.clone());
        let err = p.env.send_err(&[ix], &[who]);
        assert_molpha_error(&err, MolphaError::UnauthorizedNodeAuthority);
    }

    // The authority, with a proof some other key signed as the current one.
    let member = p.providers[0].pda;
    let impostor = fresh_key("impostor");
    let proof = crypto::key_rotation_proof(&molpha::ID, &member, &impostor, &new_key);
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, key_id, proof);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::InvalidKeyRotationSignature);

    // A proof for another provider: the new key's half is over that provider's digest.
    let proof = p.providers[other].new_key_proof(&new_key);
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, key_id, proof);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::InvalidPoP);

    // Another provider's key as the current one, with a proof that key did sign.
    let foreign = &p.providers[other];
    let proof = crypto::key_rotation_proof(&molpha::ID, &member, &foreign.key, &new_key);
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, foreign.key_id, proof);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::UnauthorizedNodeAuthority);

    // A revoked key of its own.
    let old = p.providers[0].key.clone();
    p.rotate_provider_key(0, fresh_key("provider-3"));
    let proof = crypto::key_rotation_proof(&molpha::ID, &member, &old, &new_key);
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, key_id, proof);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::ProviderKeyRevoked);

    assert!(!p.env.account_exists(&pda::key_x_claim(&new_key.x)));
    assert_eq!(p.registry_state().provider_log_seq, 5, "only the rotation");
    assert_ne!(p.registry_state().provider_log_root, before);
}

#[test]
fn only_the_provider_revokes_and_only_its_own_keys() {
    let mut p = protocol();
    let other = p.register_provider(fresh_key("other"));
    p.add_provider_key(0, fresh_key("provider-2"));
    p.add_provider_key(other, fresh_key("other-2"));
    let (id, key_id) = (p.providers[0].id, p.providers[0].older_keys[0].0);
    let foreign = p.providers[other].key_id;
    let authority = p.providers[0].authority.insecure_clone();

    // The protocol authority admits a provider; it has no lane that takes its keys.
    let stranger = p.env.keypair();
    let admin = p.authority.insecure_clone();
    for who in [&stranger, &admin] {
        let ix = p.revoke_provider_key_ix(&who.pubkey(), id, key_id);
        let err = p.env.send_err(&[ix], &[who]);
        assert_molpha_error(&err, MolphaError::UnauthorizedNodeAuthority);
    }
    let ix = p.revoke_provider_key_ix(&authority.pubkey(), id, foreign);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::UnauthorizedNodeAuthority);
    assert_eq!(p.provider_key(foreign).revoked_at, 0);
    assert_eq!(p.member(p.providers[other].id).active_provider_keys(), 2);

    // Revoking twice.
    p.revoke_provider_key(0, key_id);
    p.add_provider_key(0, fresh_key("provider-3"));
    let ix = p.revoke_provider_key_ix(&authority.pubkey(), id, key_id);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::ProviderKeyRevoked);
}

#[test]
fn a_key_that_was_ever_registered_is_not_taken_again() {
    let mut p = protocol();
    let first = p.providers[0].key.clone();
    p.rotate_provider_key(0, fresh_key("provider-2"));
    let node = p.nodes[0].key.clone();
    let (id, key_id) = (p.providers[0].id, p.providers[0].key_id);
    let authority = p.providers[0].authority.insecure_clone();
    // Its own revoked key, a node's key, and the negation of each.
    for taken in [first.clone(), negated(&first), node.clone(), negated(&node)] {
        let proof = p.providers[0].new_key_proof(&taken);
        let ix = p.add_provider_key_ix(&authority.pubkey(), id, key_id, proof);
        let err = p.env.send_err(&[ix], &[&authority]);
        assert!(err.meta.logs.iter().any(|l| l.contains("already in use")));
    }
}

/// The two ways of changing a key do not mix: a node's key is in the registry.
#[test]
fn nodes_and_providers_change_keys_their_own_way() {
    let mut p = protocol();
    let new_key = fresh_key("mixed");
    let node_id = p.env.get::<molpha::state::Member>(&p.nodes[0].pda).id;
    let owner = p.nodes[0].owner.insecure_clone();
    let proof = p.key_rotation_proof(0, &new_key);
    let ix = p.add_provider_key_ix(&owner.pubkey(), node_id, p.providers[0].key_id, proof);
    let err = p.env.send_err(&[ix], &[&owner]);
    assert_molpha_error(&err, MolphaError::MemberKindMismatch);
    let ix = p.revoke_provider_key_ix(&owner.pubkey(), node_id, p.providers[0].key_id);
    let err = p.env.send_err(&[ix], &[&owner]);
    assert_molpha_error(&err, MolphaError::MemberKindMismatch);

    let authority = p.providers[0].authority.insecure_clone();
    let proof = p.providers[0].new_key_proof(&new_key);
    let mut ix = p.rotate_node_key_ix(0, proof);
    for account in &mut ix.accounts {
        if account.pubkey == owner.pubkey() {
            account.pubkey = authority.pubkey();
        } else if account.pubkey == p.nodes[0].pda {
            account.pubkey = p.providers[0].pda;
        }
    }
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::MemberKindMismatch);
}

#[test]
fn an_ejected_provider_changes_no_key_and_its_rounds_end_with_it() {
    let mut p = protocol();
    let (id, key_id) = (p.providers[0].id, p.providers[0].key_id);
    let authority = p.providers[0].authority.insecure_clone();
    let signed = round(&p, key_id);
    p.env.advance_seconds(1);
    p.eject_provider(0);
    assert_eq!(p.member(id).status, MemberStatus::Deactivated);

    let proof = p.providers[0].new_key_proof(&fresh_key("too-late"));
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, key_id, proof);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::NodeNotActive);
    let ix = p.revoke_provider_key_ix(&authority.pubkey(), id, key_id);
    let err = p.env.send_err(&[ix], &[&authority]);
    assert_molpha_error(&err, MolphaError::NodeNotActive);

    submit(&mut p, &signed).unwrap();
    assert_eq!(submit_round(&mut p, key_id), REVOKED);
}

/// A key record is written at the next number and nowhere else.
#[test]
fn a_new_key_takes_the_next_number() {
    let mut p = protocol();
    let (id, key_id) = (p.providers[0].id, p.providers[0].key_id);
    let authority = p.providers[0].authority.insecure_clone();
    let next = p.next_provider_key_id();
    let proof = p.providers[0].new_key_proof(&fresh_key("provider-2"));
    let ix = p.add_provider_key_ix(&authority.pubkey(), id, key_id, proof);
    let slot = ix
        .accounts
        .iter()
        .position(|a| a.pubkey == pda::provider_key(next))
        .unwrap();
    for wrong in [next + 1, 0] {
        let mut ix = ix.clone();
        ix.accounts[slot].pubkey = pda::provider_key(wrong);
        let err = p.env.send_err(&[ix], &[&authority]);
        assert_anchor_error(&err, anchor_lang::error::ErrorCode::ConstraintSeeds);
    }
}

/// Slashing reads history: a round signed before the provider's key was revoked still proves its
/// nodes guilty afterwards.
#[test]
fn a_revoked_key_still_proves_an_old_offence() {
    let mut p = protocol();
    let reporter = p.reporter();
    let key_id = p.providers[0].key_id;
    let duty = p.live_duty(4);
    let bits = p.provider_selection_bits(&duty)[..3].to_vec();
    let a = p.sign_duty_as(duty.value([1; 32]), &bits, key_id, None);
    let b = p.sign_duty_as(duty.value([2; 32]), &bits, key_id, None);
    p.env.advance_seconds(1);
    p.rotate_provider_key(0, fresh_key("provider-2"));

    let evidence = molpha::state::EquivocationEvidence {
        attestation_a: a.attestation(),
        attestation_b: b.attestation(),
        coalition_key_a: a.coalition_key,
        coalition_key_b: b.coalition_key,
    };
    let ix = p.slash_equivocation_ix(&reporter.pubkey(), evidence);
    let meta = p.env.send_ok(&[ix], &[&reporter]);
    let proven: molpha::events::OffenceProven = only_event(&meta);
    assert_eq!(proven.guilty_bitmap, crypto::bitmap_from_bits(&bits));
}
