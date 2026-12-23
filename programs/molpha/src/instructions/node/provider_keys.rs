//! The signing keys of providers and the Molpha signer. Each is a `ProviderKey` with a number an
//! attestation names it by, and a change to one is an entry in the provider log, not a registry
//! version.
//!
//! A rotation takes two steps, so that there is time for every mirror to learn the new key in
//! between: `add_provider_key`, switch the signer over, `revoke_provider_key`. When a key is stolen
//! both go in one transaction, and the stolen key stops at once.

use anchor_lang::prelude::*;
use molpha_verifier::{verify_key_rotation, KeyRotationProof, SignerXy};

use crate::{
    error::MolphaError,
    events::{ProviderKeyAdded, ProviderKeyRevoked},
    state::{compressed_key_x, KeyXClaim, Member, MemberStatus, ProviderKey, RegistryState},
    utils::rotation_error,
};

/// Number a key of `member` and record it, active from `now` on. Returns the record, which the
/// caller stores at the PDA of its `key_id`.
pub(super) fn issue_provider_key(
    member: &mut Member,
    registry_state: &mut RegistryState,
    key: SignerXy,
    now: i64,
    bump: u8,
) -> Result<ProviderKey> {
    let record = registry_state.add_provider_key(member.id, key, now, bump)?;
    member.push_provider_key(record.key_id)?;
    emit!(ProviderKeyAdded {
        key_id: record.key_id,
        provider_id: member.id,
        pubkey_x: record.x,
        pubkey_y: record.y,
        active_from: now,
        seq: record.added_seq,
        provider_log_root: registry_state.provider_log_root,
    });
    Ok(record)
}

/// Revoke `key` of `member` from `now` on. The caller decides whether the member may be left without
/// a key.
pub(super) fn end_provider_key(
    member: &mut Member,
    registry_state: &mut RegistryState,
    key: &mut ProviderKey,
    now: i64,
) -> Result<()> {
    require!(
        key.member_id == member.id,
        MolphaError::UnauthorizedNodeAuthority
    );
    member.drop_provider_key(key.key_id)?;
    registry_state.revoke_provider_key(key, now)?;
    emit!(ProviderKeyRevoked {
        key_id: key.key_id,
        provider_id: member.id,
        revoked_at: now,
        seq: key.revoked_seq,
        provider_log_root: registry_state.provider_log_root,
    });
    Ok(())
}

/// Add a second active key. It takes both the authority (the transaction signer) and the current
/// key, which signs the rotation digest inside `proof`; the new key proves possession of its secret
/// over the same digest. The digest is bound to the member's address, so the proof cannot be
/// replayed on another member, and the new key is reserved by a `KeyXClaim` for good, so not on this
/// one either.
///
/// The current key keeps working.
pub fn add_provider_key(ctx: Context<AddProviderKey>, proof: KeyRotationProof) -> Result<()> {
    let accounts = ctx.accounts;
    accounts.member.require_provider()?;
    let current = &accounts.current_key;
    require!(
        current.member_id == accounts.member.id,
        MolphaError::UnauthorizedNodeAuthority
    );
    current.require_not_revoked()?;

    let member_key = accounts.member.key();
    let new_key = verify_key_rotation(
        &ctx.program_id.to_bytes(),
        &member_key.to_bytes(),
        &current.xy(),
        &proof,
    )
    .map_err(rotation_error)?;
    accounts.key_x_claim.init(member_key, ctx.bumps.key_x_claim);
    let record = issue_provider_key(
        &mut accounts.member,
        &mut accounts.registry_state,
        new_key,
        Clock::get()?.unix_timestamp,
        ctx.bumps.provider_key,
    )?;
    accounts.provider_key.set_inner(record);
    Ok(())
}

/// Revoke one of two active keys. Rounds stamped before this second keep verifying; there is no
/// grace. The last active key cannot be revoked: a provider leaves with `deactivate_node`, and the
/// Molpha signer always needs a key the mirrors can check.
pub fn revoke_provider_key(ctx: Context<RevokeProviderKey>) -> Result<()> {
    let accounts = ctx.accounts;
    accounts.member.require_provider()?;
    end_provider_key(
        &mut accounts.member,
        &mut accounts.registry_state,
        &mut accounts.provider_key,
        Clock::get()?.unix_timestamp,
    )?;
    require!(
        accounts.member.active_provider_keys() > 0,
        MolphaError::LastProviderKey
    );
    Ok(())
}

#[derive(Accounts)]
#[instruction(proof: KeyRotationProof)]
pub struct AddProviderKey<'info> {
    /// The provider's authority. Pays for the new key's two accounts.
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [RegistryState::SEED_PREFIX],
        bump = registry_state.bump,
    )]
    pub registry_state: Box<Account<'info, RegistryState>>,

    /// The provider, or the Molpha signer.
    #[account(
        mut,
        has_one = authority @ MolphaError::UnauthorizedNodeAuthority,
        constraint = member.status == MemberStatus::Active @ MolphaError::NodeNotActive,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    /// The active key that signed the proof.
    #[account(
        seeds = [ProviderKey::SEED_PREFIX, current_key.key_id.to_le_bytes().as_ref()],
        bump = current_key.bump,
    )]
    pub current_key: Box<Account<'info, ProviderKey>>,

    #[account(
        init,
        payer = authority,
        space = ProviderKey::SPACE,
        seeds = [ProviderKey::SEED_PREFIX, registry_state.next_provider_key_id.to_le_bytes().as_ref()],
        bump,
    )]
    pub provider_key: Box<Account<'info, ProviderKey>>,

    /// Reserves the key's x coordinate, so a duplicate or negated key cannot be added.
    #[account(
        init,
        payer = authority,
        space = KeyXClaim::SPACE,
        seeds = [KeyXClaim::SEED_PREFIX, compressed_key_x(&proof.new_public_key_compressed)],
        bump,
    )]
    pub key_x_claim: Box<Account<'info, KeyXClaim>>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevokeProviderKey<'info> {
    /// The provider's authority.
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [RegistryState::SEED_PREFIX],
        bump = registry_state.bump,
    )]
    pub registry_state: Box<Account<'info, RegistryState>>,

    /// The provider, or the Molpha signer.
    #[account(
        mut,
        has_one = authority @ MolphaError::UnauthorizedNodeAuthority,
        constraint = member.status == MemberStatus::Active @ MolphaError::NodeNotActive,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    /// The key to revoke.
    #[account(
        mut,
        seeds = [ProviderKey::SEED_PREFIX, provider_key.key_id.to_le_bytes().as_ref()],
        bump = provider_key.bump,
    )]
    pub provider_key: Box<Account<'info, ProviderKey>>,
}
