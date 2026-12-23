//! Replace a member's signing key, publishing a registry version that names the new key.

use anchor_lang::prelude::*;
use molpha_verifier::{verify_key_rotation, KeyRotationProof};

use crate::{
    error::MolphaError,
    events::{NodeKeyRotated, ProviderKeyRotated},
    state::{
        compressed_key_x, KeyXClaim, Member, MemberKind, MemberStatus, ProtocolConfig, Registry,
        RegistryState, RegistryTransition,
    },
    utils::rotation_error,
};

/// A rotation takes both the authority (the transaction signer) and the member's current
/// signing key, which signs the rotation digest inside `proof`. The new key proves possession
/// of its secret over the same digest, so a rotation cannot install a rogue key. The digest is
/// bound to the member's account address, so the proof cannot be replayed on another member.
///
/// The new key's x coordinate is reserved for this member by a `KeyXClaim`, as at registration, so
/// the key (and its negation) is single-use. The old key's claim stays, so a retired key can never
/// be registered or rotated in again.
///
/// The member keeps its slot. The new version differs from the last only in that member's key, and
/// the last stays verifiable for its grace window with the old key.
pub fn rotate_node_key(ctx: Context<RotateNodeKey>, proof: KeyRotationProof) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    let member_key = accounts.member.key();
    let old_key = accounts.member.xy();
    let key_rotated_at = accounts.member.key_rotated_at;

    // Every rotation costs a registry version and a new key claim. One per settlement window
    // bounds that, and a compromised authority cannot churn the registry faster than that.
    let cooldown =
        i64::try_from(accounts.protocol_config.max_settlement_delay_seconds).unwrap_or(i64::MAX);
    require!(
        key_rotated_at == 0 || now >= key_rotated_at.saturating_add(cooldown),
        MolphaError::KeyRotationCooldownActive
    );

    let new_key = verify_key_rotation(
        &ctx.program_id.to_bytes(),
        &member_key.to_bytes(),
        &old_key,
        &proof,
    )
    .map_err(rotation_error)?;

    accounts.key_x_claim.init(member_key, ctx.bumps.key_x_claim);
    accounts.registry_state.replace_member_key(
        &RegistryTransition {
            current: &accounts.current_registry,
            next: &accounts.new_registry,
            payer: &accounts.node_owner,
            system_program: &accounts.system_program,
            grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
            min_signatures: accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
        },
        member_key,
        new_key,
    )?;
    let registry_version = accounts.registry_state.current_version;

    let member = &mut accounts.member;
    member.set_key(new_key, now);
    if member.kind == MemberKind::Node {
        emit!(NodeKeyRotated {
            node: member_key,
            node_authority: member.authority,
            index: u32::from(member.slot),
            registry_version,
            old_pubkey_x: old_key.0,
            old_pubkey_y: old_key.1,
            new_pubkey_x: new_key.0,
            new_pubkey_y: new_key.1,
            rotated_at: now,
        });
    } else {
        emit!(ProviderKeyRotated {
            provider: member_key,
            id: member.id,
            authority: member.authority,
            slot: member.slot,
            registry_version,
            old_pubkey_x: old_key.0,
            old_pubkey_y: old_key.1,
            new_pubkey_x: new_key.0,
            new_pubkey_y: new_key.1,
            rotated_at: now,
        });
    }
    Ok(())
}

#[derive(Accounts)]
#[instruction(proof: KeyRotationProof)]
pub struct RotateNodeKey<'info> {
    /// The member's authority. Pays for the new registry version and the new key's claim.
    #[account(mut)]
    pub node_owner: Signer<'info>,

    #[account(
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Box<Account<'info, ProtocolConfig>>,

    #[account(
        mut,
        seeds = [RegistryState::SEED_PREFIX],
        bump = registry_state.bump,
    )]
    pub registry_state: Box<Account<'info, RegistryState>>,

    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: AccountLoader<'info, Registry>,

    /// CHECK: the next registry version's PDA. The handler creates it, or takes over one that
    /// `extend_registry` allocated, and writes the snapshot.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.next_version.to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry: UncheckedAccount<'info>,

    /// The member whose key rotates.
    #[account(
        mut,
        constraint = member.authority == node_owner.key() @ MolphaError::UnauthorizedNodeAuthority,
        constraint = member.status == MemberStatus::Active @ MolphaError::NodeNotActive,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    #[account(
        init,
        payer = node_owner,
        space = KeyXClaim::SPACE,
        seeds = [KeyXClaim::SEED_PREFIX, compressed_key_x(&proof.new_public_key_compressed)],
        bump,
    )]
    pub key_x_claim: Box<Account<'info, KeyXClaim>>,

    pub system_program: Program<'info, System>,
}
