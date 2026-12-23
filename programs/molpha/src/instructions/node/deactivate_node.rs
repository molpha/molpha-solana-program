use anchor_lang::prelude::*;

use super::provider_keys::end_provider_key;
use crate::{
    error::MolphaError,
    events::{NodeDeactivated, ProviderEjected},
    state::{
        Member, MemberKind, MemberStatus, ProtocolConfig, ProviderKey, Registry, RegistryState,
        RegistryTransition,
    },
};

/// A node or a provider leaves by its own decision; a node can also leave by evidence
/// (`slash_offence`). The protocol authority cannot remove anyone, and the Molpha signer cannot
/// leave. Terminal: the id and the keys are not reused.
///
/// A node leaves the registry in a new version, and the last one keeps verifying its rounds for the
/// grace window. A provider's keys are revoked, which stops them at once.
pub fn deactivate_node(ctx: Context<DeactivateNode>) -> Result<()> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let bump = ctx.bumps.new_registry;
    let accounts = ctx.accounts;
    match accounts.member.kind {
        MemberKind::Node => remove_node(accounts, bump, now)?,
        MemberKind::Provider => end_every_provider_key(accounts, now)?,
        // Every mirror needs its signature to sync.
        MemberKind::MolphaSigner => return err!(MolphaError::MolphaSignerNotRemovable),
    }

    let member = &mut accounts.member;
    member.status = MemberStatus::Deactivated;
    member.withdrawable_slot = clock
        .slot
        .saturating_add(accounts.protocol_config.withdrawal_cooldown_slots);

    if member.kind == MemberKind::Node {
        emit!(NodeDeactivated {
            node: member.key(),
            node_authority: member.authority,
            new_registry_version: accounts.registry_state.current_version,
            deactivated_at: now,
        });
    } else {
        emit!(ProviderEjected {
            provider: member.key(),
            id: member.id,
            authority: member.authority,
            ejected_at: now,
        });
    }
    Ok(())
}

fn remove_node(accounts: &mut DeactivateNode<'_>, bump: Option<u8>, now: i64) -> Result<()> {
    let (Some(current), Some(next), Some(bump)) =
        (&accounts.current_registry, &accounts.new_registry, bump)
    else {
        return err!(MolphaError::MemberAccountsMissing);
    };
    let removed = accounts.registry_state.remove_nodes(
        &RegistryTransition {
            current,
            next,
            payer: &accounts.authority,
            system_program: &accounts.system_program,
            grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
            min_signatures: accounts.protocol_config.min_signers,
            now,
            bump,
        },
        &[accounts.member.id],
    )?;
    require!(removed, MolphaError::InvalidNodeAccount);
    Ok(())
}

fn end_every_provider_key(accounts: &mut DeactivateNode<'_>, now: i64) -> Result<()> {
    for key in [&mut accounts.provider_key, &mut accounts.other_provider_key]
        .into_iter()
        .flatten()
    {
        end_provider_key(&mut accounts.member, &mut accounts.registry_state, key, now)?;
    }
    require!(
        accounts.member.active_provider_keys() == 0,
        MolphaError::MemberAccountsMissing
    );
    Ok(())
}

#[derive(Accounts)]
pub struct DeactivateNode<'info> {
    /// The member's authority. Pays for the new registry version.
    #[account(mut)]
    pub authority: Signer<'info>,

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

    /// The current registry version. For a node; omit it for a provider.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: Option<AccountLoader<'info, Registry>>,

    /// CHECK: the next registry version's PDA, created and written by the handler.
    /// For a node; omit it for a provider.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.next_version.to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry: Option<UncheckedAccount<'info>>,

    /// The provider's active key; omit it for a node.
    #[account(
        mut,
        seeds = [ProviderKey::SEED_PREFIX, provider_key.key_id.to_le_bytes().as_ref()],
        bump = provider_key.bump,
    )]
    pub provider_key: Option<Box<Account<'info, ProviderKey>>>,

    /// The provider's other active key, when it is in the middle of a rotation.
    #[account(
        mut,
        seeds = [ProviderKey::SEED_PREFIX, other_provider_key.key_id.to_le_bytes().as_ref()],
        bump = other_provider_key.bump,
    )]
    pub other_provider_key: Option<Box<Account<'info, ProviderKey>>>,

    /// The member that leaves.
    #[account(
        mut,
        has_one = authority @ MolphaError::UnauthorizedNodeAuthority,
        constraint = member.status == MemberStatus::Active @ MolphaError::NodeNotActive,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    pub system_program: Program<'info, System>,
}
