//! Permissionless: admit a member whose admission delay has passed.

use anchor_lang::prelude::*;

use super::register_node::{admit_member, Admission};
use crate::{
    error::MolphaError,
    state::{Member, MemberStatus, ProtocolConfig, ProviderKey, Registry, RegistryState},
};

pub fn activate_addition(ctx: Context<ActivateAddition>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    require!(
        now >= accounts.member.matures_at,
        MolphaError::AdditionNotMature
    );
    admit_member(
        &mut accounts.member,
        &mut accounts.registry_state,
        &accounts.protocol_config,
        Admission {
            payer: &accounts.caller,
            system_program: &accounts.system_program,
            current_registry: accounts.current_registry.as_ref(),
            new_registry: accounts.new_registry.as_deref().zip(ctx.bumps.new_registry),
            provider_key: accounts.provider_key.as_deref().zip(ctx.bumps.provider_key),
        },
        now,
    )
}

#[derive(Accounts)]
pub struct ActivateAddition<'info> {
    /// Pays for the new registry version, or for the `ProviderKey`.
    #[account(mut)]
    pub caller: Signer<'info>,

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

    /// The current registry version. For a node; omit it for the other kinds.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: Option<AccountLoader<'info, Registry>>,

    /// CHECK: the next registry version's PDA, created and written by the handler.
    /// For a node; omit it for the other kinds.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.next_version.to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry: Option<UncheckedAccount<'info>>,

    /// CHECK: the `ProviderKey` PDA of the next provider key id, created and written by the handler.
    /// For a provider or the Molpha signer; omit it for a node.
    #[account(
        mut,
        seeds = [ProviderKey::SEED_PREFIX, registry_state.next_provider_key_id.to_le_bytes().as_ref()],
        bump,
    )]
    pub provider_key: Option<UncheckedAccount<'info>>,

    /// The waiting member.
    #[account(
        mut,
        constraint = member.status == MemberStatus::Pending @ MolphaError::AdditionNotPending,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    pub system_program: Program<'info, System>,
}
