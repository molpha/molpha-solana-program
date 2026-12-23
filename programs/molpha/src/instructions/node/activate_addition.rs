//! Permissionless: put a member whose admission delay has passed into the registry.

use anchor_lang::prelude::*;

use super::register_node::admit_member;
use crate::{
    error::MolphaError,
    state::{Member, MemberStatus, ProtocolConfig, Registry, RegistryState, RegistryTransition},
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
        &RegistryTransition {
            current: &accounts.current_registry,
            next: &accounts.new_registry,
            payer: &accounts.caller,
            system_program: &accounts.system_program,
            grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
            min_signatures: accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
        },
    )
}

#[derive(Accounts)]
pub struct ActivateAddition<'info> {
    /// Pays for the new registry version.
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
