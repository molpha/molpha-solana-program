//! Restore a `Frozen` node after its freeze window (or earlier by protocol authority).

use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::NodeReinstated,
    state::{Member, MemberStatus, ProtocolConfig, Registry, RegistryState, RegistryTransition},
};

pub fn reinstate_node(ctx: Context<ReinstateNode>) -> Result<()> {
    ctx.accounts.member.require_node()?;
    let config = &ctx.accounts.protocol_config;
    let now = Clock::get()?.unix_timestamp;
    let is_authority = ctx.accounts.caller.key() == config.authority;

    require!(
        is_authority || now >= ctx.accounts.member.frozen_until,
        MolphaError::NodeStillFrozen
    );

    let accounts = ctx.accounts;
    // The node re-enters the registry with the key it holds, in the lowest free slot.
    let node = &mut accounts.member;
    let slot = accounts.registry_state.insert_member(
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
        node.kind,
        node.key(),
        node.xy(),
    )?;
    node.activate(slot);

    emit!(NodeReinstated {
        node: node.key(),
        node_authority: node.authority,
        index: u32::from(slot),
        registry_version: accounts.registry_state.current_version,
        reinstated_at: now,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct ReinstateNode<'info> {
    /// Permissionless after `frozen_until`; authority may reinstate earlier.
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

    #[account(
        mut,
        constraint = member.status == MemberStatus::Frozen @ MolphaError::NodeNotFrozen,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    pub system_program: Program<'info, System>,
}
