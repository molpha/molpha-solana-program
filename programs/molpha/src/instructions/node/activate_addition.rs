//! Permissionless: put a member whose admission delay has passed into the registry.

use anchor_lang::prelude::*;

use super::register_node::{admit_node, admit_provider};
use crate::{
    error::MolphaError,
    state::{
        Node, NodeStatus, PendingAddition, ProtocolConfig, Provider, ProviderStatus, Registry,
        RegistryHead, RegistryRoot, RegistryState, RegistryTransition,
    },
};

/// Pass exactly one of `node` and `provider`: the member the pending record names.
pub fn activate_addition(ctx: Context<ActivateAddition>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    require!(
        now >= accounts.pending_addition.matures_at,
        MolphaError::AdditionNotMature
    );

    let transition = RegistryTransition {
        current: &accounts.current_registry,
        next: &accounts.new_registry,
        head: &accounts.registry_head,
        root: &accounts.new_registry_root,
        payer: &accounts.caller,
        system_program: &accounts.system_program,
        grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
        min_signatures: accounts.protocol_config.min_signers,
        now,
        bump: ctx.bumps.new_registry,
        root_bump: ctx.bumps.new_registry_root,
    };
    match (&mut accounts.node, &mut accounts.provider) {
        (Some(node), None) => admit_node(node, &mut accounts.registry_state, &transition),
        (None, Some(provider)) => {
            admit_provider(provider, &mut accounts.registry_state, &transition)
        }
        _ => err!(MolphaError::ExactlyOneMember),
    }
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

    /// CHECK: the root chain's head; the handler checks its owner and type.
    #[account(mut, seeds = [RegistryHead::SEED_PREFIX], bump)]
    pub registry_head: UncheckedAccount<'info>,

    /// CHECK: the next version's root, which the handler creates once the chain has started.
    #[account(
        mut,
        seeds = [RegistryRoot::SEED_PREFIX, registry_state.next_version.to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry_root: UncheckedAccount<'info>,

    #[account(
        mut,
        close = rent_payer,
        seeds = [PendingAddition::SEED_PREFIX, pending_addition.key_x.as_ref()],
        bump = pending_addition.bump,
    )]
    pub pending_addition: Box<Account<'info, PendingAddition>>,

    /// CHECK: rent receiver; must be the account that paid for the pending record.
    #[account(mut, address = pending_addition.payer @ MolphaError::InvalidRentReceiver)]
    pub rent_payer: UncheckedAccount<'info>,

    /// The waiting node; omit it for a provider.
    #[account(
        mut,
        address = pending_addition.member @ MolphaError::InvalidNodeAccount,
        constraint = node.status == NodeStatus::Pending @ MolphaError::AdditionNotPending,
    )]
    pub node: Option<Box<Account<'info, Node>>>,

    /// The waiting provider; omit it for a node.
    #[account(
        mut,
        address = pending_addition.member @ MolphaError::InvalidNodeAccount,
        constraint = provider.status == ProviderStatus::Pending @ MolphaError::AdditionNotPending,
    )]
    pub provider: Option<Box<Account<'info, Provider>>>,

    pub system_program: Program<'info, System>,
}
