//! Restore a `Frozen` node after its freeze window (or earlier by protocol authority).

use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::NodeReinstated,
    state::{
        Node, NodeStatus, ProtocolConfig, Registry, RegistryHead, RegistryRoot, RegistryState,
        RegistryTransition,
    },
};

pub fn reinstate_node(ctx: Context<ReinstateNode>) -> Result<()> {
    let config = &ctx.accounts.protocol_config;
    let now = Clock::get()?.unix_timestamp;
    let is_authority = ctx.accounts.caller.key() == config.authority;

    require!(
        is_authority || now >= ctx.accounts.node.frozen_until,
        MolphaError::NodeStillFrozen
    );

    let node_key = ctx.accounts.node.key();
    // The node re-enters the registry with the key it holds now, which a rotation may have
    // changed while it was out.
    let key = (
        ctx.accounts.node.secp256k1_pubkey_x,
        ctx.accounts.node.secp256k1_pubkey_y,
    );
    let grace_active_until = ctx.accounts.protocol_config.get_grace_active_until(now)?;
    let index: u32 = ctx.accounts.registry_state.insert_node(
        &RegistryTransition {
            current: &ctx.accounts.current_registry,
            next: &ctx.accounts.new_registry,
            head: &ctx.accounts.registry_head,
            root: &ctx.accounts.new_registry_root,
            payer: &ctx.accounts.caller,
            system_program: &ctx.accounts.system_program,
            grace_active_until,
            min_signatures: ctx.accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
            root_bump: ctx.bumps.new_registry_root,
        },
        node_key,
        key,
    )?;

    let node = &mut ctx.accounts.node;
    node.status = NodeStatus::Active;

    emit!(NodeReinstated {
        node: node_key,
        node_authority: node.authority,
        index,
        registry_version: ctx.accounts.registry_state.current_version,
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
        constraint = node.status == NodeStatus::Frozen @ MolphaError::NodeNotFrozen,
        seeds = [Node::SEED_PREFIX, node.authority.as_ref()],
        bump = node.bump,
    )]
    pub node: Box<Account<'info, Node>>,

    pub system_program: Program<'info, System>,
}
