//! Start the registry's root chain at the current version, the anchor every mirror is built on.

use anchor_lang::prelude::*;

use crate::{
    events::RegistryAnchored,
    state::{ProtocolConfig, Registry, RegistryHead, RegistryRef, RegistryRoot, RegistryState},
};

/// Runs once. `register_molpha_signer` comes first: a chain that starts without the Molpha signer
/// could never be synced. From here on every published version extends the chain.
pub fn init_registry_head(ctx: Context<InitRegistryHead>) -> Result<()> {
    let root = {
        let registry = RegistryRef::load(ctx.accounts.current_registry.as_ref())?;
        ctx.accounts.registry_head.init_anchor(
            &registry,
            ctx.accounts.protocol_config.min_signers,
            ctx.bumps.registry_head,
        )?
    };
    emit!(RegistryAnchored {
        version: root.version,
        previous_root: root.previous_root,
        root: root.root,
        published_at: root.published_at,
        min_signatures: root.min_signatures,
    });
    ctx.accounts.registry_root.set_inner(RegistryRoot {
        bump: ctx.bumps.registry_root,
        ..root
    });
    Ok(())
}

#[derive(Accounts)]
pub struct InitRegistryHead<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        has_one = authority,
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Box<Account<'info, ProtocolConfig>>,

    #[account(
        seeds = [RegistryState::SEED_PREFIX],
        bump = registry_state.bump,
    )]
    pub registry_state: Box<Account<'info, RegistryState>>,

    #[account(
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: AccountLoader<'info, Registry>,

    #[account(
        init,
        payer = authority,
        space = RegistryHead::SPACE,
        seeds = [RegistryHead::SEED_PREFIX],
        bump,
    )]
    pub registry_head: Box<Account<'info, RegistryHead>>,

    #[account(
        init,
        payer = authority,
        space = RegistryRoot::SPACE,
        seeds = [RegistryRoot::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump,
    )]
    pub registry_root: Box<Account<'info, RegistryRoot>>,

    pub system_program: Program<'info, System>,
}
