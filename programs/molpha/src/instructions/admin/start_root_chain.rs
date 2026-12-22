//! Start the registry's root chain at the current version, the anchor every mirror is built on.

use anchor_lang::prelude::*;

use crate::{
    events::RegistryAnchored,
    state::{ProtocolConfig, Registry, RegistryMut, RegistryState},
};

/// Runs once. `register_molpha_signer` comes first: a chain that starts without the Molpha signer
/// could never be synced. From here on every published version extends the chain.
pub fn start_root_chain(ctx: Context<StartRootChain>) -> Result<()> {
    let state = &mut ctx.accounts.registry_state;
    let min_signatures = ctx.accounts.protocol_config.min_signers;
    let mut registry = RegistryMut::load(ctx.accounts.current_registry.as_ref())?;
    let previous_root = state.start_root_chain(&mut registry, min_signatures)?;
    let (header, _) = registry.parts();
    emit!(RegistryAnchored {
        version: header.version,
        previous_root,
        root: header.root,
        published_at: header.active_from as u64,
        min_signatures,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct StartRootChain<'info> {
    pub authority: Signer<'info>,

    #[account(
        has_one = authority,
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(
        mut,
        seeds = [RegistryState::SEED_PREFIX],
        bump = registry_state.bump,
    )]
    pub registry_state: Account<'info, RegistryState>,

    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: AccountLoader<'info, Registry>,
}
