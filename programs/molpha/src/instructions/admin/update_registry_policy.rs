use anchor_lang::prelude::*;

use crate::{
    events::RedundancyBufferStaged,
    state::{ProtocolConfig, Registry, RegistryState},
};

/// Change the redundancy buffer, from the next registry version on.
///
/// The buffer is not in the root, so a version that changes only the buffer would be empty to a
/// mirror. The change is staged instead, and the next version published for any other reason takes
/// it. It cannot be applied to the current version in place: slashing and tickets redraw past
/// committees with the buffer in the snapshot.
pub fn update_registry_policy(
    ctx: Context<UpdateRegistryPolicy>,
    redundancy_buffer: u8,
) -> Result<()> {
    let in_force = ctx.accounts.current_registry.load()?.redundancy_buffer;
    let state = &mut ctx.accounts.registry_state;
    state.stage_buffer(redundancy_buffer, in_force)?;
    emit!(RedundancyBufferStaged {
        redundancy_buffer,
        current_version: state.current_version,
        staged_at: Clock::get()?.unix_timestamp,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct UpdateRegistryPolicy<'info> {
    pub authority: Signer<'info>,

    #[account(
        has_one = authority,
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(
        mut,
        seeds = [RegistryState::SEED_PREFIX],
        bump = registry_state.bump,
    )]
    pub registry_state: Account<'info, RegistryState>,

    #[account(
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: AccountLoader<'info, Registry>,
}
