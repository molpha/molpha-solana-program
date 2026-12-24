//! Set the policy a registry version is published with: `min_signers` and the redundancy buffer.

use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::RegistryPolicyUpdated,
    state::{ProtocolConfig, Registry, RegistryState, RegistryTransition},
};

/// A new `min_signers` publishes a registry version, because the root commits to it: mirrors learn
/// it the way they learn a new node. Before the first node there is no root yet, and the first
/// version takes it.
///
/// The redundancy buffer is not in the root, so a version that changes only the buffer would be
/// empty to a mirror. A new one waits in the config for the next version, whatever publishes it.
/// It cannot be applied to the current version in place: slashing and tickets redraw past
/// committees with the buffer in the snapshot.
pub fn update_registry_policy(
    ctx: Context<UpdateRegistryPolicy>,
    min_signers: u8,
    redundancy_buffer: u8,
) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    let config = &mut accounts.protocol_config;
    let min_signers_changed = config.min_signers != min_signers;
    require!(
        min_signers_changed || config.redundancy_buffer != redundancy_buffer,
        MolphaError::RegistryPolicyUnchanged
    );
    config.min_signers = min_signers;
    config.redundancy_buffer = redundancy_buffer;
    config.validate()?;

    emit!(RegistryPolicyUpdated {
        min_signers,
        redundancy_buffer,
        updated_at: now,
    });

    if min_signers_changed && accounts.registry_state.has_root() {
        accounts.registry_state.republish(&RegistryTransition {
            current: &accounts.current_registry,
            next: &accounts.new_registry,
            payer: &accounts.authority,
            system_program: &accounts.system_program,
            config: &accounts.protocol_config,
            now,
            bump: ctx.bumps.new_registry,
        })?;
    }
    Ok(())
}

#[derive(Accounts)]
pub struct UpdateRegistryPolicy<'info> {
    /// Pays for the new registry version, when there is one.
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        mut,
        has_one = authority,
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump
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

    /// CHECK: the next registry version's PDA, created and written only when `min_signers` changes.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, (registry_state.current_version + 1).to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}
