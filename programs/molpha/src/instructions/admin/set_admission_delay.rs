//! Set how long a registration waits before it enters the registry.

use anchor_lang::prelude::*;

use crate::{
    events::AdmissionDelaySet,
    state::{ProtocolConfig, RegistryState},
};

/// Raising the delay applies at once, lowering it only after the delay in force has passed.
/// Members already waiting keep the time they were given.
pub fn set_admission_delay(ctx: Context<SetAdmissionDelay>, delay_seconds: u32) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let delay = &mut ctx.accounts.registry_state.admission_delay;
    delay.set(delay_seconds, now)?;

    emit!(AdmissionDelaySet {
        delay_seconds: delay.delay_seconds,
        next_delay_seconds: delay.next_delay_seconds,
        next_effective_at: delay.next_effective_at,
        set_at: now,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct SetAdmissionDelay<'info> {
    pub authority: Signer<'info>,

    #[account(
        has_one = authority,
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
}
