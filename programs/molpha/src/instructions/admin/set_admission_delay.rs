//! Set how long a registration waits before it enters the registry.

use anchor_lang::prelude::*;

use crate::{
    events::AdmissionDelaySet,
    state::{AdmissionPolicy, ProtocolConfig},
};

/// Raising the delay applies at once, lowering it only after the delay in force has passed.
/// Members already waiting keep the time they were given.
pub fn set_admission_delay(ctx: Context<SetAdmissionDelay>, delay_seconds: u32) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let policy = &mut ctx.accounts.admission_policy;
    policy.bump = ctx.bumps.admission_policy;
    policy.set(delay_seconds, now)?;

    emit!(AdmissionDelaySet {
        delay_seconds: policy.delay_seconds,
        next_delay_seconds: policy.next_delay_seconds,
        next_effective_at: policy.next_effective_at,
        set_at: now,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct SetAdmissionDelay<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        has_one = authority,
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Box<Account<'info, ProtocolConfig>>,

    // `init_if_needed`: a missing policy already means a delay of 0, which is what a new account
    // holds, and nothing ever closes it.
    #[account(
        init_if_needed,
        payer = authority,
        space = AdmissionPolicy::SPACE,
        seeds = [AdmissionPolicy::SEED_PREFIX],
        bump,
    )]
    pub admission_policy: Box<Account<'info, AdmissionPolicy>>,

    pub system_program: Program<'info, System>,
}
