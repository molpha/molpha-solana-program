//! Withdraw a member that is still waiting out the admission delay.

use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::AdditionCancelled,
    state::{Member, MemberKind, MemberStatus, ProtocolConfig},
};

/// By the protocol authority or the member's own. No registry version: the member was never in
/// one. A node never signed anything, so its deposit can be withdrawn without a cooldown. As when
/// a member leaves, its account and its key claim stay, so the key cannot be registered again.
pub fn cancel_addition(ctx: Context<CancelAddition>) -> Result<()> {
    let clock = Clock::get()?;
    let caller = ctx.accounts.caller.key();
    let member = &mut ctx.accounts.member;
    require!(
        caller == member.authority || caller == ctx.accounts.protocol_config.authority,
        MolphaError::UnauthorizedNodeAuthority
    );
    // Nothing can register in its place, and nothing can enter the registry before it.
    require!(
        member.kind != MemberKind::MolphaSigner,
        MolphaError::MolphaSignerNotRemovable
    );
    member.status = MemberStatus::Deactivated;
    member.withdrawable_slot = clock.slot;

    emit!(AdditionCancelled {
        member: member.key(),
        id: member.id,
        cancelled_by: caller,
        cancelled_at: clock.unix_timestamp,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct CancelAddition<'info> {
    /// The protocol authority or the member's own.
    pub caller: Signer<'info>,

    #[account(
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Box<Account<'info, ProtocolConfig>>,

    /// The waiting member.
    #[account(
        mut,
        constraint = member.status == MemberStatus::Pending @ MolphaError::AdditionNotPending,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,
}
