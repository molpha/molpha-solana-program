//! Withdraw a member that is still waiting out the admission delay.

use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::AdditionCancelled,
    state::{Node, NodeStatus, PendingAddition, ProtocolConfig, Provider, ProviderStatus},
};

/// By the protocol authority or the member's own. No registry version: the member was never in
/// one. A node never signed anything, so its deposit can be withdrawn without a cooldown. As when
/// a member leaves, its account and its key claim stay, so neither can be registered again.
pub fn cancel_addition(ctx: Context<CancelAddition>) -> Result<()> {
    let clock = Clock::get()?;
    let accounts = ctx.accounts;
    let member_authority = match (&mut accounts.node, &mut accounts.provider) {
        (Some(node), None) => {
            node.status = NodeStatus::Deactivated;
            node.withdrawable_slot = clock.slot;
            node.authority
        }
        (None, Some(provider)) => {
            provider.status = ProviderStatus::Removed;
            provider.authority
        }
        _ => return err!(MolphaError::ExactlyOneMember),
    };
    let caller = accounts.caller.key();
    require!(
        caller == member_authority || caller == accounts.protocol_config.authority,
        MolphaError::UnauthorizedNodeAuthority
    );

    emit!(AdditionCancelled {
        member: accounts.pending_addition.member,
        cancelled_by: caller,
        cancelled_at: clock.unix_timestamp,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct CancelAddition<'info> {
    /// The protocol authority, the node owner or the provider authority.
    pub caller: Signer<'info>,

    #[account(
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Box<Account<'info, ProtocolConfig>>,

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
}
