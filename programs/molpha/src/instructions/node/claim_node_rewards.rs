//! Withdraw epoch rewards credited to a node.

use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token::{self, Token, TokenAccount, Transfer},
};

use crate::{
    error::MolphaError,
    events::RewardsClaimed,
    state::{Member, ProtocolConfig},
};

pub fn claim_node_rewards(ctx: Context<ClaimNodeRewards>) -> Result<()> {
    ctx.accounts.member.require_node()?;
    let amount = ctx.accounts.member.claimable_rewards;
    require!(amount > 0, MolphaError::NothingToClaim);
    require!(
        ctx.accounts.treasury.amount >= amount,
        MolphaError::TreasuryInsolvent
    );

    let config = &mut ctx.accounts.protocol_config;
    config.reward_liability = config
        .reward_liability
        .checked_sub(amount)
        .ok_or(MolphaError::RewardLiabilityUnderflow)?;
    ctx.accounts.member.claimable_rewards = 0;

    token::transfer(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.key(),
            Transfer {
                from: ctx.accounts.treasury.to_account_info(),
                to: ctx.accounts.destination.to_account_info(),
                authority: ctx.accounts.protocol_config.to_account_info(),
            },
            &[&ctx.accounts.protocol_config.seeds()],
        ),
        amount,
    )?;

    emit!(RewardsClaimed {
        node: ctx.accounts.member.key(),
        beneficiary: ctx.accounts.member.authority,
        amount,
        claimed_at: Clock::get()?.unix_timestamp,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct ClaimNodeRewards<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [ProtocolConfig::SEED_PREFIX],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(
        mut,
        has_one = authority @ MolphaError::UnauthorizedNodeAuthority,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Account<'info, Member>,

    #[account(
        mut,
        associated_token::mint = protocol_config.usdc_mint,
        associated_token::authority = protocol_config,
        associated_token::token_program = token_program,
    )]
    pub treasury: Account<'info, TokenAccount>,

    #[account(
        mut,
        associated_token::mint = protocol_config.usdc_mint,
        associated_token::authority = authority,
        associated_token::token_program = token_program,
    )]
    pub destination: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}
