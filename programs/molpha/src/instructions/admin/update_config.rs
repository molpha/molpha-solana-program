use anchor_lang::prelude::*;

use crate::{
    events::{ProtocolConfigUpdated, RegistryUpdated, RegistryVersionReason},
    state::{
        ProtocolConfig, Registry, RegistryHead, RegistryRef, RegistryRoot, RegistryState,
        RegistryTransition,
    },
};

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct UpdateConfigArgs {
    pub withdrawal_cooldown_slots: u64,
    pub minimum_node_deposit: u64,
    pub reward_per_signature: u64,
    pub max_settlement_delay_seconds: u64,
    pub challenger_bounty_bps: u16,
    pub x402_round_base: u64,
    pub min_signers: u8,
    /// Epoch parameters apply to epochs created after this update, never to existing ones.
    pub epoch_len_seconds: u64,
    pub ticket_grace_seconds: u64,
    pub target_tickets_per_epoch: u32,
    pub min_availability_bps: u16,
    pub min_availability_samples: u16,
    pub protocol_fee_bps: u16,
}

/// A new `min_signers` publishes a registry version, because the root commits to it: mirrors learn
/// it the way they learn a new member. Nothing else here reaches the registry.
pub fn update_config(ctx: Context<UpdateConfig>, args: UpdateConfigArgs) -> Result<()> {
    let protocol_config = &mut ctx.accounts.protocol_config;
    let min_signers_changed = protocol_config.min_signers != args.min_signers;
    protocol_config.reward_per_signature = args.reward_per_signature;
    protocol_config.max_settlement_delay_seconds = args.max_settlement_delay_seconds;
    protocol_config.challenger_bounty_bps = args.challenger_bounty_bps;
    protocol_config.minimum_node_deposit = args.minimum_node_deposit;
    protocol_config.withdrawal_cooldown_slots = args.withdrawal_cooldown_slots;
    protocol_config.x402_round_base = args.x402_round_base;
    protocol_config.min_signers = args.min_signers;
    protocol_config.epoch_len_seconds = args.epoch_len_seconds;
    protocol_config.ticket_grace_seconds = args.ticket_grace_seconds;
    protocol_config.target_tickets_per_epoch = args.target_tickets_per_epoch;
    protocol_config.min_availability_bps = args.min_availability_bps;
    protocol_config.min_availability_samples = args.min_availability_samples;
    protocol_config.protocol_fee_bps = args.protocol_fee_bps;
    protocol_config.validate()?;

    emit!(ProtocolConfigUpdated {
        reward_per_signature: args.reward_per_signature,
        max_settlement_delay_seconds: args.max_settlement_delay_seconds,
        challenger_bounty_bps: args.challenger_bounty_bps,
        minimum_node_deposit: args.minimum_node_deposit,
        withdrawal_cooldown_slots: args.withdrawal_cooldown_slots,
        x402_round_base: args.x402_round_base,
        min_signers: args.min_signers,
        epoch_len_seconds: args.epoch_len_seconds,
        ticket_grace_seconds: args.ticket_grace_seconds,
        target_tickets_per_epoch: args.target_tickets_per_epoch,
        min_availability_bps: args.min_availability_bps,
        min_availability_samples: args.min_availability_samples,
        protocol_fee_bps: args.protocol_fee_bps,
    });

    if min_signers_changed {
        publish_min_signers(ctx)?;
    }
    Ok(())
}

fn publish_min_signers(ctx: Context<UpdateConfig>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    let redundancy_buffer = accounts.registry_state.republish(&RegistryTransition {
        current: &accounts.current_registry,
        next: &accounts.new_registry,
        head: &accounts.registry_head,
        root: &accounts.new_registry_root,
        payer: &accounts.authority,
        system_program: &accounts.system_program,
        grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
        min_signatures: accounts.protocol_config.min_signers,
        now,
        bump: ctx.bumps.new_registry,
        root_bump: ctx.bumps.new_registry_root,
    })?;
    let registry = RegistryRef::load(&accounts.new_registry)?;
    emit!(RegistryUpdated {
        new_version: registry.version,
        node_count: u16::from(registry.node_count),
        redundancy_buffer,
        reason: RegistryVersionReason::PolicyChanged,
        updated_at: now,
        provider_count: u16::from(registry.provider_count),
    });
    Ok(())
}

#[derive(Accounts)]
pub struct UpdateConfig<'info> {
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

    /// CHECK: the next registry version's PDA, written only when `min_signers` changes. The
    /// handler creates it, or takes over one that `extend_registry` allocated.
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

    pub system_program: Program<'info, System>,
}
