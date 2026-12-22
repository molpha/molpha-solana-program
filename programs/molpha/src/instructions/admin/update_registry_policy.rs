use anchor_lang::prelude::*;

use crate::{
    events::{RedundancyBufferStaged, RegistryUpdated, RegistryVersionReason},
    state::{
        ProtocolConfig, Registry, RegistryHead, RegistryRoot, RegistryState, RegistryTransition,
    },
};

/// Change the redundancy buffer.
///
/// The buffer is not in the root, so a version that changes only the buffer would be empty to a
/// mirror. Once the root chain has started the change is staged, and the next version published for
/// any other reason takes it. It cannot be applied to the current version in place: slashing and
/// tickets redraw past committees with the buffer in the snapshot.
pub fn update_registry_policy(
    ctx: Context<UpdateRegistryPolicy>,
    redundancy_buffer: u8,
) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    if let Some(mut head) = RegistryHead::load(&ctx.accounts.registry_head)? {
        let in_force = ctx.accounts.current_registry.load()?.redundancy_buffer;
        head.stage_buffer(redundancy_buffer, in_force)?;
        head.save(&ctx.accounts.registry_head)?;
        emit!(RedundancyBufferStaged {
            redundancy_buffer,
            current_version: ctx.accounts.registry_state.current_version,
            staged_at: now,
        });
        return Ok(());
    }

    let grace_active_until = ctx.accounts.protocol_config.get_grace_active_until(now)?;
    // Membership is unchanged; read before the transition bumps `registry_state.next_version`,
    // which would break exit validation on `new_registry`'s version seed.
    let (node_count, provider_count) = {
        let current = ctx.accounts.current_registry.load()?;
        (current.node_count, current.provider_count)
    };
    ctx.accounts.registry_state.set_redundancy_buffer(
        &RegistryTransition {
            current: &ctx.accounts.current_registry,
            next: &ctx.accounts.new_registry,
            head: &ctx.accounts.registry_head,
            root: &ctx.accounts.new_registry_root,
            payer: &ctx.accounts.authority,
            system_program: &ctx.accounts.system_program,
            grace_active_until,
            min_signatures: ctx.accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
            root_bump: ctx.bumps.new_registry_root,
        },
        redundancy_buffer,
    )?;

    emit!(RegistryUpdated {
        new_version: ctx.accounts.registry_state.current_version,
        node_count: u16::from(node_count),
        redundancy_buffer,
        reason: RegistryVersionReason::PolicyChanged,
        updated_at: now,
        provider_count: u16::from(provider_count),
    });
    Ok(())
}

#[derive(Accounts)]
pub struct UpdateRegistryPolicy<'info> {
    #[account(mut)]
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
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: AccountLoader<'info, Registry>,

    /// CHECK: the next registry version's PDA. The handler creates it, or takes over one that
    /// `extend_registry` allocated, and writes the snapshot.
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
