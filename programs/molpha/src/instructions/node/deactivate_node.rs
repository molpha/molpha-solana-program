use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::{NodeDeactivated, ProviderEjected, RegistryUpdated, RegistryVersionReason},
    state::{
        Member, MemberKind, MemberStatus, ProtocolConfig, Registry, RegistryRef, RegistryState,
        RegistryTransition,
    },
};

/// A node or a provider leaves the registry by its own decision; a node can also leave by
/// evidence (`slash_offence`). The protocol authority cannot remove anyone, and the Molpha signer
/// cannot leave. Terminal: the id and the key are not reused.
pub fn deactivate_node(ctx: Context<DeactivateNode>) -> Result<()> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let accounts = ctx.accounts;
    accounts.registry_state.remove_member(
        &RegistryTransition {
            current: &accounts.current_registry,
            next: &accounts.new_registry,
            payer: &accounts.authority,
            system_program: &accounts.system_program,
            grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
            min_signatures: accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
        },
        accounts.member.key(),
    )?;
    let registry_version = accounts.registry_state.current_version;

    let member = &mut accounts.member;
    member.status = MemberStatus::Deactivated;
    member.withdrawable_slot = clock
        .slot
        .saturating_add(accounts.protocol_config.withdrawal_cooldown_slots);

    if member.kind == MemberKind::Node {
        emit!(NodeDeactivated {
            node: member.key(),
            node_authority: member.authority,
            new_registry_version: registry_version,
            deactivated_at: now,
        });
        return Ok(());
    }

    let registry = RegistryRef::load(&accounts.new_registry)?;
    emit!(RegistryUpdated {
        new_version: registry_version,
        node_count: u16::from(registry.node_count),
        redundancy_buffer: registry.redundancy_buffer,
        reason: RegistryVersionReason::ProviderEjected,
        updated_at: now,
        provider_count: u16::from(registry.provider_count),
    });
    emit!(ProviderEjected {
        provider: member.key(),
        id: member.id,
        authority: member.authority,
        slot: member.slot,
        registry_version,
        ejected_at: now,
    });
    Ok(())
}

#[derive(Accounts)]
pub struct DeactivateNode<'info> {
    /// The member's authority. Pays for the new registry version.
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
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

    /// The member that leaves.
    #[account(
        mut,
        has_one = authority @ MolphaError::UnauthorizedNodeAuthority,
        constraint = member.status == MemberStatus::Active @ MolphaError::NodeNotActive,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    pub system_program: Program<'info, System>,
}
