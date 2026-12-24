//! Let a member's key sign: a registered member whose admission delay has passed, or a frozen node
//! whose freeze is over. Permissionless; the protocol authority may end a freeze early.
//!
//! - A node enters the registry, in the version this publishes, at the lowest free slot. The first
//!   one starts the chain of roots the mirrors follow. A node that was frozen comes back with the key
//!   it holds.
//! - The key of a provider, or of the Molpha signer, gets a `ProviderKey` and an entry in the provider
//!   log; no registry version is published. The Molpha signer's starts the log.

use anchor_lang::prelude::*;

use super::provider_keys::issue_provider_key;
use crate::{
    error::MolphaError,
    events::{NodeRegistered, NodeReinstated, ProviderRegistered},
    state::{
        Member, MemberKind, MemberStatus, ProtocolConfig, ProviderKey, Registry, RegistryState,
        RegistryTransition,
    },
    utils::pda_account::create_pda,
};

pub fn activate_member(ctx: Context<ActivateMember>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    let member = &accounts.member;
    match member.status {
        // Not even the protocol authority shortens an admission delay: the delay limits what a
        // stolen authority key can do.
        MemberStatus::Pending => {
            require!(now >= member.matures_at, MolphaError::AdditionNotMature)
        }
        MemberStatus::Frozen => {
            member.require_node()?;
            require!(
                now >= member.frozen_until
                    || accounts.caller.key() == accounts.protocol_config.authority,
                MolphaError::NodeStillFrozen
            )
        }
        MemberStatus::Active | MemberStatus::Deactivated | MemberStatus::Tombstoned => {
            return err!(MolphaError::AdditionNotPending)
        }
    }
    if member.kind == MemberKind::Node {
        admit_node(accounts, ctx.bumps.new_registry, now)
    } else {
        admit_provider(accounts, ctx.bumps.provider_key, now)
    }
}

/// Publish a registry version with the node added.
fn admit_node(accounts: &mut ActivateMember<'_>, bump: Option<u8>, now: i64) -> Result<()> {
    let (Some(current), Some(next), Some(bump)) =
        (&accounts.current_registry, &accounts.new_registry, bump)
    else {
        return err!(MolphaError::MemberAccountsMissing);
    };
    let member = &mut accounts.member;
    let was_frozen = member.status == MemberStatus::Frozen;
    let slot = accounts.registry_state.insert_node(
        &RegistryTransition {
            current,
            next,
            payer: &accounts.caller,
            system_program: &accounts.system_program,
            config: &accounts.protocol_config,
            now,
            bump,
        },
        member.id,
        member.xy(),
    )?;
    member.activate_node(slot);

    let registry_version = accounts.registry_state.current_version;
    if was_frozen {
        emit!(NodeReinstated {
            node: member.key(),
            node_authority: member.authority,
            index: u32::from(slot),
            registry_version,
            reinstated_at: now,
        });
    } else {
        emit!(NodeRegistered {
            node: member.key(),
            index: u32::from(slot),
            registry_version,
            owner: member.authority,
            ip: member.ip,
            port: member.port,
            security_deposit: member.locked_amount,
            registered_at: now,
            id: member.id,
        });
    }
    Ok(())
}

/// Give the provider's key its `ProviderKey`.
fn admit_provider(accounts: &mut ActivateMember<'_>, bump: Option<u8>, now: i64) -> Result<()> {
    let (Some(account), Some(bump)) = (&accounts.provider_key, bump) else {
        return err!(MolphaError::MemberAccountsMissing);
    };
    let member = &mut accounts.member;
    emit!(ProviderRegistered {
        provider: member.key(),
        id: member.id,
        authority: member.authority,
        p2p_key: member.p2p_key,
        registered_at: now,
    });
    let key = member.xy();
    let record = issue_provider_key(member, &mut accounts.registry_state, key, now, bump)?;
    create_pda(
        account,
        &accounts.caller,
        &accounts.system_program,
        ProviderKey::SPACE,
        &[
            ProviderKey::SEED_PREFIX,
            &record.key_id.to_le_bytes(),
            &[bump],
        ],
    )?;
    record.try_serialize(&mut &mut account.try_borrow_mut_data()?[..])?;
    member.activate_provider();
    Ok(())
}

#[derive(Accounts)]
pub struct ActivateMember<'info> {
    /// Pays for the new registry version, or for the `ProviderKey`.
    #[account(mut)]
    pub caller: Signer<'info>,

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

    /// The current registry version. For a node; omit it for the other kinds.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, registry_state.current_version.to_le_bytes().as_ref()],
        bump = current_registry.load()?.bump,
    )]
    pub current_registry: Option<AccountLoader<'info, Registry>>,

    /// CHECK: the next registry version's PDA, created and written by the handler.
    /// For a node; omit it for the other kinds.
    #[account(
        mut,
        seeds = [Registry::SEED_PREFIX, (registry_state.current_version + 1).to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry: Option<UncheckedAccount<'info>>,

    /// CHECK: the `ProviderKey` PDA of the next provider key id, created and written by the handler.
    /// For a provider or the Molpha signer; omit it for a node.
    #[account(
        mut,
        seeds = [ProviderKey::SEED_PREFIX, registry_state.next_provider_key_id.to_le_bytes().as_ref()],
        bump,
    )]
    pub provider_key: Option<UncheckedAccount<'info>>,

    /// The waiting member, or the frozen node.
    #[account(
        mut,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,

    pub system_program: Program<'info, System>,
}
