//! Put the Molpha signer in the reserved provider slot 0 (bit 64), whose signature every mirror
//! requires on a registry sync.

use anchor_lang::prelude::*;

use super::register_node::{verify_member_pop, MemberEndpoint, RegisterNodeArgs};
use crate::{
    error::MolphaError,
    events::ProviderRegistered,
    state::{
        compressed_key_x, KeyXClaim, ProtocolConfig, Provider, Registry, RegistryHead,
        RegistryRoot, RegistryState, RegistryTransition,
    },
    utils::require_valid_p2p_key,
};

/// Runs once, before `init_registry_head`. The signer is a `Provider` with the reserved id 0, so
/// its key rotates through `rotate_node_key`; it cannot be ejected. The admission delay does not
/// apply: there is no root yet, so no mirror can be following.
pub fn register_molpha_signer(
    ctx: Context<RegisterMolphaSigner>,
    args: RegisterNodeArgs,
) -> Result<()> {
    let MemberEndpoint::Provider { p2p_key } = args.endpoint else {
        return err!(MolphaError::MemberKindMismatch);
    };
    require_valid_p2p_key(&p2p_key)?;
    let owner = ctx.accounts.signer_authority.key();
    let key = verify_member_pop(ctx.program_id, owner, &args)?;

    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;
    let provider_key = accounts.provider.key();
    accounts
        .key_x_claim
        .init(provider_key, ctx.bumps.key_x_claim);
    accounts.registry_state.insert_molpha_signer(
        &RegistryTransition {
            current: &accounts.current_registry,
            next: &accounts.new_registry,
            head: &accounts.registry_head,
            root: &accounts.new_registry_root,
            payer: &accounts.signer_authority,
            system_program: &accounts.system_program,
            grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
            min_signatures: accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
            root_bump: ctx.bumps.new_registry_root,
        },
        provider_key,
        key,
    )?;
    accounts.provider.init(
        Provider::MOLPHA_SIGNER_ID,
        owner,
        key,
        p2p_key,
        ctx.bumps.provider,
    );
    accounts.provider.activate(0);

    emit!(ProviderRegistered {
        provider: provider_key,
        id: Provider::MOLPHA_SIGNER_ID,
        authority: owner,
        slot: 0,
        registry_version: accounts.registry_state.current_version,
        pubkey_x: key.0,
        pubkey_y: key.1,
        p2p_key,
        registered_at: now,
    });
    Ok(())
}

#[derive(Accounts)]
#[instruction(args: RegisterNodeArgs)]
pub struct RegisterMolphaSigner<'info> {
    pub authority: Signer<'info>,

    /// Rotates the signer's key later. Pays the rent of its accounts and the registry version.
    #[account(mut)]
    pub signer_authority: Signer<'info>,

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

    #[account(
        init,
        payer = signer_authority,
        space = Provider::SPACE,
        seeds = [Provider::SEED_PREFIX, Provider::MOLPHA_SIGNER_ID.to_le_bytes().as_ref()],
        bump,
    )]
    pub provider: Box<Account<'info, Provider>>,

    #[account(
        init,
        payer = signer_authority,
        space = KeyXClaim::SPACE,
        seeds = [KeyXClaim::SEED_PREFIX, compressed_key_x(&args.secp256k1_pubkey_compressed)],
        bump,
    )]
    pub key_x_claim: Box<Account<'info, KeyXClaim>>,

    pub system_program: Program<'info, System>,
}
