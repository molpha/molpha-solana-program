//! Admit a member: a node, a provider or the Molpha signer. All are co-signed by the protocol
//! authority, prove possession of the signing key the same way, and reserve it with a `KeyXClaim`.
//! `args.endpoint` names the kind:
//!
//! - A node locks the minimum deposit and enters the registry in the version this publishes, at the
//!   lowest free slot. The first one starts the chain of roots the mirrors follow.
//! - A provider locks nothing, since nothing slashes it. Its key gets a `ProviderKey` and an entry in
//!   the provider log; no registry version is published.
//! - The Molpha signer is a provider that registers first, as member 0, and starts the provider log.
//!
//! While an admission delay is in force the member stays `Pending` instead: its key is in no version
//! and in no `ProviderKey`, so it can sign nothing, and `activate_addition` does the rest.

use super::provider_keys::issue_provider_key;
use crate::{
    error::MolphaError,
    events::{AdditionQueued, NodeRegistered, ProviderRegistered, RegistryAnchored},
    state::{
        compressed_key_x, derive_node_id, KeyXClaim, Member, MemberEndpoint, MemberKind,
        ProtocolConfig, ProviderKey, Registry, RegistryRef, RegistryState, RegistryTransition,
    },
    utils::{pda_account::create_pda, pop_error},
};
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};
use molpha_verifier::{registry_sync::registry_anchor, validate_key_and_verify_pop, SignerXy};

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct RegisterNodeArgs {
    pub registration_salt: [u8; 32],
    pub endpoint: MemberEndpoint,
    pub secp256k1_pubkey_compressed: [u8; 33],
    /// Proof of possession, `MOLPHA_NODE_POP_V1` over the node id
    /// `keccak256("MOLPHA_NODE_ID_V1" ‖ node_owner ‖ key ‖ salt)`, whatever the kind.
    pub pop_sig_r: [u8; 32],
    pub pop_sig_s: [u8; 32],
}

pub fn register_node(ctx: Context<RegisterNode>, args: RegisterNodeArgs) -> Result<()> {
    args.endpoint.validate()?;
    let accounts = ctx.accounts;
    let owner = accounts.node_owner.key();
    let key = verify_member_pop(ctx.program_id, owner, &args)?;
    let now = Clock::get()?.unix_timestamp;

    // The `member` PDA was derived from `next_member_id` before this runs; take it now.
    let id = accounts.registry_state.take_member_id()?;
    let kind = args.endpoint.kind();
    if kind == MemberKind::MolphaSigner {
        require!(
            id == Member::MOLPHA_SIGNER_ID,
            MolphaError::MolphaSignerAlreadyRegistered
        );
    } else {
        require!(
            id != Member::MOLPHA_SIGNER_ID,
            MolphaError::MolphaSignerMissing
        );
    }

    let deposit = if kind == MemberKind::Node {
        lock_deposit(accounts)?
    } else {
        0
    };
    let delay = accounts.registry_state.admission_delay.current(now);
    let matures_at = now.saturating_add(i64::from(delay));
    accounts.member.init(
        id,
        owner,
        key,
        &args.endpoint,
        deposit,
        now,
        matures_at,
        ctx.bumps.member,
    );
    let member = accounts.member.key();
    accounts.key_x_claim.init(member, ctx.bumps.key_x_claim);

    if delay > 0 {
        emit!(AdditionQueued {
            member,
            id,
            kind,
            authority: owner,
            pubkey_x: key.0,
            pubkey_y: key.1,
            matures_at,
            queued_at: now,
        });
        return Ok(());
    }

    admit_member(
        &mut accounts.member,
        &mut accounts.registry_state,
        &accounts.protocol_config,
        Admission {
            payer: &accounts.node_owner,
            system_program: &accounts.system_program,
            current_registry: accounts.current_registry.as_ref(),
            new_registry: accounts.new_registry.as_deref().zip(ctx.bumps.new_registry),
            provider_key: accounts.provider_key.as_deref().zip(ctx.bumps.provider_key),
        },
        now,
    )
}

/// Check the salt and the proof of possession of the key being registered. Returns the key.
fn verify_member_pop(
    program_id: &Pubkey,
    owner: Pubkey,
    args: &RegisterNodeArgs,
) -> Result<SignerXy> {
    require!(
        args.registration_salt != [0u8; 32],
        MolphaError::InvalidRegistrationSalt
    );
    let node_id = derive_node_id(
        owner,
        &args.secp256k1_pubkey_compressed,
        &args.registration_salt,
    );
    validate_key_and_verify_pop(
        &program_id.to_bytes(),
        &node_id,
        &args.secp256k1_pubkey_compressed,
        &args.pop_sig_r,
        &args.pop_sig_s,
    )
    .map_err(pop_error)
}

/// Move a node's deposit into the vault. Returns the amount.
fn lock_deposit(accounts: &RegisterNode<'_>) -> Result<u64> {
    let (Some(owner_usdc), Some(node_deposit_vault)) =
        (&accounts.owner_usdc, &accounts.node_deposit_vault)
    else {
        return err!(MolphaError::MemberAccountsMissing);
    };

    // Principal goes into the node-deposit vault, never the treasury, so no reward or bounty
    // payout can reach it.
    let deposit = accounts.protocol_config.minimum_node_deposit;
    token::transfer(
        CpiContext::new(
            accounts.token_program.key(),
            Transfer {
                from: owner_usdc.to_account_info(),
                to: node_deposit_vault.to_account_info(),
                authority: accounts.node_owner.to_account_info(),
            },
        ),
        deposit,
    )?;
    Ok(deposit)
}

/// What it takes to admit a pending member. Which accounts are needed depends on its kind: the two
/// registry versions for a node, the `ProviderKey` for a provider or the Molpha signer.
pub(crate) struct Admission<'a, 'info> {
    pub payer: &'a AccountInfo<'info>,
    pub system_program: &'a AccountInfo<'info>,
    pub current_registry: Option<&'a AccountLoader<'info, Registry>>,
    /// The next version's PDA and its bump.
    pub new_registry: Option<(&'a AccountInfo<'info>, u8)>,
    /// The PDA of the next provider key id and its bump.
    pub provider_key: Option<(&'a AccountInfo<'info>, u8)>,
}

/// Let a pending member's key sign, from `now` on.
pub(crate) fn admit_member(
    member: &mut Account<'_, Member>,
    registry_state: &mut RegistryState,
    config: &ProtocolConfig,
    admission: Admission<'_, '_>,
    now: i64,
) -> Result<()> {
    if member.kind == MemberKind::Node {
        admit_node(member, registry_state, config, admission, now)
    } else {
        admit_provider(member, registry_state, admission, now)
    }
}

/// Publish a registry version with the node added.
fn admit_node(
    member: &mut Account<'_, Member>,
    registry_state: &mut RegistryState,
    config: &ProtocolConfig,
    admission: Admission<'_, '_>,
    now: i64,
) -> Result<()> {
    let (Some(current), Some((next, bump))) = (admission.current_registry, admission.new_registry)
    else {
        return err!(MolphaError::MemberAccountsMissing);
    };
    let is_first = !registry_state.has_root();
    let slot = registry_state.insert_node(
        &RegistryTransition {
            current,
            next,
            payer: admission.payer,
            system_program: admission.system_program,
            grace_active_until: config.get_grace_active_until(now)?,
            min_signatures: config.min_signers,
            now,
            bump,
        },
        member.id,
        member.xy(),
    )?;
    member.activate_node(slot);

    let registry_version = registry_state.current_version;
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
    if is_first {
        let published = RegistryRef::load(next)?;
        emit!(RegistryAnchored {
            version: registry_version,
            previous_root: registry_anchor(&crate::ID.to_bytes()),
            root: published.root,
            published_at: u64::try_from(published.active_from).unwrap_or_default(),
            min_signatures: published.min_signatures,
        });
    }
    Ok(())
}

/// Give the provider's key its `ProviderKey`.
fn admit_provider(
    member: &mut Account<'_, Member>,
    registry_state: &mut RegistryState,
    admission: Admission<'_, '_>,
    now: i64,
) -> Result<()> {
    let Some((account, bump)) = admission.provider_key else {
        return err!(MolphaError::MemberAccountsMissing);
    };
    emit!(ProviderRegistered {
        provider: member.key(),
        id: member.id,
        authority: member.authority,
        p2p_key: member.p2p_key,
        registered_at: now,
    });
    let key = member.xy();
    let record = issue_provider_key(member, registry_state, key, now, bump)?;
    create_pda(
        account,
        admission.payer,
        admission.system_program,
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
#[instruction(args: RegisterNodeArgs)]
pub struct RegisterNode<'info> {
    /// The protocol authority: every member is admitted with its signature.
    pub authority: Signer<'info>,

    /// The member's authority. Pays the rent of every account this creates, and a node's deposit.
    #[account(mut)]
    pub node_owner: Signer<'info>,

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
        seeds = [Registry::SEED_PREFIX, registry_state.next_version.to_le_bytes().as_ref()],
        bump,
    )]
    pub new_registry: Option<UncheckedAccount<'info>>,

    /// CHECK: the `ProviderKey` PDA of the next provider key id, created and written by the handler.
    /// For a provider or the Molpha signer; omit it for a node, or while an admission delay is in
    /// force.
    #[account(
        mut,
        seeds = [ProviderKey::SEED_PREFIX, registry_state.next_provider_key_id.to_le_bytes().as_ref()],
        bump,
    )]
    pub provider_key: Option<UncheckedAccount<'info>>,

    /// The member being registered, at the next member id.
    #[account(
        init,
        payer = node_owner,
        space = Member::SPACE,
        seeds = [Member::SEED_PREFIX, registry_state.next_member_id.to_le_bytes().as_ref()],
        bump,
    )]
    pub member: Box<Account<'info, Member>>,

    /// Reserves the key's x coordinate, so a duplicate or negated key cannot be registered.
    #[account(
        init,
        payer = node_owner,
        space = KeyXClaim::SPACE,
        seeds = [KeyXClaim::SEED_PREFIX, compressed_key_x(&args.secp256k1_pubkey_compressed)],
        bump,
    )]
    pub key_x_claim: Box<Account<'info, KeyXClaim>>,

    /// The node owner's USDC, which pays the deposit; omit it for the other kinds.
    #[account(
        mut,
        associated_token::mint = protocol_config.usdc_mint,
        associated_token::authority = node_owner,
        associated_token::token_program = token_program,
    )]
    pub owner_usdc: Option<Box<Account<'info, TokenAccount>>>,

    /// The node-deposit vault; omit it for the other kinds.
    #[account(
        mut,
        associated_token::mint = protocol_config.usdc_mint,
        associated_token::authority = registry_state,
        associated_token::token_program = token_program,
    )]
    pub node_deposit_vault: Option<Box<Account<'info, TokenAccount>>>,

    pub system_program: Program<'info, System>,
    pub token_program: Program<'info, Token>,
}
