//! Admit a member to the registry: a node, a provider signer or the Molpha signer. All are
//! co-signed by the protocol authority, prove possession of the signing key the same way, reserve
//! it with a `KeyXClaim`, and enter the registry in the version this publishes. `args.endpoint`
//! names the kind:
//!
//! - A node locks the minimum deposit and takes the lowest free node slot.
//! - A provider locks nothing, since nothing slashes it, and takes the lowest free provider slot
//!   from 1. It signs at bit `64 + slot`.
//! - The Molpha signer is a provider in the reserved slot 0. It registers first, and the version
//!   that adds it starts the root chain the mirrors follow.
//!
//! While an admission delay is in force the member stays `Pending` instead, and
//! `activate_addition` publishes the version.

use crate::{
    error::MolphaError,
    events::{AdditionQueued, NodeRegistered, ProviderRegistered, RegistryAnchored},
    state::{
        compressed_key_x, derive_node_id, KeyXClaim, Member, MemberEndpoint, MemberKind,
        ProtocolConfig, Registry, RegistryRef, RegistryState, RegistryTransition,
    },
    utils::pop_error,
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
        &RegistryTransition {
            current: &accounts.current_registry,
            next: &accounts.new_registry,
            payer: &accounts.node_owner,
            system_program: &accounts.system_program,
            grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
            min_signatures: accounts.protocol_config.min_signers,
            now,
            bump: ctx.bumps.new_registry,
        },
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
        return err!(MolphaError::NodeDepositAccountsMissing);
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

/// Publish a registry version with a pending member added.
pub(crate) fn admit_member(
    member: &mut Account<'_, Member>,
    registry_state: &mut RegistryState,
    transition: &RegistryTransition<'_, '_>,
) -> Result<()> {
    let slot = registry_state.insert_member(transition, member.kind, member.key(), member.xy())?;
    member.activate(slot);

    let registry_version = registry_state.current_version;
    if member.kind == MemberKind::Node {
        emit!(NodeRegistered {
            node: member.key(),
            index: u32::from(slot),
            registry_version,
            owner: member.authority,
            ip: member.ip,
            port: member.port,
            security_deposit: member.locked_amount,
            registered_at: transition.now,
            id: member.id,
        });
        return Ok(());
    }

    emit!(ProviderRegistered {
        provider: member.key(),
        id: member.id,
        authority: member.authority,
        slot,
        registry_version,
        pubkey_x: member.x,
        pubkey_y: member.y,
        p2p_key: member.p2p_key,
        registered_at: transition.now,
    });
    if member.kind == MemberKind::MolphaSigner {
        let published = RegistryRef::load(transition.next)?;
        emit!(RegistryAnchored {
            version: registry_version,
            previous_root: registry_anchor(&crate::ID.to_bytes()),
            root: registry_state.root,
            published_at: u64::try_from(published.active_from).unwrap_or_default(),
            min_signatures: transition.min_signatures,
        });
    }
    Ok(())
}

#[derive(Accounts)]
#[instruction(args: RegisterNodeArgs)]
pub struct RegisterNode<'info> {
    /// The protocol authority: every member is admitted with its signature.
    pub authority: Signer<'info>,

    /// The member's authority. Pays the rent of the member, its key claim and the registry
    /// version, and (a node) the deposit.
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
