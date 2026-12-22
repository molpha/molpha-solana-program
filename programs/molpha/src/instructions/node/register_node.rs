//! Admit a node or a provider signer to the registry. Both are co-signed by the protocol
//! authority, prove possession of the signing key the same way, reserve it with a `KeyXClaim`, and
//! enter the registry in the version this publishes.
//!
//! - A node (the `node` account, `MemberEndpoint::Node`) locks the minimum deposit and takes the
//!   lowest free node slot.
//! - A provider (the `provider` account, `MemberEndpoint::Provider`) locks nothing, since nothing
//!   slashes a provider, takes the lowest free provider slot from 1 and gets the next provider id.
//!   Its record joins the provider table; it signs at bit `64 + slot`.
//!
//! While an admission delay is in force the member waits in a `PendingAddition` instead, and
//! `activate_addition` publishes the version.

use crate::{
    error::MolphaError,
    events::{AdditionQueued, NodeRegistered, ProviderRegistered},
    state::{
        compressed_key_x, derive_node_id, AdmissionPolicy, KeyXClaim, Node, NodeStatus,
        PendingAddition, ProtocolConfig, Provider, Registry, RegistryHead, RegistryRoot,
        RegistryState, RegistryTransition,
    },
    utils::{pop_error, require_valid_p2p_key},
};
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};
use molpha_verifier::{validate_key_and_verify_pop, SignerXy};

/// Where the gateway reaches the member. Its variant names the kind being registered and must
/// match the account passed.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum MemberEndpoint {
    /// A node's public address.
    Node { ip: [u8; 4], port: u16 },
    /// A provider's ed25519 libp2p identity: its signer dials the gateway, nothing dials it.
    Provider { p2p_key: [u8; 32] },
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct RegisterNodeArgs {
    pub registration_salt: [u8; 32],
    pub endpoint: MemberEndpoint,
    pub secp256k1_pubkey_compressed: [u8; 33],
    /// Proof of possession, `MOLPHA_NODE_POP_V1` over the node id
    /// `keccak256("MOLPHA_NODE_ID_V1" ‖ node_owner ‖ key ‖ salt)`, for a provider too.
    pub pop_sig_r: [u8; 32],
    pub pop_sig_s: [u8; 32],
}

pub fn register_node(ctx: Context<RegisterNode>, args: RegisterNodeArgs) -> Result<()> {
    match (&args.endpoint, &ctx.accounts.node, &ctx.accounts.provider) {
        (MemberEndpoint::Node { ip, port }, Some(_), None) => {
            require!(
                *ip != [0, 0, 0, 0] && *port != 0,
                MolphaError::InvalidNodeEndpoint
            );
        }
        (MemberEndpoint::Provider { p2p_key }, None, Some(_)) => require_valid_p2p_key(p2p_key)?,
        (_, Some(_), None) | (_, None, Some(_)) => return err!(MolphaError::MemberKindMismatch),
        _ => return err!(MolphaError::ExactlyOneMember),
    }

    let key = verify_member_pop(ctx.program_id, ctx.accounts.node_owner.key(), &args)?;
    let now = Clock::get()?.unix_timestamp;
    let accounts = ctx.accounts;

    let member = match args.endpoint {
        MemberEndpoint::Node { ip, port } => {
            create_node(accounts, key, ip, port, now, ctx.bumps.node.unwrap())?
        }
        MemberEndpoint::Provider { p2p_key } => {
            create_provider(accounts, key, p2p_key, ctx.bumps.provider.unwrap())?
        }
    };
    accounts.key_x_claim.init(member, ctx.bumps.key_x_claim);

    let delay = AdmissionPolicy::delay_at(&accounts.admission_policy, now)?;
    require!(
        accounts.pending_addition.is_some() == (delay > 0),
        MolphaError::PendingAdditionMismatch
    );
    if let Some(pending) = &mut accounts.pending_addition {
        let owner = accounts.node_owner.key();
        let matures_at = now.saturating_add(i64::from(delay));
        pending.set_inner(PendingAddition {
            member,
            key_x: key.0,
            matures_at,
            payer: owner,
            bump: ctx.bumps.pending_addition.unwrap(),
        });
        emit!(AdditionQueued {
            member,
            authority: owner,
            pubkey_x: key.0,
            pubkey_y: key.1,
            matures_at,
            queued_at: now,
        });
        return Ok(());
    }

    let transition = RegistryTransition {
        current: &accounts.current_registry,
        next: &accounts.new_registry,
        head: &accounts.registry_head,
        root: &accounts.new_registry_root,
        payer: &accounts.node_owner,
        system_program: &accounts.system_program,
        grace_active_until: accounts.protocol_config.get_grace_active_until(now)?,
        min_signatures: accounts.protocol_config.min_signers,
        now,
        bump: ctx.bumps.new_registry,
        root_bump: ctx.bumps.new_registry_root,
    };
    match (&mut accounts.node, &mut accounts.provider) {
        (Some(node), _) => admit_node(node, &mut accounts.registry_state, &transition),
        (_, Some(provider)) => admit_provider(provider, &mut accounts.registry_state, &transition),
        _ => err!(MolphaError::ExactlyOneMember),
    }
}

/// Check the salt and the proof of possession of the key being registered. Returns the key.
pub(crate) fn verify_member_pop(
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

/// Lock the deposit and write the `Node` account. Returns its address.
fn create_node(
    accounts: &mut RegisterNode<'_>,
    key: SignerXy,
    ip: [u8; 4],
    port: u16,
    now: i64,
    bump: u8,
) -> Result<Pubkey> {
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

    let owner = accounts.node_owner.key();
    let node = accounts.node.as_mut().unwrap();
    node.init(owner, key.0, key.1, ip, port, deposit, now, bump);
    Ok(node.key())
}

/// Take the next provider id and write the `Provider` account. Returns its address.
fn create_provider(
    accounts: &mut RegisterNode<'_>,
    key: SignerXy,
    p2p_key: [u8; 32],
    bump: u8,
) -> Result<Pubkey> {
    // The `provider` PDA was derived from `next_provider_id` before this runs; take it now.
    let id = accounts.registry_state.take_provider_id()?;
    let authority = accounts.node_owner.key();
    let provider = accounts.provider.as_mut().unwrap();
    provider.init(id, authority, key, p2p_key, bump);
    Ok(provider.key())
}

/// Publish a registry version with a pending node added.
pub(crate) fn admit_node(
    node: &mut Account<'_, Node>,
    registry_state: &mut RegistryState,
    transition: &RegistryTransition<'_, '_>,
) -> Result<()> {
    let key = (node.secp256k1_pubkey_x, node.secp256k1_pubkey_y);
    let index = registry_state.insert_node(transition, node.key(), key)?;
    node.status = NodeStatus::Active;

    emit!(NodeRegistered {
        node: node.key(),
        index,
        registry_version: registry_state.current_version,
        owner: node.authority,
        ip: node.ip,
        port: node.port,
        security_deposit: node.locked_amount,
        registered_at: transition.now,
    });
    Ok(())
}

/// Publish a registry version with a pending provider added.
pub(crate) fn admit_provider(
    provider: &mut Account<'_, Provider>,
    registry_state: &mut RegistryState,
    transition: &RegistryTransition<'_, '_>,
) -> Result<()> {
    let key = provider.xy();
    let slot = registry_state.insert_provider(transition, provider.key(), key)?;
    let slot = u8::try_from(slot).map_err(|_| error!(MolphaError::ProviderSlotsFull))?;
    provider.activate(slot);

    emit!(ProviderRegistered {
        provider: provider.key(),
        id: provider.id,
        authority: provider.authority,
        slot,
        registry_version: registry_state.current_version,
        pubkey_x: key.0,
        pubkey_y: key.1,
        p2p_key: provider.p2p_key,
        registered_at: transition.now,
    });
    Ok(())
}

#[derive(Accounts)]
#[instruction(args: RegisterNodeArgs)]
pub struct RegisterNode<'info> {
    /// The protocol authority: every member, node or provider, is admitted with its signature.
    pub authority: Signer<'info>,

    /// The node owner, or the provider authority. Pays the rent of the member, its key claim and
    /// the registry version, and (a node) the deposit.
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

    /// CHECK: the admission policy; the handler checks its owner and type. Required even while it
    /// does not exist, so a caller cannot skip the delay by leaving it out.
    #[account(seeds = [AdmissionPolicy::SEED_PREFIX], bump)]
    pub admission_policy: UncheckedAccount<'info>,

    /// The node being registered; omit it for a provider.
    #[account(
        init,
        payer = node_owner,
        space = Node::SPACE,
        seeds = [Node::SEED_PREFIX, node_owner.key().as_ref()],
        bump,
    )]
    pub node: Option<Box<Account<'info, Node>>>,

    /// The provider being registered, at the next provider id; omit it for a node.
    #[account(
        init,
        payer = node_owner,
        space = Provider::SPACE,
        seeds = [Provider::SEED_PREFIX, registry_state.next_provider_id.to_le_bytes().as_ref()],
        bump,
    )]
    pub provider: Option<Box<Account<'info, Provider>>>,

    /// Reserves the key's x coordinate, so a duplicate or negated key (a node's or a provider's)
    /// cannot be registered.
    #[account(
        init,
        payer = node_owner,
        space = KeyXClaim::SPACE,
        seeds = [KeyXClaim::SEED_PREFIX, compressed_key_x(&args.secp256k1_pubkey_compressed)],
        bump,
    )]
    pub key_x_claim: Box<Account<'info, KeyXClaim>>,

    /// Holds the member back while an admission delay is in force; omit it when there is none.
    #[account(
        init,
        payer = node_owner,
        space = PendingAddition::SPACE,
        seeds = [
            PendingAddition::SEED_PREFIX,
            compressed_key_x(&args.secp256k1_pubkey_compressed),
        ],
        bump,
    )]
    pub pending_addition: Option<Box<Account<'info, PendingAddition>>>,

    /// The node owner's USDC, which pays the deposit; omit it for a provider.
    #[account(
        mut,
        associated_token::mint = protocol_config.usdc_mint,
        associated_token::authority = node_owner,
        associated_token::token_program = token_program,
    )]
    pub owner_usdc: Option<Box<Account<'info, TokenAccount>>>,

    /// The node-deposit vault; omit it for a provider.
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
