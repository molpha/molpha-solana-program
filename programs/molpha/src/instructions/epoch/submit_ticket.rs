//! Permissionless: submit a sampled round as participation evidence for its epoch.

use anchor_lang::prelude::*;
use molpha_verifier::{Attestation, Bitmap, CoalitionKey};

use crate::{
    error::MolphaError,
    events::{TicketRosterOverflow, TicketSubmitted},
    state::{
        dispatch_message, ticket_hash, ticket_id, EpochState, Gateway, GatewayStatus,
        ProtocolConfig, Registry, RegistryRef, TicketMarker, MAX_TICKETS_PER_EPOCH,
    },
    utils::{
        attestation::{committee, require_registry_active_at, verify_attestation_core},
        verify_ed25519_signature, MAX_FUTURE_DRIFT_SECONDS,
    },
};

/// A round is a ticket when `ticket_hash` falls under the epoch's pinned threshold. The ticket
/// must carry the gateway's dispatch signature (Ed25519 instruction immediately before this one),
/// which binds it to a round a registered gateway admitted. Its full selection is re-derived and
/// added to the epoch counters. Node keys come from the round's registry snapshot, a provider's from
/// `provider_key`.
///
/// - `epoch_index`: the epoch whose window contains `attestation.payload.timestamp`
///   (unix milliseconds; the epoch window, drift bound and registry activity are in seconds).
/// - `roster_slots`: epoch roster slot of each selected registry position, in ascending bit
///   order: an existing slot, or the current `roster_len` for a node the epoch has not seen yet.
/// - `coalition_key`: affine sum of the signers' keys; untrusted, checked by the verifier.
pub fn submit_ticket(
    ctx: Context<SubmitTicket>,
    epoch_index: u64,
    attestation: Attestation,
    roster_slots: Vec<u16>,
    coalition_key: CoalitionKey,
) -> Result<()> {
    let payload = &attestation.payload;
    // Unix milliseconds. Selection and the signed message read it as is; every comparison
    // with a clock, an epoch window or a registry activation time uses its whole seconds.
    let timestamp_secs = payload.timestamp_secs();
    let now = Clock::get()?.unix_timestamp;

    // Cheap window and lottery checks before any signature work.
    let min_signers = {
        let epoch = ctx.accounts.epoch_state.load()?;
        require!(epoch.accepts_tickets(now), MolphaError::TicketWindowClosed);
        require!(
            epoch.contains(timestamp_secs),
            MolphaError::RoundOutsideEpoch
        );
        require!(
            epoch.tickets < MAX_TICKETS_PER_EPOCH,
            MolphaError::TicketCapReached
        );
        require!(
            epoch.is_ticket(&ticket_hash(&attestation)),
            MolphaError::NotATicket
        );
        epoch.min_signers
    };
    require!(
        timestamp_secs
            <= u64::try_from(now)
                .unwrap_or(0)
                .saturating_add(MAX_FUTURE_DRIFT_SECONDS),
        MolphaError::AttestationInFuture
    );

    // The version must have been live when the round ran, not when the ticket lands: tickets
    // arrive up to an epoch plus grace later.
    let redundancy_buffer = {
        let registry = ctx.accounts.registry.load()?;
        require_registry_active_at(&registry, timestamp_secs as i64)?;
        registry.redundancy_buffer
    };

    require!(
        verify_ed25519_signature(
            &ctx.accounts.instructions_sysvar,
            &ctx.accounts.gateway.authority.to_bytes(),
            &dispatch_message(&crate::ID, payload),
        )?,
        MolphaError::DispatchSigInvalid
    );

    // Node keys come from the registry version; a caller still passing signer accounts is
    // building for an earlier interface.
    require!(
        ctx.remaining_accounts.is_empty(),
        MolphaError::UnexpectedSignerAccounts
    );
    verify_attestation_core(
        &ctx.accounts.registry,
        ctx.accounts.provider_key.as_deref(),
        redundancy_buffer,
        min_signers,
        &attestation,
        &coalition_key,
    )?;

    let registry = RegistryRef::load(ctx.accounts.registry.as_ref())?;
    let selection = committee(&attestation, &registry)?;
    let signers = Bitmap::new(attestation.signature.node_bitmap);
    // Verification accepts any quorum of live nodes, so tickets police the committee themselves:
    // activity is counted against the selection, and a signer outside it must not pass.
    require!(
        signers.is_subset(&selection),
        MolphaError::SignersNotSubsetOfSelection
    );

    let mut epoch = ctx.accounts.epoch_state.load_mut()?;
    let uncounted = epoch.record_ticket(&registry, selection, signers, &roster_slots)?;
    epoch.tickets += 1;

    let id = ticket_id(payload);
    let marker = &mut ctx.accounts.ticket_marker;
    marker.closable_after = epoch.ticket_deadline();
    marker.submitter = ctx.accounts.submitter.key();
    marker.bump = ctx.bumps.ticket_marker;

    emit!(TicketSubmitted {
        epoch: epoch_index,
        ticket_id: id,
        gateway: ctx.accounts.gateway.key(),
        submitter: marker.submitter,
        registry_version: payload.registry_version,
        node_bitmap: attestation.signature.node_bitmap,
        provider_key_id: attestation.signature.provider_key_id,
    });
    if uncounted > 0 {
        emit!(TicketRosterOverflow {
            epoch: epoch_index,
            ticket_id: id,
            uncounted,
        });
    }

    Ok(())
}

#[derive(Accounts)]
#[instruction(epoch_index: u64, attestation: Attestation)]
pub struct SubmitTicket<'info> {
    #[account(mut)]
    pub submitter: Signer<'info>,

    #[account(seeds = [ProtocolConfig::SEED_PREFIX], bump = protocol_config.bump)]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(
        seeds = [Registry::SEED_PREFIX, attestation.payload.registry_version.to_le_bytes().as_ref()],
        bump = registry.load()?.bump,
    )]
    pub registry: AccountLoader<'info, Registry>,

    /// CHECK: the `ProviderKey` the attestation names, omitted when it names none. The verifier
    /// checks the owner, the type and the key id inside.
    pub provider_key: Option<UncheckedAccount<'info>>,

    #[account(
        mut,
        seeds = [EpochState::SEED_PREFIX, epoch_index.to_le_bytes().as_ref()],
        bump = epoch_state.load()?.bump,
    )]
    pub epoch_state: AccountLoader<'info, EpochState>,

    /// Gateway whose authority signed the round dispatch.
    #[account(
        seeds = [Gateway::SEED_PREFIX, gateway.authority.as_ref()],
        bump = gateway.bump,
        constraint = gateway.status == GatewayStatus::Active @ MolphaError::GatewayNotActive,
    )]
    pub gateway: Account<'info, Gateway>,

    #[account(
        init,
        payer = submitter,
        space = TicketMarker::SPACE,
        seeds = [TicketMarker::SEED_PREFIX, &ticket_id(&attestation.payload)],
        bump,
    )]
    pub ticket_marker: Account<'info, TicketMarker>,

    /// CHECK: validated by address; read via Ed25519 instruction introspection.
    #[account(
        address = solana_instructions_sysvar::id() @ MolphaError::InvalidInstructionsSysvar
    )]
    pub instructions_sysvar: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}
