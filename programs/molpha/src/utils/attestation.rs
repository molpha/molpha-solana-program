use anchor_lang::prelude::*;

use crate::{
    error::{map_attestation_accounts_err, map_attestation_err, MolphaError},
    state::Registry,
};
use molpha_verifier::{
    derive_selection_bitmap, node_quorum, solana::verify_attestation, Attestation, Bitmap,
    CoalitionKey,
};

/// Registry-version liveness at a point in time: the current version, or a superseded one whose
/// grace had not expired at `at`.
pub(crate) fn require_registry_active_at(registry: &Registry, at: i64) -> Result<()> {
    require!(registry.is_active(at), MolphaError::RegistryNotActive);
    Ok(())
}

/// The committee drawn for an attestation's duty. A provider round is drawn by its node quorum
/// (`signatures_required - 1`), not the wire threshold: the two draws are not nested.
pub(crate) fn committee(attestation: &Attestation, registry: &Registry) -> Result<Bitmap> {
    let payload = &attestation.payload;
    derive_selection_bitmap(
        &payload.source_id,
        payload.timestamp,
        node_quorum(
            payload.signatures_required,
            attestation.signature.provider_key_id,
        ),
        &registry.view(),
    )
    .map_err(map_attestation_err)
}

/// Checks shared by every instruction that accepts an attestation: threshold floor, signer count
/// bounds, and the aggregate signature itself. A provider counts toward the threshold like a node,
/// so a provider round is `signatures_required - 1` nodes plus the provider. The redundancy bound
/// is on the nodes alone, against the round's node quorum.
///
/// Node keys come from the registry snapshot the attestation names. `provider_key` is the
/// `ProviderKey` it names, passed exactly when it names one; the verifier checks that it is the
/// right key and that it was active when the round was stamped. The threshold floor and the
/// redundancy buffer are the snapshot's too: a mirror holds a round to the policy of its version, and
/// so does this program. Callers add their own time and registry-liveness checks.
pub(crate) fn verify_attestation_core<'info>(
    registry_acc: &AccountLoader<'info, Registry>,
    provider_key: Option<&AccountInfo<'info>>,
    attestation: &Attestation,
    coalition_key: &CoalitionKey,
) -> Result<()> {
    let (min_signatures, redundancy_buffer) = {
        let registry = registry_acc.load()?;
        (registry.min_signatures, registry.redundancy_buffer)
    };
    let signatures_required = attestation.payload.signatures_required;
    require!(
        signatures_required >= min_signatures,
        MolphaError::SignaturesBelowMinSigners
    );

    let nodes = Bitmap::new(attestation.signature.node_bitmap).popcount();
    let quorum = u32::from(node_quorum(
        signatures_required,
        attestation.signature.provider_key_id,
    ));
    require!(nodes >= quorum, MolphaError::QuorumBelowThreshold);
    // Credit is for nodes: the provider rides along without using up the buffer.
    require!(
        nodes <= quorum + u32::from(redundancy_buffer),
        MolphaError::CreditedExceedsSelection
    );

    verify_attestation(
        attestation,
        &registry_acc.to_account_info(),
        provider_key,
        Some(coalition_key),
    )
    .map_err(map_attestation_accounts_err)?;

    Ok(())
}
