use anchor_lang::prelude::*;
use solana_keccak_hasher::hashv;

use molpha_verifier::{Attestation, Bitmap, CoalitionKey};

use crate::error::MolphaError;
use crate::state::{Evidence, EvidenceAccounts, RegistryRef};
use crate::utils::attestation::committee;
use crate::utils::slash::{attestation_hash, verify_evidence_signature};

pub const DOMAIN_UNSOLICITED_SIGNING: &[u8] = b"MOLPHA_UNSOLICITED_SIGNING_V1";

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct UnsolicitedSigningEvidence {
    pub attestation: Attestation,
    /// Affine sum of the attestation's signer keys, intruders included. A verification input,
    /// not evidence: it is left out of [`Evidence::hash`], so the case PDA derives from the
    /// attestation alone.
    pub coalition_key: CoalitionKey,
}

impl Evidence for UnsolicitedSigningEvidence {
    fn validate(&self, ctx: &EvidenceAccounts<'_, '_>) -> Result<Bitmap> {
        let attestation = &self.attestation;

        // The committee is drawn by the round's node quorum: one node less when a provider signed.
        let signers = Bitmap::new(attestation.signature.node_bitmap);
        let selection = {
            let registry_account = ctx.evidence_registry.to_account_info();
            let registry = RegistryRef::load(&registry_account)?;
            committee(attestation, &registry)?
        };
        require!(
            !signers.is_subset(&selection),
            MolphaError::SignersFullySelected
        );

        let guilty_bitmap = signers.subtract(&selection);

        // The aggregate only verifies over everyone who signed, a provider included. The
        // signature-only path is used because the evidence needs no quorum.
        // Consumers accept such an attestation (`molpha_verifier::verify` does not look at the
        // selection), so this offence is the only thing standing against an unsolicited signer.
        verify_evidence_signature(ctx, ctx.provider_keys[0], attestation, &self.coalition_key)?;

        Ok(guilty_bitmap)
    }

    fn hash(&self) -> [u8; 32] {
        hashv(&[
            DOMAIN_UNSOLICITED_SIGNING,
            attestation_hash(&self.attestation).as_slice(),
        ])
        .to_bytes()
    }

    fn registry_version(&self) -> u32 {
        self.attestation.payload.registry_version
    }
}
