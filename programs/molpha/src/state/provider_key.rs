use anchor_lang::prelude::*;
use molpha_verifier::SignerXy;

use crate::error::MolphaError;

/// One signing key of a provider or the Molpha signer. Permanent: never closed, and the key and its
/// member never change.
///
/// PDA `["molpha_provider_key", key_id.to_le_bytes()]`. An attestation names the key by `key_id`,
/// which is part of the signed message, so a round verifies for as long as this account exists,
/// whatever its member does later. A key is valid for rounds in `active_from <= ts < revoked_at`,
/// read against the round's own signed second; the cluster clock plays no part.
///
/// Each change also appends one entry to the provider log ([`crate::state::RegistryState`]), which
/// the EVM and Starknet mirrors follow. The accounts hold everything a relayer needs to rebuild it:
/// the addition is entry `added_seq`, the revocation entry `revoked_seq`.
///
/// `molpha_verifier::solana::load_provider_key` reads this layout.
#[account]
#[derive(InitSpace)]
pub struct ProviderKey {
    /// Counts from 1; `0` in an attestation means that no provider signed.
    pub key_id: u32,
    /// The [`crate::state::Member`] the key belongs to; `0` is the Molpha signer.
    pub member_id: u32,
    pub x: [u8; 32],
    pub y: [u8; 32],
    /// First second the key is valid, unix seconds.
    pub active_from: i64,
    /// First second the key is no longer valid; `0` while it is not revoked. Set once.
    pub revoked_at: i64,
    pub added_seq: u32,
    /// `0` while the key is not revoked. Set with `revoked_at`.
    pub revoked_seq: u32,
    pub bump: u8,
}

impl ProviderKey {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_provider_key";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;
    /// Key ids stay below this: nodes use `2^31 | key_id` as a provider's index among the signers of
    /// a round.
    pub const ID_LIMIT: u32 = 1 << 31;

    pub fn xy(&self) -> SignerXy {
        (self.x, self.y)
    }

    pub fn require_not_revoked(&self) -> Result<()> {
        require!(self.revoked_at == 0, MolphaError::ProviderKeyRevoked);
        Ok(())
    }

    pub fn find_address(key_id: u32) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[Self::SEED_PREFIX, &key_id.to_le_bytes()], &crate::ID)
    }
}

const _: () = assert!(ProviderKey::SPACE == molpha_verifier::solana::PROVIDER_KEY_ACCOUNT_LEN);
