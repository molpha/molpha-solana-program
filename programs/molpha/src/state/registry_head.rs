//! The chained root of the registry, which the EVM and Starknet mirrors follow.
//!
//! Encoding: `docs/registry-sync.md` in `molpha-verifier`, frozen. Every version published after
//! [`RegistryHead`] exists extends the chain; `RegistryState::publish` is the only writer.

use anchor_lang::prelude::*;
use anchor_lang::system_program;
use molpha_verifier::registry_sync::{
    node_keys_hash, provider_keys_hash, registry_anchor, registry_root, MOLPHA_SIGNER_SLOT,
};

use crate::error::MolphaError;
use crate::state::{RegistryRef, MAX_REDUNDANCY_BUFFER};
use crate::utils::pda_account::create_pda;

/// The current registry version and its root.
///
/// `REGISTRY_SOURCE` reads `head_root` straight from the account bytes (offset 12, length 32), so
/// the first two fields never move. New fields go at the end.
#[account]
#[derive(InitSpace)]
pub struct RegistryHead {
    pub head_version: u32,
    pub head_root: [u8; 32],
    /// The parts of the head's root a new version is compared with: a version that changes none
    /// of them has no valid preimage, and would stop every mirror for good.
    pub node_keys_hash: [u8; 32],
    pub provider_keys_hash: [u8; 32],
    pub min_signatures: u8,
    /// Redundancy buffer the next published version takes; `0` when no change is staged.
    pub staged_redundancy_buffer: u8,
    pub bump: u8,
}

/// The root of one registry version, kept so a relayer can rebuild the version's preimage (the
/// keys come from the snapshots) and a mirror can be deployed from any version. Never closed.
#[account]
#[derive(InitSpace)]
pub struct RegistryRoot {
    pub version: u32,
    /// Unix seconds; the snapshot's `active_from`.
    pub published_at: u64,
    pub min_signatures: u8,
    pub previous_root: [u8; 32],
    pub root: [u8; 32],
    pub bump: u8,
}

/// The accounts that extend the root chain by one version.
pub struct RootAccounts<'a, 'info> {
    /// The [`RegistryHead`] PDA. While it does not exist, versions are published without a root.
    pub head: &'a AccountInfo<'info>,
    /// The [`RegistryRoot`] PDA of the version being published.
    pub root: &'a AccountInfo<'info>,
    pub root_bump: u8,
    pub payer: &'a AccountInfo<'info>,
    pub system_program: &'a AccountInfo<'info>,
}

impl RootAccounts<'_, '_> {
    /// Create the root account of `version`, empty.
    pub fn create_root(&self, version: u32) -> Result<()> {
        create_pda(
            self.root,
            self.payer,
            self.system_program,
            RegistryRoot::SPACE,
            &[
                RegistryRoot::SEED_PREFIX,
                &version.to_le_bytes(),
                &[self.root_bump],
            ],
        )
    }
}

impl RegistryHead {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_registry_head";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;

    /// Read the head from its PDA, or `None` while it has not been created. The caller's context
    /// checks the address, so leaving the head out is not a way to skip the chain.
    pub fn load(account: &AccountInfo<'_>) -> Result<Option<Self>> {
        if *account.owner == system_program::ID {
            return Ok(None);
        }
        require_keys_eq!(
            *account.owner,
            crate::ID,
            ErrorCode::AccountOwnedByWrongProgram
        );
        let data = account.try_borrow_data()?;
        Self::try_deserialize(&mut &data[..]).map(Some)
    }

    /// The redundancy buffer waiting for the next version, if any.
    pub fn staged_buffer(&self) -> Option<u8> {
        (self.staged_redundancy_buffer != 0).then_some(self.staged_redundancy_buffer)
    }

    /// Stage `buffer` for the next published version. Staging the buffer already in force drops a
    /// change that is still waiting.
    pub fn stage_buffer(&mut self, buffer: u8, in_force: u8) -> Result<()> {
        require!(
            (1..=MAX_REDUNDANCY_BUFFER).contains(&buffer),
            MolphaError::InvalidRedundancyBuffer
        );
        require!(
            buffer != self.staged_buffer().unwrap_or(in_force),
            MolphaError::RegistryPolicyUnchanged
        );
        self.staged_redundancy_buffer = if buffer == in_force { 0 } else { buffer };
        Ok(())
    }

    /// Start the chain at the version in `registry`. Its previous root is the anchor value of this
    /// program.
    pub fn init_anchor(
        &mut self,
        registry: &RegistryRef<'_>,
        min_signatures: u8,
        bump: u8,
    ) -> Result<RegistryRoot> {
        self.bump = bump;
        self.staged_redundancy_buffer = 0;
        self.set(
            registry,
            min_signatures,
            registry_anchor(&crate::ID.to_bytes()),
        )
    }

    /// Extend the chain by the version in `registry`, which must differ from the head. The root's
    /// account has been created ([`RootAccounts::create_root`]).
    pub fn advance(
        mut self,
        registry: &RegistryRef<'_>,
        min_signatures: u8,
        accounts: &RootAccounts<'_, '_>,
    ) -> Result<()> {
        let before = (
            self.node_keys_hash,
            self.provider_keys_hash,
            self.min_signatures,
        );
        let mut root = self.set(registry, min_signatures, self.head_root)?;
        require!(
            before
                != (
                    self.node_keys_hash,
                    self.provider_keys_hash,
                    self.min_signatures,
                ),
            MolphaError::EmptyRegistryVersion
        );
        self.staged_redundancy_buffer = 0;

        root.bump = accounts.root_bump;
        root.try_serialize(&mut &mut accounts.root.try_borrow_mut_data()?[..])?;
        self.save(accounts.head)
    }

    /// Write the head back to its account.
    pub fn save(&self, account: &AccountInfo<'_>) -> Result<()> {
        self.try_serialize(&mut &mut account.try_borrow_mut_data()?[..])
    }

    fn set(
        &mut self,
        registry: &RegistryRef<'_>,
        min_signatures: u8,
        previous_root: [u8; 32],
    ) -> Result<RegistryRoot> {
        let view = registry.view();
        // Bit 64 has to sign every sync, so a version without it could never be left again.
        require!(
            view.providers
                .get(MOLPHA_SIGNER_SLOT)
                .is_some_and(|signer| !signer.is_vacant()),
            MolphaError::MolphaSignerMissing
        );
        let published_at = u64::try_from(registry.active_from)
            .map_err(|_| error!(ErrorCode::AccountDidNotDeserialize))?;

        self.node_keys_hash = node_keys_hash(view.nodes);
        self.provider_keys_hash = provider_keys_hash(view.providers);
        self.min_signatures = min_signatures;
        self.head_version = registry.version;
        self.head_root = registry_root(
            &previous_root,
            registry.version,
            published_at,
            min_signatures,
            &self.node_keys_hash,
            &self.provider_keys_hash,
        );
        Ok(RegistryRoot {
            version: registry.version,
            published_at,
            min_signatures,
            previous_root,
            root: self.head_root,
            bump: 0,
        })
    }
}

impl RegistryRoot {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_registry_root";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;
}

const _: () = assert!(RegistryHead::SPACE == 8 + 4 + 32 + 64 + 3);
