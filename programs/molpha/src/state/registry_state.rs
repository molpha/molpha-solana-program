use anchor_lang::prelude::*;
use molpha_verifier::registry_sync::{
    node_keys_hash, provider_keys_hash, registry_anchor, registry_root, MOLPHA_SIGNER_SLOT,
};
use molpha_verifier::SignerXy;

use crate::utils::registry_account::RegistryAllocation;
use crate::{
    error::MolphaError,
    state::{
        AdmissionDelay, MemberKind, Registry, RegistryBuilder, RegistryMut, RegistryRef,
        MAX_REDUNDANCY_BUFFER, MAX_REGISTRY_NODES,
    },
};

/// Mutable pointer to the current immutable registry snapshot, and the head of the root chain the
/// EVM and Starknet mirrors follow.
///
/// Encoding of the chain: `docs/registry-sync.md` in `molpha-verifier`, frozen. The first version
/// published, which adds the Molpha signer, starts it and every later one extends it.
/// [`RegistryState::publish`] is the only writer.
///
/// `REGISTRY_SOURCE` reads `root` straight from the account bytes (offset 12, length 32), so the
/// first two fields never move. New fields go at the end.
#[account]
#[derive(InitSpace)]
pub struct RegistryState {
    pub current_version: u32,
    /// The current version's root; all zero for the empty genesis version 0.
    pub root: [u8; 32],
    pub next_version: u32,
    pub bump: u8,
    /// The id of the next member to register. Starts at 0 and only grows: ids are never reused.
    pub next_member_id: u32,
    /// The key-table hashes in `root`, which a new version is compared with.
    pub node_keys_hash: [u8; 32],
    pub provider_keys_hash: [u8; 32],
    /// Redundancy buffer the next published version takes; `0` when no change is staged.
    pub staged_redundancy_buffer: u8,
    pub admission_delay: AdmissionDelay,
}

const _: () = assert!(RegistryState::SPACE == 8 + 4 + 32 + 4 + 1 + 4 + 64 + 1 + 16);

/// The accounts a registry transition reads and writes.
pub struct RegistryTransition<'a, 'info> {
    pub current: &'a AccountLoader<'info, Registry>,
    /// The next version's PDA. Not created yet, or allocated by `extend_registry`.
    pub next: &'a AccountInfo<'info>,
    /// Funds the next version's rent.
    pub payer: &'a AccountInfo<'info>,
    pub system_program: &'a AccountInfo<'info>,
    pub grace_active_until: i64,
    /// `ProtocolConfig.min_signers` as of this version, which its root commits to.
    pub min_signatures: u8,
    /// Cluster time of the transition: the next version's `active_from`.
    pub now: i64,
    pub bump: u8,
}

impl RegistryState {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_registry";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;

    pub fn init(&mut self, bump: u8) {
        self.next_version = 1;
        self.bump = bump;
    }

    /// Hand out the next member id.
    pub fn take_member_id(&mut self) -> Result<u32> {
        let id = self.next_member_id;
        self.next_member_id = id
            .checked_add(1)
            .ok_or(error!(MolphaError::MemberIdExhausted))?;
        Ok(id)
    }

    /// Whether a version has been published since genesis, so that there is a root to extend. A
    /// caller has no say in it, so no publish can skip the chain.
    pub fn has_root(&self) -> bool {
        self.root != [0; 32]
    }

    /// Extend the chain by `next`, the version after the current one; the first version starts it
    /// from this program's anchor value. A later version that changes none of the keys and not
    /// `min_signatures` has no valid preimage, and would stop every mirror for good, so it is
    /// refused.
    fn extend_root_chain(
        &mut self,
        next: &mut RegistryMut<'_>,
        previous_min_signatures: u8,
        min_signatures: u8,
    ) -> Result<()> {
        if !self.has_root() {
            let anchor = registry_anchor(&crate::ID.to_bytes());
            return self.set_root(next, anchor, min_signatures);
        }
        let before = (self.node_keys_hash, self.provider_keys_hash);
        self.set_root(next, self.root, min_signatures)?;
        require!(
            before != (self.node_keys_hash, self.provider_keys_hash)
                || previous_min_signatures != min_signatures,
            MolphaError::EmptyRegistryVersion
        );
        Ok(())
    }

    fn set_root(
        &mut self,
        registry: &mut RegistryMut<'_>,
        previous_root: [u8; 32],
        min_signatures: u8,
    ) -> Result<()> {
        let (version, active_from) = {
            let (header, _) = registry.parts();
            (header.version, header.active_from)
        };
        let published_at =
            u64::try_from(active_from).map_err(|_| error!(ErrorCode::AccountDidNotDeserialize))?;
        let (nodes, providers) = registry.tables();
        // Bit 64 has to sign every sync, so a version without it could never be left again.
        require!(
            providers
                .get(MOLPHA_SIGNER_SLOT)
                .is_some_and(|signer| !signer.is_vacant()),
            MolphaError::MolphaSignerMissing
        );
        self.node_keys_hash = node_keys_hash(nodes);
        self.provider_keys_hash = provider_keys_hash(providers);
        self.root = registry_root(
            &previous_root,
            version,
            published_at,
            min_signatures,
            &self.node_keys_hash,
            &self.provider_keys_hash,
        );
        registry.set_root(self.root, min_signatures);
        Ok(())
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

    /// Publish the next registry version: copy the current snapshot into the next account, run
    /// `apply` on the copy, size the account to the members it ends up with, and extend the root
    /// chain by the version.
    ///
    /// `added` is how many members `apply` may add; one that takes a hole adds no slot.
    fn publish<F, R>(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        added: usize,
        apply: F,
    ) -> Result<R>
    where
        F: FnOnce(&mut RegistryBuilder<'_>) -> Result<R>,
    {
        let allocation = RegistryAllocation {
            account: transition.next,
            payer: transition.payer,
            system_program: transition.system_program,
            version: self.next_version,
            bump: transition.bump,
        };

        // Room for every current record, and for the ones being added. A removal leaves the table
        // larger than it needs, and an insert that takes a hole adds no record; it is shrunk once
        // the final record count is known. The caps themselves are enforced where a slot is added.
        let slots = transition.current.load()?.records() + added;
        allocation.resize_to(Registry::space(slots.min(MAX_REGISTRY_NODES)))?;

        let (result, slot_count) = {
            let mut current = RegistryMut::load(transition.current.as_ref())?;
            let mut next = RegistryMut::load_init(transition.next)?;
            let (previous, previous_members) = current.parts();
            // Mirrors refuse a version published before its predecessor.
            let active_from = transition.now.max(previous.active_from);
            let previous_min_signatures = previous.min_signatures;
            let mut builder = next.builder();
            builder.copy_from_previous(
                previous,
                previous_members,
                transition.grace_active_until,
                active_from,
                transition.bump,
            )?;
            if let Some(buffer) = self.staged_buffer() {
                builder.header.redundancy_buffer = buffer;
                self.staged_redundancy_buffer = 0;
            }
            let result = apply(&mut builder)?;
            let slot_count = builder.header.records();
            self.extend_root_chain(
                &mut next,
                previous_min_signatures,
                transition.min_signatures,
            )?;
            (result, slot_count)
        };
        allocation.settle(Registry::space(slot_count))?;

        self.current_version = self.next_version;
        self.next_version = self.next_version.checked_add(1).unwrap();
        Ok(result)
    }

    /// Publish a version with a member added, carrying its signing key: a node or a provider in the
    /// lowest free slot of its table, the Molpha signer in provider slot 0. Returns the slot.
    pub fn insert_member(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        kind: MemberKind,
        account: Pubkey,
        key: SignerXy,
    ) -> Result<u8> {
        self.publish(transition, 1, |next| {
            let slot = match kind {
                MemberKind::Node => next.insert_node(account, key)?,
                MemberKind::Provider => next.insert_provider(account, key)?,
                MemberKind::MolphaSigner => next.insert_molpha_signer(account, key)?,
            };
            // Both tables end below 256.
            Ok(slot as u8)
        })
    }

    /// Publish a version without `account`. Its slot becomes a hole; every other member keeps its
    /// slot.
    pub fn remove_member(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        account: Pubkey,
    ) -> Result<()> {
        self.publish(transition, 0, |next| next.remove_member(account))
    }

    /// Publish a version in which `account` signs with `key`, at the slot it already holds. Every
    /// other member, and the policy, carry over unchanged.
    pub fn replace_member_key(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        account: Pubkey,
        key: SignerXy,
    ) -> Result<()> {
        self.publish(transition, 0, |next| next.replace_key(account, key))
    }

    /// Publish a version without `nodes`. Returns the node slot count of the new version.
    ///
    /// `None`, and no version, when none of them is in the current one: a node can be punished
    /// after it left. A version that changes nothing has no valid preimage, so publishing one
    /// would stop every mirror for good.
    pub fn remove_nodes(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        nodes: &[Pubkey],
    ) -> Result<Option<u8>> {
        {
            let current = RegistryRef::load(transition.current.as_ref())?;
            if !nodes.iter().any(|node| current.is_node_in_registry(*node)) {
                return Ok(None);
            }
        }
        self.publish(transition, 0, |next| {
            next.remove_nodes(nodes)?;
            Ok(Some(next.header.node_count))
        })
    }

    /// Publish a version with the same members, for a new `min_signers`. Returns its redundancy
    /// buffer.
    pub fn republish(&mut self, transition: &RegistryTransition<'_, '_>) -> Result<u8> {
        self.publish(transition, 0, |next| Ok(next.header.redundancy_buffer))
    }

    pub fn seeds(&self) -> [&[u8]; 2] {
        [Self::SEED_PREFIX, core::slice::from_ref(&self.bump)]
    }
}
