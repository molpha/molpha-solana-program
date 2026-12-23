use anchor_lang::prelude::*;
use molpha_verifier::registry_sync::{
    node_keys_hash, provider_log_anchor, provider_log_root, registry_anchor, registry_root,
    ProviderEntry,
};
use molpha_verifier::SignerXy;

use crate::{
    error::MolphaError,
    state::{
        AdmissionDelay, Member, ProviderKey, Registry, RegistryBuilder, RegistryMut, RegistryRef,
        MAX_REDUNDANCY_BUFFER, NODE_SLOTS,
    },
    utils::pda_account::{create_pda, settle_rent},
};

/// Mutable pointer to the current immutable registry snapshot, and the heads of the two hash chains
/// the EVM and Starknet mirrors follow: one entry per registry version, and one per change to a
/// provider key.
///
/// Encoding of both: `docs/registry-sync.md` in `molpha-verifier`. The first version that holds a
/// node starts the chain of roots and every later one extends it; [`RegistryState::publish`] is the
/// only writer. The provider log starts with the Molpha signer's first key, and is written by
/// [`RegistryState::add_provider_key`] and [`RegistryState::revoke_provider_key`] only.
///
/// `REGISTRY_SOURCE` reads `root` straight from the account bytes (offset 12, length 32) and
/// `PROVIDER_LOG_SOURCE` reads `provider_log_root` (offset 44, length 32), so the first three fields
/// never move.
#[account]
#[derive(InitSpace)]
pub struct RegistryState {
    pub current_version: u32,
    /// The current version's root; all zero until a version holds a node.
    pub root: [u8; 32],
    /// The provider log's head, an anchor value while the log is empty.
    pub provider_log_root: [u8; 32],
    /// Entries in the provider log.
    pub provider_log_seq: u32,
    /// The id of the next provider key. Starts at 1 and only grows: ids are never reused.
    pub next_provider_key_id: u32,
    pub next_version: u32,
    pub bump: u8,
    /// The id of the next member to register. Starts at 0 and only grows: ids are never reused.
    pub next_member_id: u32,
    /// The key-table hash in `root`, which a new version is compared with.
    pub node_keys_hash: [u8; 32],
    /// Redundancy buffer the next published version takes; `0` when no change is staged.
    pub staged_redundancy_buffer: u8,
    pub admission_delay: AdmissionDelay,
}

const _: () = assert!(RegistryState::SPACE == 142);

/// The accounts a registry transition reads and writes.
pub struct RegistryTransition<'a, 'info> {
    pub current: &'a AccountLoader<'info, Registry>,
    /// The next version's PDA, not created yet.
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
        self.next_provider_key_id = 1;
        self.provider_log_root = provider_log_anchor(&crate::ID.to_bytes());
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

    /// Record a new key of a provider or the Molpha signer, valid from `now` on, in the provider
    /// log. Returns the record for the caller to store at the PDA of its `key_id`.
    ///
    /// The first key has to be the Molpha signer's: mirrors accept nothing it did not sign.
    pub fn add_provider_key(
        &mut self,
        member_id: u32,
        (x, y): SignerXy,
        now: i64,
        bump: u8,
    ) -> Result<ProviderKey> {
        require!(
            self.provider_log_seq != 0 || member_id == Member::MOLPHA_SIGNER_ID,
            MolphaError::MolphaSignerMissing
        );
        let key_id = self.next_provider_key_id;
        require!(
            key_id < ProviderKey::ID_LIMIT,
            MolphaError::ProviderKeyIdExhausted
        );
        self.next_provider_key_id += 1;

        let mut key = [0; 64];
        key[..32].copy_from_slice(&x);
        key[32..].copy_from_slice(&y);
        let added_seq = self.append_provider_entry(&ProviderEntry::Add {
            key_id,
            active_from: log_time(now)?,
            member_id,
            key,
        })?;
        Ok(ProviderKey {
            key_id,
            member_id,
            x,
            y,
            active_from: now,
            revoked_at: 0,
            added_seq,
            revoked_seq: 0,
            bump,
        })
    }

    /// End `key` at `now`, in its record and in the provider log. Rounds stamped before that second
    /// keep verifying.
    ///
    /// A mirror also requires that the Molpha signer always keeps another key that is active by
    /// then. The caller has to leave one; it is active because a key starts at the cluster time it
    /// was added, and that never runs backwards.
    pub fn revoke_provider_key(&mut self, key: &mut ProviderKey, now: i64) -> Result<()> {
        key.require_not_revoked()?;
        key.revoked_seq = self.append_provider_entry(&ProviderEntry::Revoke {
            key_id: key.key_id,
            revoked_at: log_time(now)?,
        })?;
        key.revoked_at = now;
        Ok(())
    }

    fn append_provider_entry(&mut self, entry: &ProviderEntry) -> Result<u32> {
        self.provider_log_root = provider_log_root(&self.provider_log_root, entry);
        self.provider_log_seq = self
            .provider_log_seq
            .checked_add(1)
            .ok_or(error!(MolphaError::ProviderKeyIdExhausted))?;
        Ok(self.provider_log_seq)
    }

    /// Whether a version holding a node has been published, so that there is a root to extend. A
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
        let before = self.node_keys_hash;
        self.set_root(next, self.root, min_signatures)?;
        require!(
            before != self.node_keys_hash || previous_min_signatures != min_signatures,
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
        self.node_keys_hash = node_keys_hash(registry.entries());
        self.root = registry_root(
            &previous_root,
            version,
            published_at,
            min_signatures,
            &self.node_keys_hash,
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
    /// `apply` on the copy, size the account to the nodes it ends up with, and extend the root
    /// chain by the version.
    ///
    /// `added` is how many nodes `apply` may add; one that takes a hole adds no slot.
    fn publish<F, R>(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        added: usize,
        apply: F,
    ) -> Result<R>
    where
        F: FnOnce(&mut RegistryBuilder<'_>) -> Result<R>,
    {
        // Room for every current slot, and for the ones being added. A removal leaves the table
        // larger than it needs, and an insert that takes a hole adds no slot; the account is shrunk
        // once the final count is known. The cap itself is enforced where a slot is added.
        let slots = usize::from(transition.current.load()?.node_count) + added;
        create_pda(
            transition.next,
            transition.payer,
            transition.system_program,
            Registry::space(slots.min(NODE_SLOTS)),
            &[
                Registry::SEED_PREFIX,
                &self.next_version.to_le_bytes(),
                &[transition.bump],
            ],
        )?;

        let (result, slot_count) = {
            let mut current = RegistryMut::load(transition.current.as_ref())?;
            let mut next = RegistryMut::load_init(transition.next)?;
            let (previous, previous_nodes) = current.parts();
            // Mirrors refuse a version published before its predecessor.
            let active_from = transition.now.max(previous.active_from);
            let previous_min_signatures = previous.min_signatures;
            let mut builder = next.builder();
            builder.copy_from_previous(
                previous,
                previous_nodes,
                transition.grace_active_until,
                active_from,
                transition.bump,
            )?;
            if let Some(buffer) = self.staged_buffer() {
                builder.header.redundancy_buffer = buffer;
                self.staged_redundancy_buffer = 0;
            }
            let result = apply(&mut builder)?;
            let slot_count = usize::from(builder.header.node_count);
            self.extend_root_chain(
                &mut next,
                previous_min_signatures,
                transition.min_signatures,
            )?;
            (result, slot_count)
        };
        transition.next.resize(Registry::space(slot_count))?;
        settle_rent(transition.next, transition.payer)?;

        self.current_version = self.next_version;
        self.next_version = self.next_version.checked_add(1).unwrap();
        Ok(result)
    }

    /// Publish a version with a node added in the lowest free slot. Returns the slot.
    pub fn insert_node(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        member_id: u32,
        key: SignerXy,
    ) -> Result<u8> {
        self.publish(transition, 1, |next| next.insert_node(member_id, key))
    }

    /// Publish a version in which a node signs with `key`, at the slot it already holds. Every
    /// other node, and the policy, carry over unchanged.
    pub fn replace_node_key(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        member_id: u32,
        key: SignerXy,
    ) -> Result<()> {
        self.publish(transition, 0, |next| next.replace_key(member_id, key))
    }

    /// Publish a version without the listed nodes. Their slots become holes; every other node keeps
    /// its own.
    ///
    /// Returns `false`, and publishes nothing, when none of them is in the current version: a node
    /// can be punished after it left. A version that changes nothing has no valid preimage, so
    /// publishing one would stop every mirror for good.
    pub fn remove_nodes(
        &mut self,
        transition: &RegistryTransition<'_, '_>,
        member_ids: &[u32],
    ) -> Result<bool> {
        {
            let current = RegistryRef::load(transition.current.as_ref())?;
            if !member_ids.iter().any(|id| current.slot_of(*id).is_some()) {
                return Ok(false);
            }
        }
        self.publish(transition, 0, |next| {
            next.remove_nodes(member_ids);
            Ok(true)
        })
    }

    /// Publish a version with the same nodes, for a new `min_signers`.
    pub fn republish(&mut self, transition: &RegistryTransition<'_, '_>) -> Result<()> {
        self.publish(transition, 0, |_| Ok(()))
    }

    pub fn seeds(&self) -> [&[u8]; 2] {
        [Self::SEED_PREFIX, core::slice::from_ref(&self.bump)]
    }
}

/// A time as the provider log encodes it, where `0` means "not revoked".
fn log_time(now: i64) -> Result<u64> {
    u64::try_from(now)
        .ok()
        .filter(|time| *time != 0)
        .ok_or(error!(MolphaError::InvalidTimestamp))
}
