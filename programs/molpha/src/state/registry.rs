use core::cell::{Ref, RefMut};

use anchor_lang::prelude::*;
use anchor_lang::Discriminator;
pub use molpha_verifier::{Bitmap, NODE_SLOTS};
use molpha_verifier::{NodeEntry, RegistryView, SignerXy};

use crate::error::MolphaError;

/// Ceiling on the redundancy buffer.
pub const MAX_REDUNDANCY_BUFFER: u8 = 8;

/// One node of a registry snapshot: the id of its `Member` and the secp256k1 key it signed with
/// while this version was current.
///
/// The key is copied from the `Member` when the node enters the snapshot and changes only when a
/// new version replaces it, so a version keeps verifying what the key it names signed. The member's
/// address derives from the id ([`crate::state::Member::find_address`]). Layout is the verifier's
/// `NodeEntry`.
#[zero_copy]
#[repr(C)]
pub struct RegistryNode {
    /// Little-endian. Bytes, so that a record needs no alignment.
    pub member_id: [u8; 4],
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl RegistryNode {
    pub const LEN: usize = core::mem::size_of::<Self>();

    pub const VACANT: Self = Self {
        member_id: [0; 4],
        x: [0; 32],
        y: [0; 32],
    };

    pub fn new(member_id: u32, (x, y): SignerXy) -> Self {
        Self {
            member_id: member_id.to_le_bytes(),
            x,
            y,
        }
    }

    pub fn member_id(&self) -> u32 {
        u32::from_le_bytes(self.member_id)
    }

    pub fn xy(&self) -> SignerXy {
        (self.x, self.y)
    }

    /// A hole: the slot of a node that was removed. No key has `x = 0`.
    pub fn is_vacant(&self) -> bool {
        // Four word reads: a byte-wise compare of 32 bytes costs far more on SBF.
        let a = &self.x;
        let word = |i: usize| {
            u64::from_ne_bytes([
                a[i],
                a[i + 1],
                a[i + 2],
                a[i + 3],
                a[i + 4],
                a[i + 5],
                a[i + 6],
                a[i + 7],
            ])
        };
        (word(0) | word(8) | word(16) | word(24)) == 0
    }
}

/// Immutable, version-addressed registry snapshot: the selection policy and the node table.
///
/// Slot `i` of `nodes` signs at bit `i` of an attestation's `node_bitmap`. Provider keys are not
/// here: each is a [`crate::state::ProviderKey`] of its own, and changing one publishes no version.
///
/// A node keeps its slot for as long as it is in a snapshot: removing one leaves a hole (a vacant
/// record) rather than moving the last node into it, and a later registration takes the lowest
/// hole. `node_count` includes the holes; trailing holes are trimmed, so the last slot is live, and
/// every record past it is zeroed.
///
/// Snapshots are never closed: a relayer rebuilds a version's preimage from its snapshot and the
/// previous one, and a mirror can be deployed from any version that has a root.
#[account(zero_copy)]
#[repr(C)]
pub struct Registry {
    pub grace_active_until: i64,
    /// Inclusive creation time. A version cannot verify a round dated before it existed.
    pub active_from: i64,
    pub version: u32,
    /// Node slots in use, holes included: at most [`NODE_SLOTS`].
    pub node_count: u8,
    pub redundancy_buffer: u8,
    pub bump: u8,
    /// `ProtocolConfig.min_signers` as of this version, which `root` commits to; `0` without one.
    pub min_signatures: u8,
    /// This version's root in the chain the mirrors follow. All zero before the first node. The
    /// previous root is in the previous snapshot.
    pub root: [u8; 32],
    /// Use [`Registry::slots`] to read the slots in use.
    pub nodes: [RegistryNode; NODE_SLOTS],
}

impl Registry {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_registry";
    pub const SPACE: usize = 8 + core::mem::size_of::<Self>();

    /// Start writing the snapshot this instruction has just created. It is created by hand, only when
    /// a version is due, so it cannot come in as an `AccountLoader`; every other snapshot does.
    pub(crate) fn load_created<'a>(account: &'a AccountInfo<'_>) -> Result<RefMut<'a, Self>> {
        let mut data = account.try_borrow_mut_data()?;
        data[..Self::DISCRIMINATOR.len()].copy_from_slice(Self::DISCRIMINATOR);
        Ok(RefMut::map(data, |data| {
            bytemuck::from_bytes_mut(&mut data[Self::DISCRIMINATOR.len()..])
        }))
    }

    /// Read back the snapshot this instruction has just published.
    pub(crate) fn load_published<'a>(account: &'a AccountInfo<'_>) -> Result<Ref<'a, Self>> {
        let data = account.try_borrow_data()?;
        require!(
            data.starts_with(Self::DISCRIMINATOR),
            ErrorCode::AccountDiscriminatorMismatch
        );
        Ok(Ref::map(data, |data| {
            bytemuck::from_bytes(&data[Self::DISCRIMINATOR.len()..])
        }))
    }

    pub fn init_genesis(&mut self, redundancy_buffer: u8, active_from: i64, bump: u8) {
        self.redundancy_buffer = redundancy_buffer;
        self.active_from = active_from;
        self.bump = bump;
    }

    pub fn is_active(&self, at: i64) -> bool {
        self.active_from <= at && (self.grace_active_until == 0 || self.grace_active_until > at)
    }

    /// The node slots in use, in order. A removed node's slot is a vacant record.
    pub fn slots(&self) -> &[RegistryNode] {
        &self.nodes[..usize::from(self.node_count)]
    }

    /// The live node in `slot`; a hole or a slot past the last one is an invalid index.
    pub fn node(&self, slot: usize) -> Result<RegistryNode> {
        self.slots()
            .get(slot)
            .filter(|node| !node.is_vacant())
            .copied()
            .ok_or(error!(MolphaError::InvalidNodeIndex))
    }

    /// The slot of member `member_id`. A hole never matches, not even member id 0.
    pub fn slot_of(&self, member_id: u32) -> Option<usize> {
        let member_id = member_id.to_le_bytes();
        self.slots()
            .iter()
            .position(|node| node.member_id == member_id && !node.is_vacant())
    }

    /// The node slots as the verifier's entries.
    pub fn entries(&self) -> &[NodeEntry] {
        NodeEntry::slice_from_bytes(bytemuck::cast_slice(self.slots()))
            .expect("a node record is one verifier NodeEntry")
    }

    /// Framework-agnostic view for [`molpha_verifier`], with the node table viewed in place.
    pub fn view(&self) -> RegistryView<'_> {
        RegistryView {
            version: self.version,
            node_count: self.node_count,
            redundancy_buffer: self.redundancy_buffer,
            nodes: self.entries(),
        }
    }

    /// Start from the previous snapshot: the same nodes and policy, one version on. The previous
    /// snapshot is stamped with the time its grace ends, the only change it ever sees.
    pub fn copy_from_previous(
        &mut self,
        previous: &mut Registry,
        grace_active_until: i64,
        active_from: i64,
        bump: u8,
    ) {
        self.version = previous.version + 1;
        self.node_count = previous.node_count;
        self.redundancy_buffer = previous.redundancy_buffer;
        self.bump = bump;
        self.active_from = active_from;
        self.grace_active_until = 0;
        self.nodes.copy_from_slice(&previous.nodes);
        previous.grace_active_until = grace_active_until;
    }

    /// Add a node and its key in the lowest vacant slot, or after the last one when there is none.
    /// Returns the slot, which is the node's bit. A registry holds at most `NODE_SLOTS` nodes.
    pub fn insert_node(&mut self, member_id: u32, key: SignerXy) -> Result<u8> {
        require!(
            self.slot_of(member_id).is_none(),
            MolphaError::NodeAlreadyInRegistry
        );
        let count = usize::from(self.node_count);
        let slot = self
            .slots()
            .iter()
            .position(RegistryNode::is_vacant)
            .unwrap_or(count);
        require!(slot < NODE_SLOTS, MolphaError::NodeCapExceeded);
        self.nodes[slot] = RegistryNode::new(member_id, key);
        if slot == count {
            self.node_count += 1;
        }
        // Below `NODE_SLOTS`.
        Ok(slot as u8)
    }

    /// Replace a node's key. The node keeps its slot.
    pub fn replace_key(&mut self, member_id: u32, key: SignerXy) -> Result<()> {
        let slot = self
            .slot_of(member_id)
            .ok_or(error!(MolphaError::InvalidNodeAccount))?;
        self.nodes[slot] = RegistryNode::new(member_id, key);
        Ok(())
    }

    /// Remove every listed node that is in the registry, skipping the ones that are not, and trim
    /// the trailing holes. Every other node keeps its slot.
    pub fn remove_nodes(&mut self, member_ids: &[u32]) {
        for member_id in member_ids {
            if let Some(slot) = self.slot_of(*member_id) {
                self.nodes[slot] = RegistryNode::VACANT;
            }
        }
        while self.slots().last().is_some_and(RegistryNode::is_vacant) {
            self.node_count -= 1;
        }
    }
}

const _: () = assert!(RegistryNode::LEN == NodeEntry::LEN);
const _: () = assert!(Registry::SPACE == molpha_verifier::solana::registry_account_len(NODE_SLOTS));
