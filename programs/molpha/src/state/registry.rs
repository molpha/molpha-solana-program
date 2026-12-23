use core::cell::{Ref, RefMut};
use core::ops::Deref;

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

/// Header of an immutable, version-addressed registry snapshot: the selection policy and how many
/// node slots there are.
///
/// The node slots follow the header in the same account, one [`RegistryNode`] each: slot `i` signs
/// at bit `i` of an attestation's `node_bitmap`. Provider keys are not here: each is a
/// [`crate::state::ProviderKey`] of its own, and changing one publishes no version.
///
/// A node keeps its slot for as long as it is in a snapshot: removing one leaves a hole (a vacant
/// record) rather than moving the last node into it, and a later registration takes the lowest
/// hole. `node_count` includes the holes; trailing holes are trimmed, so the last slot is live. The
/// account is sized to hold exactly the table ([`Registry::space`]). Use [`RegistryRef`] to read a
/// snapshot with its nodes; this struct alone gives the header.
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
    /// Node slots, holes included: at most [`NODE_SLOTS`].
    pub node_count: u8,
    pub redundancy_buffer: u8,
    pub bump: u8,
    /// `ProtocolConfig.min_signers` as of this version, which `root` commits to; `0` without one.
    pub min_signatures: u8,
    /// This version's root in the chain the mirrors follow. All zero before the first node. The
    /// previous root is in the previous snapshot.
    pub root: [u8; 32],
}

impl Registry {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_registry";
    /// Bytes before the node table: the Anchor discriminator and this header.
    pub const HEADER_SPACE: usize = 8 + core::mem::size_of::<Self>();

    /// Account size of a snapshot with `slots` node slots.
    pub const fn space(slots: usize) -> usize {
        Self::HEADER_SPACE + slots * RegistryNode::LEN
    }

    /// Node slots an account of `data_len` bytes has room for, or `None` when that length is not a
    /// header followed by a whole number of records.
    pub const fn capacity_of(data_len: usize) -> Option<usize> {
        if data_len < Self::HEADER_SPACE {
            return None;
        }
        let table = data_len - Self::HEADER_SPACE;
        if !table.is_multiple_of(RegistryNode::LEN) {
            return None;
        }
        Some(table / RegistryNode::LEN)
    }

    fn count_fits(&self, capacity: usize) -> bool {
        let count = usize::from(self.node_count);
        count <= NODE_SLOTS && count <= capacity
    }

    pub fn init_genesis(&mut self, redundancy_buffer: u8, active_from: i64, bump: u8) {
        self.redundancy_buffer = redundancy_buffer;
        self.active_from = active_from;
        self.bump = bump;
    }

    pub fn is_active(&self, at: i64) -> bool {
        self.active_from <= at && (self.grace_active_until == 0 || self.grace_active_until > at)
    }
}

/// The slot of member `member_id` among `nodes`. A hole never matches, not even member id 0.
fn slot_of(nodes: &[RegistryNode], member_id: u32) -> Option<usize> {
    let member_id = member_id.to_le_bytes();
    nodes
        .iter()
        .position(|node| node.member_id == member_id && !node.is_vacant())
}

/// Node records viewed as the verifier's entries.
fn entries(nodes: &[RegistryNode]) -> &[NodeEntry] {
    NodeEntry::slice_from_bytes(bytemuck::cast_slice(nodes))
        .expect("a node record is one verifier NodeEntry")
}

/// Split registry account data into its header and node table. `None` unless the data is a header
/// followed by a whole number of records.
fn split(data: &[u8]) -> Option<(&[u8], &[u8])> {
    Registry::capacity_of(data.len())?;
    let (head, table) = data.split_at(Registry::HEADER_SPACE);
    Some((&head[Registry::DISCRIMINATOR.len()..], table))
}

/// A registry snapshot read from its account: the header and the nodes it names. Derefs to the
/// header.
pub struct RegistryRef<'a> {
    header: Ref<'a, Registry>,
    table: Ref<'a, [RegistryNode]>,
}

impl<'a> RegistryRef<'a> {
    /// Borrow an initialised registry account, checking owner, discriminator and shape.
    pub fn load(account: &'a AccountInfo<'_>) -> Result<Self> {
        require_keys_eq!(
            *account.owner,
            crate::ID,
            ErrorCode::AccountOwnedByWrongProgram
        );
        let data = account.try_borrow_data()?;
        require!(
            data.len() >= Registry::DISCRIMINATOR.len()
                && data[..Registry::DISCRIMINATOR.len()] == *Registry::DISCRIMINATOR,
            ErrorCode::AccountDiscriminatorMismatch
        );
        let valid = split(&data).is_some_and(|(header, table)| {
            bytemuck::from_bytes::<Registry>(header).count_fits(table.len() / RegistryNode::LEN)
        });
        require!(valid, ErrorCode::AccountDidNotDeserialize);

        let (header, table) = Ref::map_split(data, |data| {
            let (header, table) = split(data).expect("shape checked above");
            (
                bytemuck::from_bytes::<Registry>(header),
                bytemuck::cast_slice::<u8, RegistryNode>(table),
            )
        });
        Ok(Self { header, table })
    }

    /// The node slots in order. A removed node's slot is a vacant record.
    pub fn nodes(&self) -> &[RegistryNode] {
        &self.table[..usize::from(self.header.node_count)]
    }

    /// The live node in `slot`; a hole or a slot past the table is an invalid index.
    pub fn node(&self, slot: usize) -> Result<RegistryNode> {
        self.nodes()
            .get(slot)
            .filter(|node| !node.is_vacant())
            .copied()
            .ok_or(error!(MolphaError::InvalidNodeIndex))
    }

    /// How many slots hold a live node.
    pub fn live_count(&self) -> usize {
        self.nodes().iter().filter(|node| !node.is_vacant()).count()
    }

    /// The slot of member `member_id`.
    pub fn slot_of(&self, member_id: u32) -> Option<usize> {
        slot_of(self.nodes(), member_id)
    }

    /// Framework-agnostic view for [`molpha_verifier`], with the node table viewed in place.
    pub fn view(&self) -> RegistryView<'_> {
        RegistryView {
            version: self.header.version,
            node_count: self.header.node_count,
            redundancy_buffer: self.header.redundancy_buffer,
            nodes: entries(self.nodes()),
        }
    }
}

impl Deref for RegistryRef<'_> {
    type Target = Registry;

    fn deref(&self) -> &Registry {
        &self.header
    }
}

/// A registry account borrowed for writing: its header and its whole node table.
pub struct RegistryMut<'a> {
    header: RefMut<'a, Registry>,
    table: RefMut<'a, [RegistryNode]>,
}

impl<'a> RegistryMut<'a> {
    /// Borrow an initialised registry account.
    pub fn load(account: &'a AccountInfo<'_>) -> Result<Self> {
        Self::borrow(account, false)
    }

    /// Borrow a registry account that has been allocated but never written, and mark it as a
    /// registry. Its length must already be a header plus a whole number of records.
    pub fn load_init(account: &'a AccountInfo<'_>) -> Result<Self> {
        Self::borrow(account, true)
    }

    fn borrow(account: &'a AccountInfo<'_>, init: bool) -> Result<Self> {
        require_keys_eq!(
            *account.owner,
            crate::ID,
            ErrorCode::AccountOwnedByWrongProgram
        );
        let mut data = account.try_borrow_mut_data()?;
        require!(split(&data).is_some(), ErrorCode::AccountDidNotDeserialize);
        let discriminator = Registry::DISCRIMINATOR;
        if init {
            require!(
                data[..discriminator.len()].iter().all(|byte| *byte == 0),
                ErrorCode::AccountDiscriminatorAlreadySet
            );
            data[..discriminator.len()].copy_from_slice(discriminator);
        } else {
            require!(
                data[..discriminator.len()] == *discriminator,
                ErrorCode::AccountDiscriminatorMismatch
            );
        }

        let (header, table) = RefMut::map_split(data, |data| {
            let (head, table) = data.split_at_mut(Registry::HEADER_SPACE);
            (
                bytemuck::from_bytes_mut::<Registry>(&mut head[discriminator.len()..]),
                bytemuck::cast_slice_mut::<u8, RegistryNode>(table),
            )
        });
        require!(
            header.count_fits(table.len()),
            ErrorCode::AccountDidNotDeserialize
        );
        Ok(Self { header, table })
    }

    /// The node slots in order.
    pub fn nodes(&self) -> &[RegistryNode] {
        &self.table[..usize::from(self.header.node_count)]
    }

    /// The header for writing, together with the node slots.
    pub fn parts(&mut self) -> (&mut Registry, &[RegistryNode]) {
        let count = usize::from(self.header.node_count);
        (&mut self.header, &self.table[..count])
    }

    /// The node slots as the verifier's entries.
    pub fn entries(&self) -> &[NodeEntry] {
        entries(self.nodes())
    }

    /// Record the version's root and the `min_signatures` it commits to.
    pub fn set_root(&mut self, root: [u8; 32], min_signatures: u8) {
        self.header.root = root;
        self.header.min_signatures = min_signatures;
    }

    /// The snapshot as something to build on: its header and the whole table it has room for.
    pub fn builder(&mut self) -> RegistryBuilder<'_> {
        RegistryBuilder {
            header: &mut self.header,
            table: &mut self.table,
        }
    }
}

/// A snapshot under construction: its header, and a node table whose length is the room the account
/// has. Every operation keeps `table[..node_count]` as the node slots, the last of them live, and
/// the rest zeroed.
pub struct RegistryBuilder<'a> {
    pub header: &'a mut Registry,
    pub table: &'a mut [RegistryNode],
}

impl RegistryBuilder<'_> {
    fn nodes(&self) -> &[RegistryNode] {
        &self.table[..usize::from(self.header.node_count)]
    }

    /// Start from the previous snapshot: the same nodes and policy, one version on. The previous
    /// snapshot is stamped with the time its grace ends, the only change it ever sees.
    pub fn copy_from_previous(
        &mut self,
        previous: &mut Registry,
        previous_nodes: &[RegistryNode],
        grace_active_until: i64,
        active_from: i64,
        bump: u8,
    ) -> Result<()> {
        require!(
            previous_nodes.len() == usize::from(previous.node_count)
                && previous_nodes.len() <= self.table.len(),
            MolphaError::NodeCapExceeded
        );
        self.header.version = previous.version + 1;
        self.header.node_count = previous.node_count;
        self.header.redundancy_buffer = previous.redundancy_buffer;
        self.header.bump = bump;
        self.header.active_from = active_from;
        self.header.grace_active_until = 0;
        self.table[..previous_nodes.len()].copy_from_slice(previous_nodes);
        previous.grace_active_until = grace_active_until;
        Ok(())
    }

    /// Add a node and its key in the lowest vacant slot, or after the last one when there is none.
    /// Returns the slot, which is the node's bit. A registry holds at most `NODE_SLOTS` nodes.
    pub fn insert_node(&mut self, member_id: u32, key: SignerXy) -> Result<u8> {
        require!(
            slot_of(self.nodes(), member_id).is_none(),
            MolphaError::NodeAlreadyInRegistry
        );
        let count = usize::from(self.header.node_count);
        let slot = self
            .nodes()
            .iter()
            .position(RegistryNode::is_vacant)
            .unwrap_or(count);
        require!(
            slot < NODE_SLOTS && slot < self.table.len(),
            MolphaError::NodeCapExceeded
        );
        self.table[slot] = RegistryNode::new(member_id, key);
        if slot == count {
            self.header.node_count += 1;
        }
        // Below `NODE_SLOTS`.
        Ok(slot as u8)
    }

    /// Replace a node's key. The node keeps its slot.
    pub fn replace_key(&mut self, member_id: u32, key: SignerXy) -> Result<()> {
        let slot =
            slot_of(self.nodes(), member_id).ok_or(error!(MolphaError::InvalidNodeAccount))?;
        self.table[slot] = RegistryNode::new(member_id, key);
        Ok(())
    }

    /// Remove every listed node that is in the registry, skipping the ones that are not, and trim
    /// the trailing holes. Every other node keeps its slot.
    pub fn remove_nodes(&mut self, member_ids: &[u32]) {
        for member_id in member_ids {
            if let Some(slot) = slot_of(self.nodes(), *member_id) {
                self.table[slot] = RegistryNode::VACANT;
            }
        }
        while self.nodes().last().is_some_and(RegistryNode::is_vacant) {
            self.header.node_count -= 1;
        }
    }
}

const _: () = assert!(RegistryNode::LEN == NodeEntry::LEN);
const _: () = assert!(Registry::HEADER_SPACE == molpha_verifier::solana::REGISTRY_HEADER_LEN);
// One instruction can create an account of up to 10 KiB, more than twice the largest snapshot.
const _: () = assert!(Registry::space(NODE_SLOTS) == 4_416);
