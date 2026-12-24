use anchor_lang::prelude::*;
use solana_keccak_hasher::hashv;

pub const NODE_ID_PREFIX: &[u8] = b"MOLPHA_NODE_ID_V1";

/// A member: a node, a provider or the Molpha signer. Permanent; never closed.
///
/// PDA `["molpha_member", id.to_le_bytes()]`. `id` comes from `RegistryState.next_member_id` and is
/// never reused, so registry records and provider keys name their member by it, and consumers bind a
/// source to a provider's id.
///
/// Where the signing key lives depends on the kind. A node has one, in `x`, `y` (affine, big-endian)
/// and in every registry version since; rotating it publishes a version that names the new key, and
/// versions already published keep the old one. A provider or the Molpha signer has up to
/// [`Member::MAX_PROVIDER_KEYS`] active ones, each a [`crate::state::ProviderKey`] listed in
/// `provider_key_ids`.
///
/// Every field has a fixed offset. `locked_amount` to `frozen_until` are a node's deposit and
/// rewards: nothing locks, slashes or rewards the other kinds, so theirs stay `0`.
#[account]
#[derive(InitSpace)]
pub struct Member {
    pub id: u32,
    pub kind: MemberKind,
    pub status: MemberStatus,
    /// A node's registry slot, the bit it signs at. [`Member::NO_SLOT`] until a version holds it,
    /// and always for the other kinds. A node that left keeps the slot it last held, for reference
    /// only.
    pub slot: u8,
    pub bump: u8,
    /// Registers the member (with the protocol authority), withdraws it, rotates its key. Never
    /// signs rounds.
    pub authority: Pubkey,
    /// A node's current signing key. For the other kinds only the key that waits to be
    /// activated, zero once it has its `ProviderKey`.
    pub x: [u8; 32],
    pub y: [u8; 32],
    /// A node's public address; zero for the other kinds.
    pub ip: [u8; 4],
    pub port: u16,
    /// The ed25519 libp2p identity of a provider or the Molpha signer, whose signer dials the
    /// gateway. Not the signing key. Zero for a node.
    pub p2p_key: [u8; 32],
    pub registered_at: i64,
    /// When a `Pending` member may be activated, unix seconds. Fixed at registration: later
    /// changes to the admission delay do not move it.
    pub matures_at: i64,
    /// When a node last rotated its signing key; `0` if it never did.
    pub key_rotated_at: i64,
    pub locked_amount: u64,
    pub claimable_rewards: u64,
    pub withdrawable_slot: u64,
    pub frozen_until: i64,
    /// Ids of the active keys of a provider or the Molpha signer; `0` marks a free place. Zero for a
    /// node.
    pub provider_key_ids: [u32; Member::MAX_PROVIDER_KEYS],
}

const _: () = assert!(Member::SPACE == 214);

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Debug)]
pub enum MemberKind {
    /// Locks a deposit, is drawn into committees, earns rewards and can be slashed.
    Node,
    /// A data provider whose key co-signs the committee's aggregate, proving that it signed that
    /// exact attestation. It counts toward `signatures_required` like a node (at most one per
    /// attestation), so a provider round is `signatures_required - 1` nodes plus the provider.
    Provider,
    /// The first member, id 0. Every mirror requires its signature on a sync, so it never leaves;
    /// its key can rotate.
    MolphaSigner,
}

#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Default, Debug,
)]
pub enum MemberStatus {
    /// In the registry, or a provider with at least one active key.
    #[default]
    Active,
    /// Left by its own decision, or cancelled while it was pending. Terminal.
    Deactivated,
    /// Evicted from the registry by a punishment with `MembershipAction::Freeze`; restorable via
    /// `activate_member` once `frozen_until` has passed (or immediately by the protocol authority).
    Frozen,
    /// Evicted from the registry by a punishment with `MembershipAction::Tombstone`. Terminal.
    Tombstoned,
    /// Registered, waiting for `activate_member`: its key can sign nothing yet.
    Pending,
}

/// Where the gateway reaches a member. Its variant names the member's kind.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum MemberEndpoint {
    /// A node's public address.
    Node { ip: [u8; 4], port: u16 },
    /// A provider's ed25519 libp2p identity: its signer dials the gateway, nothing dials it.
    Provider { p2p_key: [u8; 32] },
    /// The same, for the Molpha signer.
    MolphaSigner { p2p_key: [u8; 32] },
}

impl MemberEndpoint {
    pub fn kind(&self) -> MemberKind {
        match self {
            Self::Node { .. } => MemberKind::Node,
            Self::Provider { .. } => MemberKind::Provider,
            Self::MolphaSigner { .. } => MemberKind::MolphaSigner,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Node { ip, port } => {
                require!(
                    *ip != [0; 4] && *port != 0,
                    crate::error::MolphaError::InvalidNodeEndpoint
                );
                Ok(())
            }
            Self::Provider { p2p_key } | Self::MolphaSigner { p2p_key } => {
                crate::utils::require_valid_p2p_key(p2p_key)
            }
        }
    }
}

impl Member {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_member";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;
    /// The id of the Molpha signer: it registers first.
    pub const MOLPHA_SIGNER_ID: u32 = 0;
    /// `slot` of a member that has none. Node slots end at 63.
    pub const NO_SLOT: u8 = u8::MAX;
    /// Active keys a provider can have at once: the old one and the new one of a rotation.
    pub const MAX_PROVIDER_KEYS: usize = 2;

    /// A new member is `Pending` until its key is admitted.
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        &mut self,
        id: u32,
        authority: Pubkey,
        key: ([u8; 32], [u8; 32]),
        endpoint: &MemberEndpoint,
        locked_amount: u64,
        registered_at: i64,
        matures_at: i64,
        bump: u8,
    ) {
        self.id = id;
        self.kind = endpoint.kind();
        self.status = MemberStatus::Pending;
        self.slot = Self::NO_SLOT;
        self.bump = bump;
        self.authority = authority;
        (self.x, self.y) = key;
        self.set_endpoint(endpoint);
        self.registered_at = registered_at;
        self.matures_at = matures_at;
        self.key_rotated_at = 0;
        self.locked_amount = locked_amount;
        self.claimable_rewards = 0;
        self.withdrawable_slot = 0;
        self.frozen_until = 0;
        self.provider_key_ids = [0; Self::MAX_PROVIDER_KEYS];
    }

    /// Refuse anything but a node. Only nodes are slashed, rewarded or reinstated.
    pub fn require_node(&self) -> Result<()> {
        require!(
            self.kind == MemberKind::Node,
            crate::error::MolphaError::MemberKindMismatch
        );
        Ok(())
    }

    /// Refuse a node. Only a provider and the Molpha signer have `ProviderKey`s.
    pub fn require_provider(&self) -> Result<()> {
        require!(
            self.kind != MemberKind::Node,
            crate::error::MolphaError::MemberKindMismatch
        );
        Ok(())
    }

    /// A registry version now holds the node at `slot`.
    pub fn activate_node(&mut self, slot: u8) {
        self.slot = slot;
        self.status = MemberStatus::Active;
    }

    /// The provider's first key now has its own `ProviderKey`.
    pub fn activate_provider(&mut self) {
        (self.x, self.y) = Default::default();
        self.status = MemberStatus::Active;
    }

    pub fn active_provider_keys(&self) -> usize {
        self.provider_key_ids.iter().filter(|id| **id != 0).count()
    }

    pub fn push_provider_key(&mut self, key_id: u32) -> Result<()> {
        let free = self
            .provider_key_ids
            .iter_mut()
            .find(|id| **id == 0)
            .ok_or(error!(crate::error::MolphaError::TooManyProviderKeys))?;
        *free = key_id;
        Ok(())
    }

    /// Drop `key_id` from the active keys. One that is not among them was revoked already, or
    /// belongs to another member.
    pub fn drop_provider_key(&mut self, key_id: u32) -> Result<()> {
        let held = self
            .provider_key_ids
            .iter_mut()
            .find(|id| **id == key_id)
            .ok_or(error!(crate::error::MolphaError::ProviderKeyRevoked))?;
        *held = 0;
        Ok(())
    }

    pub fn xy(&self) -> ([u8; 32], [u8; 32]) {
        (self.x, self.y)
    }

    /// Switch to a new signing key. The caller publishes the registry version that names it.
    pub fn set_key(&mut self, key: ([u8; 32], [u8; 32]), rotated_at: i64) {
        (self.x, self.y) = key;
        self.key_rotated_at = rotated_at;
    }

    /// The caller checks that `endpoint` is of the member's kind.
    pub fn set_endpoint(&mut self, endpoint: &MemberEndpoint) {
        match endpoint {
            MemberEndpoint::Node { ip, port } => {
                self.ip = *ip;
                self.port = *port;
            }
            MemberEndpoint::Provider { p2p_key } | MemberEndpoint::MolphaSigner { p2p_key } => {
                self.p2p_key = *p2p_key;
            }
        }
    }

    pub fn add_rewards(&mut self, amount: u64) -> Result<()> {
        self.claimable_rewards = self
            .claimable_rewards
            .checked_add(amount)
            .ok_or(crate::error::MolphaError::RewardOverflow)?;
        Ok(())
    }

    pub fn find_address(id: u32) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[Self::SEED_PREFIX, id.to_le_bytes().as_ref()], &crate::ID)
    }
}

/// The digest a member proves possession of its key over, whatever its kind. The prefix keeps it
/// apart from the digest of a key rotation, which is proven over the same way.
pub fn derive_node_id(owner: Pubkey, secp256k1_pubkey_compressed: &[u8; 33]) -> [u8; 32] {
    hashv(&[
        NODE_ID_PREFIX,
        owner.as_ref(),
        secp256k1_pubkey_compressed.as_ref(),
    ])
    .to_bytes()
}
