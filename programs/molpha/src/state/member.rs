use anchor_lang::prelude::*;
use solana_keccak_hasher::hashv;

pub const NODE_ID_PREFIX: &[u8] = b"MOLPHA_NODE_ID_V1";

/// A member of the registry: a node, a provider signer or the Molpha signer. Permanent; never
/// closed.
///
/// PDA `["molpha_member", id.to_le_bytes()]`, which is also the `account` of the member's registry
/// record. `id` comes from `RegistryState.next_member_id` and is never reused, so consumers bind a
/// source to a provider's id rather than to a slot, and a slot handed to another provider later
/// transfers no trust.
///
/// `x`, `y` is the current signing key, affine and big-endian. Rotating it publishes a registry
/// version that names the new key; versions already published keep the key they were created with,
/// so nothing signed under them stops verifying.
///
/// Every field has a fixed offset. The last four are a node's deposit and rewards: nothing locks,
/// slashes or rewards the other kinds, so theirs stay `0`.
#[account]
#[derive(InitSpace)]
pub struct Member {
    pub id: u32,
    pub kind: MemberKind,
    pub status: MemberStatus,
    /// The slot in the member's registry table: a node signs at bit `slot`, a provider or the
    /// Molpha signer at bit `64 + slot`. [`Member::NO_SLOT`] until a version holds the member. One
    /// that left keeps the slot it last held, for reference only.
    pub slot: u8,
    pub bump: u8,
    /// Registers the member (with the protocol authority), withdraws it, rotates its key. Never
    /// signs rounds.
    pub authority: Pubkey,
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
    /// When the signing key was last rotated; `0` if it never was.
    pub key_rotated_at: i64,
    pub locked_amount: u64,
    pub claimable_rewards: u64,
    pub withdrawable_slot: u64,
    pub frozen_until: i64,
}

const _: () = assert!(Member::SPACE == 206);

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Debug)]
pub enum MemberKind {
    /// Locks a deposit, is drawn into committees, earns rewards and can be slashed.
    Node,
    /// A data provider whose key co-signs the committee's aggregate, proving that it signed that
    /// exact attestation. Its bit counts toward `signatures_required` like a node's (at most one
    /// provider bit per attestation), so a provider round is `signatures_required - 1` nodes plus
    /// the provider.
    Provider,
    /// The first member, in the reserved provider slot 0. Every mirror requires its signature on a
    /// registry sync, so it never leaves; its key can rotate.
    MolphaSigner,
}

#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Default, Debug,
)]
pub enum MemberStatus {
    /// In the registry.
    #[default]
    Active,
    /// Left by its own decision, or cancelled while it was pending. Terminal.
    Deactivated,
    /// Evicted from the registry by a punishment with `MembershipAction::Freeze`; restorable via
    /// `reinstate_node` once `frozen_until` has passed (or immediately by the protocol authority).
    Frozen,
    /// Evicted from the registry by a punishment with `MembershipAction::Tombstone`. Terminal.
    Tombstoned,
    /// Registered, waiting out the admission delay: in no registry version yet.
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
    /// `slot` of a member that does not have one yet. Provider slots end at 191.
    pub const NO_SLOT: u8 = u8::MAX;

    /// A new member is `Pending` until a registry version holds it.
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
    }

    /// Refuse anything but a node. Only nodes are slashed, rewarded or reinstated.
    pub fn require_node(&self) -> Result<()> {
        require!(
            self.kind == MemberKind::Node,
            crate::error::MolphaError::MemberKindMismatch
        );
        Ok(())
    }

    /// A registry version now holds the member at `slot`.
    pub fn activate(&mut self, slot: u8) {
        self.slot = slot;
        self.status = MemberStatus::Active;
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

/// The digest a member proves possession of its key over, whatever its kind.
pub fn derive_node_id(
    owner: Pubkey,
    secp256k1_pubkey_compressed: &[u8; 33],
    registration_salt: &[u8; 32],
) -> [u8; 32] {
    hashv(&[
        NODE_ID_PREFIX,
        owner.as_ref(),
        secp256k1_pubkey_compressed.as_ref(),
        registration_salt.as_ref(),
    ])
    .to_bytes()
}
