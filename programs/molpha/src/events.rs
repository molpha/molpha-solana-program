use anchor_lang::prelude::*;

use crate::state::{FeedValueKind, MemberKind, MemberStatus, OffenceKind};

#[event]
pub struct ProtocolConfigUpdated {
    pub reward_per_signature: u64,
    pub max_settlement_delay_seconds: u64,
    pub challenger_bounty_bps: u16,
    pub minimum_node_deposit: u64,
    pub withdrawal_cooldown_slots: u64,
    pub x402_round_base: u64,
    pub min_signers: u8,
    pub epoch_len_seconds: u64,
    pub ticket_grace_seconds: u64,
    pub target_tickets_per_epoch: u32,
    pub min_availability_bps: u16,
    pub min_availability_samples: u16,
    pub protocol_fee_bps: u16,
}

#[event]
pub struct ProtocolInitialized {
    pub protocol_config: Pubkey,
    pub registry_state: Pubkey,
    pub registry: Pubkey,
    pub treasury: Pubkey,
    pub node_deposit_vault: Pubkey,
    pub authority: Pubkey,
    pub usdc_mint: Pubkey,
    pub initialized_at: i64,
}

#[event]
pub struct NodeRegistered {
    pub node: Pubkey,
    pub owner: Pubkey,
    pub index: u32,
    pub registry_version: u32,
    pub ip: [u8; 4],
    pub port: u16,
    pub security_deposit: u64,
    pub registered_at: i64,
    /// The member id, which the node's address is derived from.
    pub id: u32,
}

#[event]
pub struct NodeKeyRotated {
    pub node: Pubkey,
    pub node_authority: Pubkey,
    /// Registry position of the node, unchanged by the rotation.
    pub index: u32,
    /// The version that names the new key. The previous version keeps the old one.
    pub registry_version: u32,
    pub old_pubkey_x: [u8; 32],
    pub old_pubkey_y: [u8; 32],
    pub new_pubkey_x: [u8; 32],
    pub new_pubkey_y: [u8; 32],
    pub rotated_at: i64,
}

#[event]
pub struct NodeEndpointUpdated {
    pub node: Pubkey,
    pub node_authority: Pubkey,
    pub ip: [u8; 4],
    pub port: u16,
    pub updated_at: i64,
}

#[event]
pub struct NodeDeactivated {
    pub node: Pubkey,
    pub node_authority: Pubkey,
    pub new_registry_version: u32,
    pub deactivated_at: i64,
}

#[event]
pub struct NodeDepositWithdrawn {
    pub node: Pubkey,
    pub node_authority: Pubkey,
    pub destination: Pubkey,
    pub amount: u64,
    pub withdrawn_at: i64,
}

#[event]
pub struct RegistryUpdated {
    pub new_version: u32,
    /// Node slots of the new version, holes included.
    pub node_count: u16,
    pub redundancy_buffer: u8,
    pub reason: RegistryVersionReason,
    pub updated_at: i64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug)]
pub enum RegistryVersionReason {
    NodeAdded,
    NodeRemoved,
    PolicyChanged,
    NodePunished,
    NodeReinstated,
}

/// The first node entered the registry, which starts the root chain. Every later version has a root.
#[event]
pub struct RegistryAnchored {
    pub version: u32,
    pub previous_root: [u8; 32],
    pub root: [u8; 32],
    pub published_at: u64,
    pub min_signatures: u8,
}

/// The next registry version, whatever publishes it, takes this redundancy buffer. Equal to the
/// buffer in force when a waiting change was dropped.
#[event]
pub struct RedundancyBufferStaged {
    pub redundancy_buffer: u8,
    pub current_version: u32,
    pub staged_at: i64,
}

#[event]
pub struct AdmissionDelaySet {
    pub delay_seconds: u32,
    /// The lower delay that applies from `next_effective_at`, when that is not 0.
    pub next_delay_seconds: u32,
    pub next_effective_at: i64,
    pub set_at: i64,
}

/// A member registered and is waiting out the admission delay. `NodeRegistered` or
/// `ProviderRegistered` follows when it is activated.
#[event]
pub struct AdditionQueued {
    pub member: Pubkey,
    pub id: u32,
    pub kind: MemberKind,
    pub authority: Pubkey,
    pub pubkey_x: [u8; 32],
    pub pubkey_y: [u8; 32],
    pub matures_at: i64,
    pub queued_at: i64,
}

#[event]
pub struct AdditionCancelled {
    pub member: Pubkey,
    pub id: u32,
    pub cancelled_by: Pubkey,
    pub cancelled_at: i64,
}

#[event]
pub struct PlanAdded {
    pub plan_type: u8,
    pub subscription_price: u64,
    pub max_signers: u8,
    pub max_delegates: u32,
    pub private_api_enabled: bool,
    pub is_active: bool,
}

#[event]
pub struct PlanUpdated {
    pub plan_type: u8,
    pub subscription_price: u64,
    pub max_signers: u8,
    pub max_delegates: u32,
    pub private_api_enabled: bool,
    pub is_active: bool,
}

#[event]
pub struct Subscribed {
    pub owner: Pubkey,
    pub plan_type: u8,
    pub prepaid_usdc: u64,
    pub price_snapshot: u64,
    pub subscribed_at: i64,
    pub valid_until: i64,
}

#[event]
pub struct SubscriptionExtended {
    pub owner: Pubkey,
    pub plan_type: u8,
    pub extended_at: i64,
    pub valid_until: i64,
}

#[event]
pub struct GatewayRegistered {
    pub authority: Pubkey,
    pub ip: [u8; 4],
    pub port: u16,
    pub registered_at: i64,
}

#[event]
pub struct GatewayDeactivated {
    pub gateway: Pubkey,
    pub authority: Pubkey,
    pub deactivated_at: i64,
}

#[event]
pub struct DelegateAdded {
    pub owner: Pubkey,
    pub delegate: Pubkey,
    pub delegate_count: u32,
    pub added_at: i64,
}

#[event]
pub struct DelegateRemoved {
    pub owner: Pubkey,
    pub delegate: Pubkey,
    pub delegate_count: u32,
    pub removed_at: i64,
}

#[event]
pub struct FeedUpdated {
    pub source_id: [u8; 32],
    pub registry_version: u32,
    pub timestamp: u64,
    pub value: [u8; 32],
    pub value_kind: FeedValueKind,
    pub node_bitmap: u64,
    /// `0` when no provider signed.
    pub provider_key_id: u32,
    pub last_updated_slot: u64,
}

#[event]
pub struct RewardsClaimed {
    pub beneficiary: Pubkey,
    pub amount: u64,
    pub claimed_at: i64,
}

#[event]
pub struct OffenceProven {
    pub offence: OffenceKind,
    pub guilty_bitmap: u64,
    pub evidence_hash: [u8; 32],
    pub reporter: Pubkey,
    pub slashed_total: u64,
    pub bounty_paid: u64,
    pub proven_at: i64,
}

#[event]
pub struct NodePunished {
    pub node: Pubkey,
    pub authority: Pubkey,
    pub offence: OffenceKind,
    pub slashed_locked: u64,
    pub slashed_rewards: u64,
    pub new_status: MemberStatus,
    pub punished_at: i64,
}

#[event]
pub struct NodeReinstated {
    pub node: Pubkey,
    pub node_authority: Pubkey,
    pub index: u32,
    pub registry_version: u32,
    pub reinstated_at: i64,
}

#[event]
pub struct RevenueSwept {
    pub epoch: u64,
    pub gross: u64,
    pub protocol_fee: u64,
    pub pool_share: u64,
    pub swept_at: i64,
}

#[event]
pub struct TicketSubmitted {
    pub epoch: u64,
    pub ticket_id: [u8; 32],
    /// Gateway PDA whose authority signed the round dispatch.
    pub gateway: Pubkey,
    pub submitter: Pubkey,
    pub registry_version: u32,
    pub node_bitmap: u64,
    /// `0` when no provider signed.
    pub provider_key_id: u32,
}

/// Selected nodes left uncounted because the epoch roster was full.
#[event]
pub struct TicketRosterOverflow {
    pub epoch: u64,
    pub ticket_id: [u8; 32],
    pub uncounted: u32,
}

#[event]
pub struct TicketMarkerClosed {
    pub ticket_marker: Pubkey,
    pub submitter: Pubkey,
    pub closed_at: i64,
}

#[event]
pub struct EpochCreated {
    pub epoch: u64,
    pub start: i64,
    pub end: i64,
    pub ticket_grace: i64,
    pub tau: u64,
}

#[event]
pub struct EpochFinalized {
    pub epoch: u64,
    pub pool: u64,
    pub tickets: u32,
    pub roster_len: u16,
    pub weight_total: u64,
    pub weighted_count: u16,
    pub finalized_at: i64,
}

#[event]
pub struct EpochRewardCredited {
    pub epoch: u64,
    pub node: Pubkey,
    pub weight: u64,
    pub amount: u64,
    /// The node was tombstoned; its share stays in the epoch residual.
    pub forfeited: bool,
}

#[event]
pub struct EpochClosed {
    pub epoch: u64,
    pub residual: u64,
    pub rolled_into: u64,
    pub closed_at: i64,
}

#[event]
pub struct ProtocolReserveWithdrawn {
    pub destination: Pubkey,
    pub amount: u64,
    pub withdrawn_at: i64,
}

/// A provider was admitted, or the Molpha signer (id 0). `ProviderKeyAdded` follows with its first key.
#[event]
pub struct ProviderRegistered {
    pub provider: Pubkey,
    pub id: u32,
    pub authority: Pubkey,
    pub p2p_key: [u8; 32],
    pub registered_at: i64,
}

/// A provider left. `ProviderKeyRevoked` precedes it for each key it still had.
#[event]
pub struct ProviderEjected {
    pub provider: Pubkey,
    pub id: u32,
    pub authority: Pubkey,
    pub ejected_at: i64,
}

/// An ADD entry in the provider log.
#[event]
pub struct ProviderKeyAdded {
    /// The number an attestation names the key by.
    pub key_id: u32,
    /// The member the key belongs to; `0` is the Molpha signer.
    pub provider_id: u32,
    pub pubkey_x: [u8; 32],
    pub pubkey_y: [u8; 32],
    pub active_from: i64,
    /// The entry's position in the log, counting from 1, and the log's head after it.
    pub seq: u32,
    pub provider_log_root: [u8; 32],
}

/// A REVOKE entry in the provider log.
#[event]
pub struct ProviderKeyRevoked {
    pub key_id: u32,
    pub provider_id: u32,
    pub revoked_at: i64,
    pub seq: u32,
    pub provider_log_root: [u8; 32],
}

#[event]
pub struct ProviderP2pKeyUpdated {
    pub provider: Pubkey,
    pub id: u32,
    pub old_p2p_key: [u8; 32],
    pub new_p2p_key: [u8; 32],
}
