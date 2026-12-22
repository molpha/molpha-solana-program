//! Program-derived addresses, mirroring the `seeds = [..]` constraints in the program.
//!
//! Derived here from the same `SEED_PREFIX` constants the program uses, so a seed rename
//! breaks compilation instead of silently pointing tests at a different account.

use anchor_lang::prelude::Pubkey;
use anchor_lang::solana_program::bpf_loader_upgradeable;
use molpha::state::{
    AdmissionPolicy, Delegate, EpochState, Feed, Gateway, KeyXClaim, Node, PendingAddition, Plan,
    PlanType, ProtocolConfig, Provider, PunishmentCase, Registry, RegistryHead, RegistryRoot,
    RegistryState, Subscription, TicketMarker,
};

pub const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const INSTRUCTIONS_SYSVAR_ID: Pubkey =
    Pubkey::from_str_const("Sysvar1nstructions1111111111111111111111111");

fn pda(seeds: &[&[u8]]) -> Pubkey {
    Pubkey::find_program_address(seeds, &molpha::ID).0
}

/// The upgradeable loader's ProgramData account for the Molpha program.
pub fn program_data() -> Pubkey {
    Pubkey::find_program_address(&[molpha::ID.as_ref()], &bpf_loader_upgradeable::ID).0
}

pub fn protocol_config() -> Pubkey {
    pda(&[ProtocolConfig::SEED_PREFIX])
}

pub fn registry_state() -> Pubkey {
    pda(&[RegistryState::SEED_PREFIX])
}

pub fn registry(version: u32) -> Pubkey {
    pda(&[Registry::SEED_PREFIX, &version.to_le_bytes()])
}

pub fn registry_head() -> Pubkey {
    pda(&[RegistryHead::SEED_PREFIX])
}

pub fn registry_root(version: u32) -> Pubkey {
    pda(&[RegistryRoot::SEED_PREFIX, &version.to_le_bytes()])
}

pub fn admission_policy() -> Pubkey {
    pda(&[AdmissionPolicy::SEED_PREFIX])
}

/// The pending record of a member waiting out the admission delay, by its key's x coordinate.
pub fn pending_addition(x: &[u8; 32]) -> Pubkey {
    pda(&[PendingAddition::SEED_PREFIX, x])
}

pub fn node(owner: &Pubkey) -> Pubkey {
    pda(&[Node::SEED_PREFIX, owner.as_ref()])
}

/// The claim on a signing key's x coordinate (a node's or a provider's).
pub fn key_x_claim(x: &[u8; 32]) -> Pubkey {
    pda(&[KeyXClaim::SEED_PREFIX, x])
}

/// [`key_x_claim`] of a compressed key.
pub fn key_x_claim_for(compressed: &[u8; 33]) -> Pubkey {
    pda(&[KeyXClaim::SEED_PREFIX, &compressed[1..33]])
}

pub fn provider(id: u32) -> Pubkey {
    pda(&[Provider::SEED_PREFIX, &id.to_le_bytes()])
}

pub fn plan(plan_type: PlanType) -> Pubkey {
    pda(&[Plan::SEED_PREFIX, &[plan_type as u8]])
}

pub fn subscription(owner: &Pubkey) -> Pubkey {
    pda(&[Subscription::SEED_PREFIX, owner.as_ref()])
}

pub fn delegate(owner: &Pubkey, delegate: &Pubkey) -> Pubkey {
    pda(&[Delegate::SEED_PREFIX, owner.as_ref(), delegate.as_ref()])
}

pub fn gateway(authority: &Pubkey) -> Pubkey {
    pda(&[Gateway::SEED_PREFIX, authority.as_ref()])
}

pub fn feed(source_id: &[u8; 32], signatures_required: u8, submitter: &Pubkey) -> Pubkey {
    pda(&[
        Feed::SEED_PREFIX,
        source_id.as_ref(),
        &signatures_required.to_le_bytes(),
        submitter.as_ref(),
    ])
}

pub fn epoch(epoch: u64) -> Pubkey {
    pda(&[EpochState::SEED_PREFIX, &epoch.to_le_bytes()])
}

/// Marker for a submitted ticket, keyed by round identity (`molpha::state::ticket_id`).
pub fn ticket_marker(ticket_id: &[u8; 32]) -> Pubkey {
    pda(&[TicketMarker::SEED_PREFIX, ticket_id.as_ref()])
}

pub fn punishment_case(evidence_hash: &[u8; 32]) -> Pubkey {
    pda(&[PunishmentCase::SEED_PREFIX, evidence_hash.as_ref()])
}

/// Associated token account for `owner` on the classic SPL Token program.
pub fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[owner.as_ref(), TOKEN_PROGRAM_ID.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
    .0
}
