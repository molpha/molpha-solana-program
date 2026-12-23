//! Encoding pins: instruction argument wire formats, the account layouts, and
//! the attestation mirror of the verifier types.
//!
//! Pure unit tests — no VM. Every assertion here guards a shape the CLI, gateway and SDK encode
//! or decode off-chain, so a failure means a breaking change that should be a deliberate one.

use anchor_lang::prelude::Pubkey;
use anchor_lang::{AnchorSerialize, Discriminator, InstructionData, Space};
use molpha::instructions::{InitializeArgs, SubmitAttestationArgs, UpdateConfigArgs};
use molpha::state::{
    EpochState, Feed, FeedValueKind, InactivityEvidence, Member, MemberKind, MemberStatus, Offence,
    OffenceKind, TicketMarker,
};
use molpha_verifier::payload::{Attestation, AttestationPayload, SchnorrSignature};
use molpha_verifier::CoalitionKey;

/// Borsh encoding of `InitializeArgs`, plus the 8-byte Anchor discriminator.
///
/// Pinned because the CLI, gateway and SDK all build this instruction off-chain: any field
/// added, removed or retyped here is a breaking wire change and should be a deliberate one.
const INITIALIZE_IX_DATA_LEN: usize = 118;

/// Borsh encoding of `UpdateConfigArgs`, plus the 8-byte Anchor discriminator.
/// Pinned for the same reason as `INITIALIZE_IX_DATA_LEN`: off-chain clients encode this.
const UPDATE_CONFIG_IX_DATA_LEN: usize = 77;

/// Borsh encoding of `SubmitAttestationArgs` without a raw value: the 141-byte attestation, the
/// `None` tag and the 64-byte coalition key. A change to it is a breaking change for every
/// off-chain submitter.
const SUBMIT_ATTESTATION_ARGS_LEN: usize = 206;

fn initialize_args() -> InitializeArgs {
    InitializeArgs {
        withdrawal_cooldown_slots: 3,
        redundancy_buffer: 2,
        minimum_node_deposit: 100_000_000,
        reward_per_signature: 10,
        max_settlement_delay_seconds: 256,
        challenger_bounty_bps: 500,
        usdc_mint: Pubkey::new_from_array([7; 32]),
        x402_round_base: 1_000,
        min_signers: 3,
        epoch_len_seconds: 86_400,
        ticket_grace_seconds: 21_600,
        target_tickets_per_epoch: 2_000,
        min_availability_bps: 8_000,
        min_availability_samples: 50,
        protocol_fee_bps: 500,
        initial_tau: 1 << 40,
    }
}

#[test]
fn initialize_instruction_data_is_stable_and_round_trips() {
    let args = initialize_args();
    let data = molpha::instruction::Initialize { args: args.clone() }.data();
    assert_eq!(data.len(), INITIALIZE_IX_DATA_LEN);

    let decoded = borsh::from_slice::<InitializeArgs>(&data[8..]).expect("deserialize args");
    assert_eq!(
        decoded.withdrawal_cooldown_slots,
        args.withdrawal_cooldown_slots
    );
    assert_eq!(decoded.redundancy_buffer, args.redundancy_buffer);
    assert_eq!(decoded.minimum_node_deposit, args.minimum_node_deposit);
    assert_eq!(decoded.reward_per_signature, args.reward_per_signature);
    assert_eq!(
        decoded.max_settlement_delay_seconds,
        args.max_settlement_delay_seconds
    );
    assert_eq!(decoded.challenger_bounty_bps, args.challenger_bounty_bps);
    assert_eq!(decoded.epoch_len_seconds, args.epoch_len_seconds);
    assert_eq!(decoded.ticket_grace_seconds, args.ticket_grace_seconds);
    assert_eq!(
        decoded.target_tickets_per_epoch,
        args.target_tickets_per_epoch
    );
    assert_eq!(decoded.min_availability_bps, args.min_availability_bps);
    assert_eq!(
        decoded.min_availability_samples,
        args.min_availability_samples
    );
    assert_eq!(decoded.protocol_fee_bps, args.protocol_fee_bps);
    assert_eq!(decoded.initial_tau, args.initial_tau);
    assert_eq!(decoded.usdc_mint, args.usdc_mint);
    assert_eq!(decoded.x402_round_base, args.x402_round_base);
    assert_eq!(decoded.min_signers, args.min_signers);
}

fn update_config_args() -> UpdateConfigArgs {
    UpdateConfigArgs {
        withdrawal_cooldown_slots: 3,
        minimum_node_deposit: 100_000_000,
        reward_per_signature: 10,
        max_settlement_delay_seconds: 256,
        challenger_bounty_bps: 500,
        x402_round_base: 1_000,
        min_signers: 3,
        epoch_len_seconds: 86_400,
        ticket_grace_seconds: 21_600,
        target_tickets_per_epoch: 2_000,
        min_availability_bps: 8_000,
        min_availability_samples: 50,
        protocol_fee_bps: 500,
    }
}

#[test]
fn update_config_instruction_data_is_stable_and_round_trips() {
    let args = update_config_args();
    let data = molpha::instruction::UpdateConfig { args: args.clone() }.data();
    assert_eq!(data.len(), UPDATE_CONFIG_IX_DATA_LEN);

    let decoded = borsh::from_slice::<UpdateConfigArgs>(&data[8..]).expect("deserialize args");
    assert_eq!(
        decoded.withdrawal_cooldown_slots,
        args.withdrawal_cooldown_slots
    );
    assert_eq!(decoded.minimum_node_deposit, args.minimum_node_deposit);
    assert_eq!(decoded.reward_per_signature, args.reward_per_signature);
    assert_eq!(
        decoded.max_settlement_delay_seconds,
        args.max_settlement_delay_seconds
    );
    assert_eq!(decoded.challenger_bounty_bps, args.challenger_bounty_bps);
    assert_eq!(decoded.epoch_len_seconds, args.epoch_len_seconds);
    assert_eq!(decoded.ticket_grace_seconds, args.ticket_grace_seconds);
    assert_eq!(
        decoded.target_tickets_per_epoch,
        args.target_tickets_per_epoch
    );
    assert_eq!(decoded.min_availability_bps, args.min_availability_bps);
    assert_eq!(
        decoded.min_availability_samples,
        args.min_availability_samples
    );
    assert_eq!(decoded.protocol_fee_bps, args.protocol_fee_bps);
    assert_eq!(decoded.x402_round_base, args.x402_round_base);
    assert_eq!(decoded.min_signers, args.min_signers);
}

fn attestation() -> Attestation {
    Attestation {
        payload: AttestationPayload {
            value: [0x44; 32],
            source_id: [0x11; 32],
            registry_version: 7,
            signatures_required: 3,
            timestamp: 1_700_000_000,
        },
        signature: SchnorrSignature {
            agg_sig_s: [0x66; 32],
            commitment: [0x77; 20],
            node_bitmap: 0x3132_3334_3536_3738,
            provider_key_id: 0x4142_4344,
        },
    }
}

fn coalition_key() -> CoalitionKey {
    CoalitionKey {
        x: [0x2a; 32],
        y: [0x3b; 32],
    }
}

/// Borsh `Attestation`: payload (32 + 32 + 4 + 1 + 8) plus signature (32 + 20 + 8 + 4).
const ATTESTATION_LEN: usize = 141;

/// `submit_ticket` data: epoch, attestation, roster hints, then the coalition key last, the
/// same trailing-key convention as `submit_attestation`.
#[test]
fn submit_ticket_instruction_ends_with_the_coalition_key() {
    let roster_slots = vec![0u16, 1, 2, 3, 4];
    let data = molpha::instruction::SubmitTicket {
        epoch: 9,
        attestation: attestation(),
        roster_slots: roster_slots.clone(),
        coalition_key: coalition_key(),
    }
    .data();
    assert_eq!(
        data.len(),
        8 + 8 + ATTESTATION_LEN + 4 + 2 * roster_slots.len() + 64
    );
    assert_eq!(data[8..16], 9u64.to_le_bytes());
    assert_eq!(data[data.len() - 64..][..32], [0x2a; 32]);
    assert_eq!(data[data.len() - 32..], [0x3b; 32]);
}

#[test]
fn submit_attestation_args_are_stable_and_round_trip() {
    let args = SubmitAttestationArgs {
        attestation: attestation(),
        raw_value: None,
        coalition_key: coalition_key(),
    };
    let bytes = borsh::to_vec(&args).expect("serialize");
    assert_eq!(bytes.len(), SUBMIT_ATTESTATION_ARGS_LEN);

    let decoded = borsh::from_slice::<SubmitAttestationArgs>(&bytes).expect("deserialize");
    assert_eq!(decoded.attestation, args.attestation);
    assert_eq!(decoded.raw_value, None);
    // The signer set closes the attestation, little-endian like every borsh integer.
    assert_eq!(bytes[129..137], 0x3132_3334_3536_3738u64.to_le_bytes());
    assert_eq!(bytes[137..141], 0x4142_4344u32.to_le_bytes());
    assert_eq!(decoded.coalition_key, coalition_key());
    // The key trails the variable-length raw value: `x` then `y`, both big-endian.
    assert_eq!(bytes[SUBMIT_ATTESTATION_ARGS_LEN - 64..][..32], [0x2a; 32]);
    assert_eq!(bytes[SUBMIT_ATTESTATION_ARGS_LEN - 32..], [0x3b; 32]);

    let raw = vec![0x5a; 40];
    let with_raw = SubmitAttestationArgs {
        attestation: attestation(),
        raw_value: Some(raw.clone()),
        coalition_key: coalition_key(),
    };
    let bytes = borsh::to_vec(&with_raw).expect("serialize");
    assert_eq!(bytes.len(), SUBMIT_ATTESTATION_ARGS_LEN + 4 + raw.len());
    let decoded = borsh::from_slice::<SubmitAttestationArgs>(&bytes).expect("deserialize");
    assert_eq!(decoded.raw_value, Some(raw));
}

/// The instruction argument of `rotate_node_key`: the new key, the current key's signature `(s,
/// commitment)` and the new key's proof of possession `(r, s)`.
#[test]
fn rotate_node_key_args_wire_format_is_pinned() {
    use molpha_verifier::KeyRotationProof;

    let proof = KeyRotationProof {
        new_public_key_compressed: [0x01; 33],
        old_key_sig_s: [0x02; 32],
        old_key_commitment: [0x03; 20],
        pop_sig_r: [0x04; 32],
        pop_sig_s: [0x05; 32],
    };
    let bytes = borsh::to_vec(&proof).expect("serialize");
    assert_eq!(bytes.len(), 33 + 32 + 20 + 32 + 32);
    assert_eq!(bytes[..33], [0x01; 33]);
    assert_eq!(bytes[33..65], [0x02; 32]);
    assert_eq!(bytes[65..85], [0x03; 20]);
    assert_eq!(bytes[85..117], [0x04; 32]);
    assert_eq!(bytes[117..], [0x05; 32]);

    let data = molpha::instruction::RotateNodeKey { proof }.data();
    assert_eq!(data.len(), 8 + bytes.len());
    assert_eq!(data[8..], bytes[..]);
}

/// Off-chain clients read `Member` by offset. Every field is at a fixed one.
#[test]
fn member_layout_is_pinned() {
    assert_eq!(Member::SPACE, 214);
    let member = Member {
        id: 0x0a0b_0c0d,
        kind: MemberKind::MolphaSigner,
        status: MemberStatus::Pending,
        slot: 0x51,
        bump: 0x77,
        authority: Pubkey::new_from_array([0xaa; 32]),
        x: [0x11; 32],
        y: [0x22; 32],
        ip: [1, 2, 3, 4],
        port: 0x0506,
        p2p_key: [0x33; 32],
        registered_at: 0x0101_0101_0101_0102,
        matures_at: 0x0201_0101_0101_0103,
        key_rotated_at: 0x0301_0101_0101_0104,
        locked_amount: 0x0401_0101_0101_0105,
        claimable_rewards: 0x0501_0101_0101_0106,
        withdrawable_slot: 0x0601_0101_0101_0107,
        frozen_until: 0x0701_0101_0101_0108,
        provider_key_ids: [0x0801_0109, 0x0901_010a],
    };
    let mut data = Member::DISCRIMINATOR.to_vec();
    member.serialize(&mut data).unwrap();
    assert_eq!(data.len(), Member::SPACE);
    assert_eq!(data[8..12], member.id.to_le_bytes());
    assert_eq!(data[12..16], [2, 4, 0x51, 0x77]);
    assert_eq!(data[16..48], [0xaa; 32]);
    assert_eq!(data[48..80], [0x11; 32]);
    assert_eq!(data[80..112], [0x22; 32]);
    assert_eq!(data[112..116], [1, 2, 3, 4]);
    assert_eq!(data[116..118], member.port.to_le_bytes());
    assert_eq!(data[118..150], [0x33; 32]);
    assert_eq!(data[150..158], member.registered_at.to_le_bytes());
    assert_eq!(data[158..166], member.matures_at.to_le_bytes());
    assert_eq!(data[166..174], member.key_rotated_at.to_le_bytes());
    assert_eq!(data[174..182], member.locked_amount.to_le_bytes());
    assert_eq!(data[182..190], member.claimable_rewards.to_le_bytes());
    assert_eq!(data[190..198], member.withdrawable_slot.to_le_bytes());
    assert_eq!(data[198..206], member.frozen_until.to_le_bytes());
    assert_eq!(data[206..210], member.provider_key_ids[0].to_le_bytes());
    assert_eq!(data[210..214], member.provider_key_ids[1].to_le_bytes());
    // The seed is the id.
    let (address, _) =
        Pubkey::find_program_address(&[b"molpha_member", &member.id.to_le_bytes()], &molpha::ID);
    assert_eq!(Member::find_address(member.id).0, address);
}

/// The shared verifier reads a provider's key by offset, and so do the relayer and the clients.
#[test]
fn provider_key_layout_matches_the_verifier() {
    use molpha::state::ProviderKey;
    use molpha_verifier::solana::PROVIDER_KEY_ACCOUNT_LEN;

    assert_eq!(ProviderKey::SPACE, 105);
    assert_eq!(ProviderKey::SPACE, PROVIDER_KEY_ACCOUNT_LEN);
    let key = ProviderKey {
        key_id: 0x0102_0304,
        member_id: 0x1112_1314,
        x: [0x21; 32],
        y: [0x31; 32],
        active_from: 0x4142_4344_4546_4748,
        revoked_at: 0x5152_5354_5556_5758,
        added_seq: 0x6162_6364,
        revoked_seq: 0x7172_7374,
        bump: 0x7f,
    };
    let mut data = ProviderKey::DISCRIMINATOR.to_vec();
    key.serialize(&mut data).unwrap();
    assert_eq!(data.len(), ProviderKey::SPACE);
    assert_eq!(data[8..12], key.key_id.to_le_bytes());
    assert_eq!(data[12..16], key.member_id.to_le_bytes());
    assert_eq!(data[16..48], [0x21; 32]);
    assert_eq!(data[48..80], [0x31; 32]);
    assert_eq!(data[80..88], key.active_from.to_le_bytes());
    assert_eq!(data[88..96], key.revoked_at.to_le_bytes());
    assert_eq!(data[96..100], key.added_seq.to_le_bytes());
    assert_eq!(data[100..104], key.revoked_seq.to_le_bytes());
    assert_eq!(data[104], 0x7f);
    let (address, _) = Pubkey::find_program_address(
        &[b"molpha_provider_key", &key.key_id.to_le_bytes()],
        &molpha::ID,
    );
    assert_eq!(ProviderKey::find_address(key.key_id).0, address);
}

/// The shared verifier reads node keys out of the `Registry` account by offset: a 64-byte header
/// (discriminator, `grace_active_until`, `active_from`, `version`, `node_count`,
/// `redundancy_buffer`, `bump`, `min_signatures` and `root`), then one 68-byte
/// `(member_id, x, y)` record per slot. The account is exactly as long as its slots need, and both
/// sides compute that length the same way.
#[test]
fn registry_layout_matches_the_verifier() {
    use molpha::state::{Registry, RegistryNode, NODE_SLOTS};
    use molpha_verifier::solana::{registry_account_len, REGISTRY_HEADER_LEN, REGISTRY_NODE_LEN};

    assert_eq!(Registry::HEADER_SPACE, REGISTRY_HEADER_LEN);
    assert_eq!(RegistryNode::LEN, REGISTRY_NODE_LEN);
    assert_eq!(REGISTRY_NODE_LEN, molpha_verifier::NodeEntry::LEN);
    for slots in [0, 1, 12, 30, NODE_SLOTS] {
        assert_eq!(Registry::space(slots), registry_account_len(slots));
        assert_eq!(Registry::capacity_of(Registry::space(slots)), Some(slots));
    }
    assert_eq!(Registry::space(0), 64);
    assert_eq!(Registry::space(1), 132);
    assert_eq!(Registry::space(NODE_SLOTS), 4_416);
    // A length that is not a header plus whole records is not a registry.
    for len in [0, 32, 63, 65, 131, 133] {
        assert_eq!(Registry::capacity_of(len), None, "length {len}");
    }

    let header = Registry {
        grace_active_until: 0x1111,
        active_from: 0x2222,
        version: 0x0a0b_0c0d,
        node_count: 2,
        redundancy_buffer: 3,
        bump: 4,
        min_signatures: 6,
        root: [5; 32],
    };
    // After the 8-byte discriminator, which Anchor writes.
    let body = bytemuck::bytes_of(&header);
    assert_eq!(body.len(), REGISTRY_HEADER_LEN - 8);
    assert_eq!(body[..8], 0x1111i64.to_le_bytes());
    assert_eq!(body[8..16], 0x2222i64.to_le_bytes());
    assert_eq!(body[16..20], 0x0a0b_0c0du32.to_le_bytes());
    assert_eq!(body[20..24], [2, 3, 4, 6]);
    assert_eq!(body[24..56], [5; 32]);

    // A node record is the verifier's `NodeEntry`, byte for byte.
    let nodes = [
        RegistryNode::new(0x0102_0304, ([0x52; 32], [0x53; 32])),
        RegistryNode::new(0x1112_1314, ([0x62; 32], [0x63; 32])),
    ];
    let table: &[u8] = bytemuck::cast_slice(&nodes);
    assert_eq!(table[..4], [4, 3, 2, 1]);
    assert_eq!(table[4..36], [0x52; 32]);
    assert_eq!(table[36..68], [0x53; 32]);
    let entries = molpha_verifier::NodeEntry::slice_from_bytes(table).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].id, 0x1112_1314u32.to_le_bytes());
    assert_eq!(entries[1].xy(), ([0x62; 32], [0x63; 32]));
}

/// Off-chain clients read `EpochState` as raw zero-copy bytes and derive roster hints from it.
#[test]
fn epoch_and_ticket_layouts_are_pinned() {
    assert_eq!(EpochState::SPACE, 8 + 2_208);
    assert_eq!(TicketMarker::SPACE, 8 + 8 + 32 + 1);
}

/// Off-chain readers decode `Feed` directly; `value` is a fixed 32-byte slot in either kind.
#[test]
fn feed_layout_is_pinned() {
    assert_eq!(Feed::INIT_SPACE, 32 + 32 + 1 + 8 + 32 + 1 + 8 + 4 + 4 + 1);
    assert_eq!(borsh::to_vec(&FeedValueKind::Value).unwrap(), vec![0]);
    assert_eq!(borsh::to_vec(&FeedValueKind::Hash).unwrap(), vec![1]);
}

#[test]
fn offence_discriminants_are_stable() {
    assert_eq!(borsh::to_vec(&OffenceKind::Equivocation).unwrap(), vec![0]);
    assert_eq!(
        borsh::to_vec(&OffenceKind::UnsolicitedSigning).unwrap(),
        vec![1]
    );
    assert_eq!(
        borsh::to_vec(&OffenceKind::CommitmentReuse).unwrap(),
        vec![2]
    );
    assert_eq!(borsh::to_vec(&OffenceKind::NonceReuse).unwrap(), vec![3]);
    assert_eq!(borsh::to_vec(&OffenceKind::Inactivity).unwrap(), vec![4]);
}

/// `slash_offence` inactivity is the smallest `Offence` variant: one tag byte, the epoch, the
/// roster slot and the current registry location.
/// Pair and nonce variants are larger; pinning this one guards the enum tag and the CLI's
/// inactivity encoder against an accidental reshuffle.
#[test]
fn slash_offence_inactivity_instruction_data_is_stable_and_round_trips() {
    let offence = Offence::Inactivity(InactivityEvidence {
        epoch: 11,
        roster_slot: 5,
        registry_version: 7,
        node_index: 3,
    });
    let data = molpha::instruction::SlashOffence {
        offence: offence.clone(),
    }
    .data();
    assert_eq!(data.len(), 8 + 1 + 8 + 2 + 4 + 4);

    let decoded = borsh::from_slice::<Offence>(&data[8..]).expect("deserialize offence");
    match decoded {
        Offence::Inactivity(evidence) => {
            assert_eq!(evidence.epoch, 11);
            assert_eq!(evidence.roster_slot, 5);
            assert_eq!(evidence.registry_version, 7);
            assert_eq!(evidence.node_index, 3);
        }
        other => panic!("unexpected variant {other:?}"),
    }
    assert_eq!(borsh::to_vec(&offence).unwrap()[0], 4);
}
