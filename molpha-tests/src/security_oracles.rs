//! Native fuzz oracles. Inputs model untrusted bytes or bounded, internally valid epoch states.
//! A panic is a candidate requiring reachability analysis, not automatically an on-chain exploit.

use anchor_lang::prelude::{AccountInfo, Pubkey};
use anchor_lang::{AccountDeserialize, AnchorDeserialize, AnchorSerialize, Discriminator};
use molpha::instructions::{
    AddDelegateArgs, InitializeArgs, RegisterGatewayArgs, RegisterNodeArgs, RemoveDelegateArgs,
    SubmitAttestationArgs, UpdateConfigArgs,
};
use molpha::state::{
    CommitmentReuseEvidence, EpochState, EquivocationEvidence, InactivityEvidence, Member,
    MemberEndpoint, NonceReuseEvidence, Offence, PlanConfig, ProtocolConfig, Registry,
    RegistryNode, UnsolicitedSigningEvidence, NODE_SLOTS, TAU_MIN,
};
use molpha_verifier::solana::RegistryAccount;
use molpha_verifier::{Attestation, CoalitionKey, KeyRotationProof};

fn exercise_registry(registry: &Registry) {
    let slots = registry.slots();
    let live = slots.iter().filter(|node| !node.is_vacant()).count();
    let view = registry.view();
    assert_eq!(usize::from(view.node_count), slots.len());
    assert_eq!(view.live_count() as usize, live);
    for bit in 0..256 {
        if let Ok(node) = registry.node(bit) {
            assert_eq!(
                bytemuck::bytes_of(&node),
                bytemuck::bytes_of(&registry.slots()[bit])
            );
            assert!(!node.is_vacant());
            // The first record of a member, should untrusted bytes repeat one.
            assert!(registry.slot_of(node.member_id()).unwrap() <= bit);
            let _ = node.xy();
        }
    }
    // A hole's record reads as member 0, and must not be found as that member.
    if let Some(slot) = registry.slot_of(0) {
        assert!(!slots[slot].is_vacant());
    }
}

fn constructed_registry(input: &[u8]) -> Registry {
    let mut registry: Registry = bytemuck::Zeroable::zeroed();
    registry.version = 7;
    registry.node_count = input.first().copied().unwrap_or(0) % (NODE_SLOTS as u8 + 1);
    registry.redundancy_buffer = 2;
    for index in 0..usize::from(registry.node_count) {
        let live = input.get(index + 1).copied().unwrap_or(index as u8) & 1 == 1;
        if live {
            registry.nodes[index] =
                RegistryNode::new(index as u32 + 1, ([index as u8; 32], [1; 32]));
        }
    }
    registry
}

pub fn registry_bytes(input: &[u8]) {
    // Each control bit changes one trust boundary independently; preserve arbitrary payload bytes.
    let Some((&control, payload)) = input.split_first() else {
        return;
    };
    // The program reads its own snapshots through Anchor; untrusted accounts reach the verifier's
    // reader, which has to agree with the program about one the program wrote.
    let key = Pubkey::default();
    let wrong_owner = Pubkey::new_from_array([7; 32]);
    let owner = if control & 1 == 0 {
        &molpha::ID
    } else {
        &wrong_owner
    };
    let mut lamports = 1_000_000;
    let mut data = payload.to_vec();
    let ai = AccountInfo::new(&key, false, false, &mut lamports, &mut data, owner, false);
    if let Ok(account) = RegistryAccount::load(&ai) {
        assert_eq!(*owner, molpha::ID);
        assert!(account.nodes().len() <= NODE_SLOTS);
        let _ = account.view().live_count();
    };

    // Valid snapshots with independently controlled holes.
    let registry = constructed_registry(payload);
    exercise_registry(&registry);
    let mut lamports = 1_000_000;
    let mut data = [Registry::DISCRIMINATOR, bytemuck::bytes_of(&registry)].concat();
    let ai = AccountInfo::new(
        &key,
        false,
        false,
        &mut lamports,
        &mut data,
        &molpha::ID,
        false,
    );
    let account = RegistryAccount::load(&ai).expect("constructed registry is valid");
    assert_eq!(account.nodes(), registry.entries());
}

fn canonical_round_trip<T: AnchorDeserialize + AnchorSerialize>(payload: &[u8]) {
    if let Ok(value) = T::try_from_slice(payload) {
        let encoded = borsh::to_vec(&value).expect("serialize accepted wire value");
        assert_eq!(payload, encoded);
        let decoded = T::try_from_slice(&encoded).expect("canonical encoding decodes");
        assert_eq!(borsh::to_vec(&decoded).unwrap(), encoded);
    }
}

pub fn wire_bytes(input: &[u8]) {
    let Some((&kind, payload)) = input.split_first() else {
        return;
    };
    match kind % 18 {
        0 => canonical_round_trip::<Attestation>(payload),
        1 => canonical_round_trip::<CoalitionKey>(payload),
        2 => canonical_round_trip::<KeyRotationProof>(payload),
        3 => canonical_round_trip::<InitializeArgs>(payload),
        4 => canonical_round_trip::<UpdateConfigArgs>(payload),
        5 => canonical_round_trip::<RegisterNodeArgs>(payload),
        6 => canonical_round_trip::<MemberEndpoint>(payload),
        7 => canonical_round_trip::<AddDelegateArgs>(payload),
        8 => canonical_round_trip::<RemoveDelegateArgs>(payload),
        9 => canonical_round_trip::<RegisterGatewayArgs>(payload),
        10 => canonical_round_trip::<SubmitAttestationArgs>(payload),
        11 => canonical_round_trip::<PlanConfig>(payload),
        12 => canonical_round_trip::<EquivocationEvidence>(payload),
        13 => canonical_round_trip::<UnsolicitedSigningEvidence>(payload),
        14 => canonical_round_trip::<CommitmentReuseEvidence>(payload),
        15 => canonical_round_trip::<NonceReuseEvidence>(payload),
        16 => canonical_round_trip::<InactivityEvidence>(payload),
        _ => {
            if let Ok(value) = Offence::try_from_slice(payload) {
                let encoded = borsh::to_vec(&value).expect("serialize offence");
                assert_eq!(payload, encoded);
                assert_eq!(value.hash(), value.evidence_hash());
                canonical_round_trip::<Offence>(&encoded);
            }
        }
    }
}

pub fn epoch_arithmetic(input: &[u8]) {
    if input.len() < 24 {
        return;
    }
    let pool = u64::from_le_bytes(input[0..8].try_into().unwrap());
    let raw_tau = u64::from_le_bytes(input[8..16].try_into().unwrap());
    let mut epoch: EpochState = bytemuck::Zeroable::zeroed();
    epoch.pool = pool;
    epoch.tau = raw_tau.max(TAU_MIN);
    epoch.tickets = u32::from(u16::from_le_bytes(input[16..18].try_into().unwrap()));
    epoch.min_availability_bps = u16::from_le_bytes(input[18..20].try_into().unwrap()) % 10_001;
    epoch.min_samples = u16::from(input[20]) + 1;
    let target = 1 + u32::from(u16::from_le_bytes(input[21..23].try_into().unwrap())) % 8_191;
    let tau = epoch.next_tau(target);
    assert!(tau >= TAU_MIN);
    assert!(u128::from(tau) <= u128::from(epoch.tau) * 8);
    assert!(tau >= epoch.tau / 8);
    let len = (input.len() - 24).min(256);
    epoch.roster_len = len as u16;
    for (slot, value) in input[24..].iter().take(len).enumerate() {
        epoch.selected[slot] = u16::from(*value) + 1;
        epoch.signed[slot] = u16::from(*value / 2);
        epoch.sum_selected += u32::from(epoch.selected[slot]);
        epoch.sum_signed += u32::from(epoch.signed[slot]);
    }
    epoch.finalize();
    let paid: u128 = (0..len)
        .map(|slot| u128::from(epoch.payout(epoch.weight(slot))))
        .sum();
    assert!(paid <= u128::from(pool));
    for slot in 0..len {
        let weight = epoch.weight(slot);
        assert!(weight <= u64::from(epoch.signed[slot]));
        if epoch.weight_total != 0 {
            let share = u128::from(pool) * u128::from(weight) / u128::from(epoch.weight_total);
            assert_eq!(u128::from(epoch.payout(weight)), share);
        }
    }

    let a = u64::from_le_bytes(input[0..8].try_into().unwrap());
    let b = u64::from_le_bytes(input[8..16].try_into().unwrap());
    let c = u64::from_le_bytes(input[16..24].try_into().unwrap());
    let mut config_bytes = vec![0; ProtocolConfig::SPACE];
    config_bytes[..8].copy_from_slice(ProtocolConfig::DISCRIMINATOR);
    let mut config = ProtocolConfig::try_deserialize(&mut config_bytes.as_slice()).unwrap();
    config.reward_liability = a;
    config.pool_liability = b;
    config.protocol_reserved = c;
    assert_eq!(
        config.committed().ok(),
        a.checked_add(b).and_then(|sum| sum.checked_add(c))
    );

    let endpoint = MemberEndpoint::Node {
        ip: [0; 4],
        port: 0,
    };
    let mut member_bytes = vec![0; Member::SPACE];
    member_bytes[..8].copy_from_slice(Member::DISCRIMINATOR);
    let mut node = Member::try_deserialize(&mut member_bytes.as_slice()).unwrap();
    node.init(
        1,
        Pubkey::default(),
        ([0; 32], [0; 32]),
        &endpoint,
        0,
        0,
        0,
        0,
    );
    node.claimable_rewards = a;
    let expected = a.checked_add(b);
    assert_eq!(node.add_rewards(b).is_ok(), expected.is_some());
    assert_eq!(node.claimable_rewards, expected.unwrap_or(a));
}
