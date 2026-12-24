//! The byte layouts documented in `docs/provider-accounts.md`, pinned against the real accounts.
//!
//! The Go decoders (node client, gateway) and the TypeScript SDK follow that file, so a change to
//! any offset here is a wire break and must update the file and those decoders together.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use anchor_lang::{Discriminator, InstructionData};
use molpha::state::{KeyXClaim, Member, ProtocolConfig, ProviderKey, RegistryState};
use molpha_tests::crypto;
use molpha_tests::pda;
use molpha_tests::scenario::Protocol;
use solana_signer::Signer;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn i64_at(data: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

#[test]
fn discriminators_are_the_documented_ones() {
    assert_eq!(hex(Member::DISCRIMINATOR), "3613a2151da611c6");
    assert_eq!(hex(ProviderKey::DISCRIMINATOR), "242894d3067fbe47");
    assert_eq!(hex(KeyXClaim::DISCRIMINATOR), "647254d6c0707103");
    assert_eq!(hex(ProtocolConfig::DISCRIMINATOR), "cf5bfa1c98b3d7d1");
    assert_eq!(hex(RegistryState::DISCRIMINATOR), "1d22e0c3afb76361");

    for (name, data) in [
        // A provider registers, leaves and moves its p2p key through the node instructions; its
        // signing keys have their own two.
        (
            "66557572c2bcd3a8",
            molpha::instruction::RegisterNode {
                args: molpha::instructions::RegisterNodeArgs {
                    registration_salt: [0; 32],
                    endpoint: molpha::state::MemberEndpoint::Provider { p2p_key: [0; 32] },
                    secp256k1_pubkey_compressed: [0; 33],
                    pop_sig_r: [0; 32],
                    pop_sig_s: [0; 32],
                },
            }
            .data(),
        ),
        (
            "f69a6dc541bf5df2",
            molpha::instruction::AddProviderKey {
                proof: molpha_verifier::KeyRotationProof {
                    new_public_key_compressed: [0; 33],
                    old_key_sig_s: [0; 32],
                    old_key_commitment: [0; 20],
                    pop_sig_r: [0; 32],
                    pop_sig_s: [0; 32],
                },
            }
            .data(),
        ),
        (
            "0114c9521acc54bf",
            molpha::instruction::RevokeProviderKey {}.data(),
        ),
        (
            "f2b9729216f8179d",
            molpha::instruction::DeactivateNode {}.data(),
        ),
        (
            "3f77930b4951e69b",
            molpha::instruction::UpdateNodeEndpoint {
                endpoint: molpha::state::MemberEndpoint::Provider { p2p_key: [0; 32] },
            }
            .data(),
        ),
    ] {
        assert_eq!(hex(&data[..8]), name);
    }
}

#[test]
fn the_provider_account_layout() {
    let mut p = Protocol::start();
    p.register_nodes("layout", 3);
    let key = crypto::node_keys("layout-provider", 1).remove(0);
    let index = p.register_provider(key.clone());
    let provider = &p.providers[index];
    let data = p.env.account_data(&provider.pda);

    assert_eq!(data.len(), 214);
    assert_eq!(&data[..8], Member::DISCRIMINATOR);
    assert_eq!(u32_at(&data, 8), provider.id);
    assert_eq!(data[12..15], [1, 0, 0xff], "kind Provider, Active, no slot");
    assert_eq!(data[15], p.member(provider.id).bump);
    assert_eq!(&data[16..48], provider.authority.pubkey().as_ref());
    assert_eq!(data[48..112], [0; 64], "its key is in its `ProviderKey`");
    assert_eq!(data[112..118], [0; 6], "no address");
    assert_eq!(&data[118..150], provider.p2p_key.as_ref());
    assert_eq!(i64_at(&data, 150), p.env.unix_timestamp(), "registered_at");
    assert_eq!(i64_at(&data, 158), p.env.unix_timestamp(), "matures_at");
    assert_eq!(i64_at(&data, 166), 0, "key_rotated_at: never rotated");
    assert_eq!(data[174..206], [0; 32], "no deposit, rewards or freeze");
    assert_eq!(u32_at(&data, 206), provider.key_id);
    assert_eq!(u32_at(&data, 210), 0, "one active key");
}

#[test]
fn the_provider_key_account_layout() {
    let mut p = Protocol::start();
    let key = crypto::node_keys("layout-key", 1).remove(0);
    let index = p.register_provider(key.clone());
    let added = p.env.unix_timestamp();
    p.env.advance_seconds(100);
    p.rotate_provider_key(index, crypto::node_keys("layout-key-new", 1).remove(0));
    let provider = &p.providers[index];

    // The Molpha signer has key 1 and entry 1; the provider key 2 and entry 2, then key 3 and the
    // revocation of key 2.
    let old = p.env.account_data(&pda::provider_key(2));
    assert_eq!(old.len(), 105);
    assert_eq!(&old[..8], ProviderKey::DISCRIMINATOR);
    assert_eq!((u32_at(&old, 8), u32_at(&old, 12)), (2, provider.id));
    assert_eq!(&old[16..48], key.x.as_ref());
    assert_eq!(&old[48..80], key.y.as_ref());
    assert_eq!((i64_at(&old, 80), i64_at(&old, 88)), (added, added + 100));
    assert_eq!((u32_at(&old, 96), u32_at(&old, 100)), (2, 4));

    assert_eq!(provider.key_id, 3);
    let new = p.env.account_data(&pda::provider_key(3));
    assert_eq!(&new[16..48], provider.key.x.as_ref());
    assert_eq!((i64_at(&new, 80), i64_at(&new, 88)), (added + 100, 0));
    assert_eq!((u32_at(&new, 96), u32_at(&new, 100)), (3, 0));
}

/// A node is the same account; the fields of the other kinds are zero.
#[test]
fn the_node_account_layout() {
    let mut p = Protocol::start();
    p.register_nodes("layout-node", 2);
    let node = &p.nodes[1];
    let data = p.env.account_data(&node.pda);

    assert_eq!(data.len(), 214);
    assert_eq!(u32_at(&data, 8), node.id);
    assert_eq!(data[12..15], [0, 0, 1], "kind Node, Active, slot 1");
    assert_eq!(&data[16..48], node.owner.pubkey().as_ref());
    assert_eq!(&data[48..80], node.key.x.as_ref());
    assert_eq!(&data[80..112], node.key.y.as_ref());
    assert_eq!(data[112..116], [127, 0, 0, 1]);
    assert_eq!(data[116..118], 8_001u16.to_le_bytes());
    assert_eq!(data[118..150], [0; 32], "no p2p key");
    let deposit = p.args.minimum_node_deposit.to_le_bytes();
    assert_eq!(data[174..182], deposit, "locked_amount");
    assert_eq!(data[182..206], [0; 24], "rewards, withdrawable, frozen");
    assert_eq!(data[206..214], [0; 8], "no provider keys");
}

#[test]
fn an_ejected_provider_is_deactivated_and_has_no_key() {
    let mut p = Protocol::start();
    let index = p.register_provider(crypto::node_keys("layout-removed", 1).remove(0));
    p.eject_provider(index);
    let data = p.env.account_data(&p.providers[index].pda);
    assert_eq!((data[13], data[14]), (1, 0xff), "Deactivated, no slot");
    assert_eq!(data[206..214], [0; 8]);
}

#[test]
fn the_key_claim_layout() {
    let mut p = Protocol::start();
    let key = crypto::node_keys("layout-claim", 1).remove(0);
    let index = p.register_provider(key.clone());
    let data = p.env.account_data(&pda::key_x_claim(&key.x));
    assert_eq!(data.len(), 41);
    assert_eq!(&data[..8], KeyXClaim::DISCRIMINATOR);
    assert_eq!(&data[8..40], p.providers[index].pda.as_ref());
}

#[test]
fn the_state_layouts_the_decoders_read() {
    let p = Protocol::builder().without_molpha_signer().start();
    // Providers add nothing to the config: `bump` is still the last byte.
    let config = p.env.account_data(&pda::protocol_config());
    assert_eq!(config.len(), 166);
    assert_eq!(config[165], p.config().bump);

    let state = p.env.account_data(&pda::registry_state());
    assert_eq!(state.len(), 142);
    assert_eq!(u32_at(&state, 8), 0, "current_version");
    assert_eq!(state[12..44], [0; 32], "root, before the first node");
    assert_eq!(
        state[44..76],
        molpha_verifier::registry_sync::provider_log_anchor(&molpha::ID.to_bytes()),
        "provider_log_root, before the first key"
    );
    assert_eq!(u32_at(&state, 76), 0, "provider_log_seq");
    assert_eq!(u32_at(&state, 80), 1, "next_provider_key_id starts at 1");
    assert_eq!(u32_at(&state, 84), 1, "next_version");
    assert_eq!(u32_at(&state, 89), 0, "next_member_id starts at 0");
}

#[test]
fn the_registry_holds_the_node_table_and_nothing_else() {
    let mut p = Protocol::start();
    p.register_nodes("layout-record", 2);
    p.register_providers("layout-record-provider", 2);
    let version = p.current_version();
    assert_eq!(version, 2, "one version per node, none per provider");
    let data = p.env.account_data(&pda::registry(version));

    assert_eq!(data.len(), 64 + 68 * 64);
    assert_eq!(u32_at(&data, 24), version);
    assert_eq!(data[28..30], [2, 2], "node_count, redundancy_buffer");
    assert_eq!(data[31], p.config().min_signers);
    assert_eq!(data[32..64], p.registry_state().root);
    for (slot, node) in p.nodes.iter().enumerate() {
        let at = 64 + 68 * slot;
        assert_eq!(u32_at(&data, at), node.id);
        assert_eq!(&data[at + 4..at + 36], node.key.x.as_ref());
        assert_eq!(&data[at + 36..at + 68], node.key.y.as_ref());
    }
    assert!(data[64 + 68 * 2..].iter().all(|byte| *byte == 0));
}
