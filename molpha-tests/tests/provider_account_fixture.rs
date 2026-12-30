//! Real account bytes for the Go and TypeScript decoders.
//!
//! The node client and the gateway decode `Member`, `ProviderKey`, `Registry` and `RegistryState` accounts at
//! fixed offsets (`docs/provider-accounts.md`). This test builds those accounts through the real
//! instructions in LiteSVM and writes their bytes, with the values every field must decode to, to
//! `tests/fixtures/provider_accounts.json`, so a decoder is checked against what the program really
//! produces and not against a second reading of the document.
//!
//! The scenario: the Molpha signer, whose key is key 1; three nodes, the second of which leaves, so
//! the last registry version has a hole; provider A in the middle of a rotation, with two active
//! keys; provider B, which left and whose key is revoked; provider C, which replaced its key.
//!
//! Without MOLPHA_WRITE_FIXTURES=1 the test only checks the scenario's own invariants. Run
//! `MOLPHA_WRITE_FIXTURES=1 cargo test -p molpha-tests --test suite provider_account_fixture` to rewrite the
//! file after a layout change, and copy it to the decoders' testdata (the node client's
//! `new/solana/testdata/` and the gateway's `internal/solana/testdata/`).
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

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

const STATUS: [&str; 2] = ["Active", "Deactivated"];

#[test]
fn export_provider_account_bytes() {
    let mut p = Protocol::start();
    p.register_nodes("fixture-nodes", 3);
    let full_version = p.current_version();
    let keys = crypto::node_keys("fixture-providers", 5);
    let a = p.register_provider(keys[0].clone());
    let b = p.register_provider(keys[1].clone());
    let c = p.register_provider(keys[2].clone());
    p.env.advance_seconds(60);
    p.add_provider_key(a, keys[3].clone());
    p.rotate_provider_key(c, keys[4].clone());
    p.env.advance_seconds(60);
    p.eject_provider(b);
    let owner = p.nodes[1].owner.insecure_clone();
    let ix = p.deactivate_node_ix(1, &owner.pubkey());
    p.env.send_ok(&[ix], &[&owner]);
    let hole_version = p.current_version();

    let state = p.env.account_data(&pda::registry_state());
    let registry = |version| p.env.account_data(&pda::registry(version));

    // What the decoders rely on, at the documented offsets.
    assert_eq!(
        (full_version, hole_version),
        (3, 4),
        "providers publish none"
    );
    assert_eq!(u32_at(&state, 8), hole_version, "current_version");
    assert_eq!(u32_at(&state, 76), 8, "provider_log_seq");
    assert_eq!(u32_at(&state, 80), 7, "next_provider_key_id");
    assert_eq!(u32_at(&state, 85), 7, "next_member_id");
    for version in [full_version, hole_version] {
        let data = registry(version);
        assert_eq!((data.len(), data[28]), (64 + 68 * 64, 3));
        for slot in 0..3 {
            let record = &data[64 + 68 * slot..][..68];
            if version == hole_version && slot == 1 {
                assert_eq!(record, [0; 68]);
                continue;
            }
            assert_eq!(u32_at(record, 0), p.nodes[slot].id);
            assert_eq!(record[4..36], p.nodes[slot].key.x);
            assert_eq!(record[36..], p.nodes[slot].key.y);
        }
    }
    let member = |index: usize| p.env.account_data(&p.providers[index].pda);
    let key_ids = |index| {
        let data = member(index);
        (u32_at(&data, 206), u32_at(&data, 210))
    };
    assert_eq!(
        (key_ids(a), key_ids(b), key_ids(c)),
        ((2, 5), (0, 0), (0, 6))
    );
    for key_id in 1..7u32 {
        let data = p.env.account_data(&pda::provider_key(key_id));
        assert_eq!((data.len(), u32_at(&data, 8)), (105, key_id));
        assert_eq!(i64_at(&data, 88) != 0, [3, 4].contains(&key_id));
    }

    if std::env::var("MOLPHA_WRITE_FIXTURES").is_err() {
        return;
    }

    let nodes: Vec<_> = p
        .nodes
        .iter()
        .enumerate()
        .map(|(slot, n)| {
            let data = p.env.account_data(&n.pda);
            serde_json::json!({
                "address": n.pda.to_string(),
                "id": n.id,
                "index": slot,
                "status": STATUS[usize::from(data[13])],
                "x": hex(&n.key.x),
                "y": hex(&n.key.y),
                "data": hex(&data),
            })
        })
        .collect();
    let providers: Vec<_> = [(a, "A"), (b, "B"), (c, "C")]
        .into_iter()
        .map(|(index, name)| {
            let provider = &p.providers[index];
            let data = member(index);
            let (first, second) = key_ids(index);
            serde_json::json!({
                "name": name,
                "address": provider.pda.to_string(),
                "id": provider.id,
                "status": STATUS[usize::from(data[13])],
                "authority": provider.authority.pubkey().to_string(),
                "p2p_key": hex(&provider.p2p_key),
                "provider_key_ids": [first, second],
                "data": hex(&data),
            })
        })
        .collect();
    let signer_pda = pda::member(0);
    let signer = p.env.account_data(&signer_pda);
    assert_eq!(
        (u32_at(&signer, 8), signer[12], signer[13]),
        (0, 2, 0),
        "member 0 is the active Molpha signer"
    );
    let provider_keys: Vec<_> = (1..7u32)
        .map(|key_id| {
            let address = pda::provider_key(key_id);
            let record = p.provider_key(key_id);
            serde_json::json!({
                "address": address.to_string(),
                "key_id": key_id,
                "member_id": record.member_id,
                "x": hex(&record.x),
                "y": hex(&record.y),
                "active_from": record.active_from,
                "revoked_at": record.revoked_at,
                "added_seq": record.added_seq,
                "revoked_seq": record.revoked_seq,
                "data": hex(&p.env.account_data(&address)),
            })
        })
        .collect();
    let registries: Vec<_> = [
        ("three nodes", full_version),
        ("after the second node leaves", hole_version),
    ]
    .into_iter()
    .map(|(name, version)| {
        let data = registry(version);
        serde_json::json!({
            "name": name,
            "version": version,
            "address": pda::registry(version).to_string(),
            "root": hex(&data[32..64]),
            "data": hex(&data),
        })
    })
    .collect();
    let json = serde_json::json!({
        "comment": "Real account bytes built by the program's own LiteSVM harness. Regenerate with \
    MOLPHA_WRITE_FIXTURES=1 cargo test -p molpha-tests --test suite provider_account_fixture and copy to the node client and the gateway.",
        "program_id": molpha::ID.to_string(),
        "registry_state": {
            "address": pda::registry_state().to_string(),
            "current_version": u32_at(&state, 8),
            "root": hex(&state[12..44]),
            "provider_log_root": hex(&state[44..76]),
            "provider_log_seq": u32_at(&state, 76),
            "next_provider_key_id": u32_at(&state, 80),
            "next_member_id": u32_at(&state, 85),
            "data": hex(&state),
        },
        "registries": registries,
        "nodes": nodes,
        "molpha_signer": {
            "address": signer_pda.to_string(),
            "id": 0,
            "p2p_key": hex(&signer[118..150]),
            "data": hex(&signer),
        },
        "providers": providers,
        "provider_keys": provider_keys,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/provider_accounts.json"
    );
    let text = serde_json::to_string_pretty(&json).unwrap() + "\n";
    std::fs::write(path, text).unwrap();
}
