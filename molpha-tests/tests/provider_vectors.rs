//! The shared provider-key vectors (`fixtures/provider_keys.vectors`) through the program.
//!
//! Generated in `molpha-verifier` by `scripts/gen_provider_vectors.py`, which signs independently
//! of this crate. Each registry is planted as a snapshot, each key as a `ProviderKey`, and each case
//! is submitted with `submit_attestation`, whose outcome must follow the vector's `verify` column.
//! The `provenance` column belongs to the library function `verify_provenance`, which the program
//! does not expose; the verifier crate's own tests cover it.
#![allow(clippy::result_large_err)] // see the note in `molpha_tests`

use std::collections::BTreeMap;

use anchor_lang::prelude::Pubkey;
use anchor_lang::{AccountSerialize, Discriminator};
use molpha::error::MolphaError;
use molpha::instructions::SubmitAttestationArgs;
use molpha::state::{ProviderKey, Registry};
use molpha_tests::crypto;
use molpha_tests::env::assert_molpha_error;
use molpha_tests::pda;
use molpha_tests::scenario::{Protocol, ZERO_COALITION_KEY};
use molpha_verifier::{Attestation, AttestationPayload, SchnorrSignature, SignerXy};
use solana_signer::Signer;

const VECTORS: &str = include_str!("fixtures/provider_keys.vectors");

struct Reg {
    version: u32,
    buffer: u8,
    /// Slots, holes included.
    node_count: usize,
    /// Slot to member id and key.
    records: BTreeMap<usize, (u32, SignerXy)>,
}

struct Case {
    name: String,
    registry: String,
    timestamp: u64,
    required: u8,
    node_bitmap: u64,
    provider_key_id: u32,
    s: [u8; 32],
    commitment: [u8; 20],
    verify: String,
}

#[derive(Default)]
struct Vectors {
    value: [u8; 32],
    source_id: [u8; 32],
    keys: Vec<ProviderKey>,
    registries: BTreeMap<String, Reg>,
    cases: Vec<Case>,
}

fn unhex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N, "{hex}");
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn parse() -> Vectors {
    let mut v = Vectors::default();
    for line in VECTORS
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "payload" => {
                v.value = unhex(f[1]);
                v.source_id = unhex(f[2]);
            }
            "key" => {
                let key_id: u32 = f[1].parse().unwrap();
                v.keys.push(ProviderKey {
                    key_id,
                    member_id: f[2].parse().unwrap(),
                    x: unhex(f[3]),
                    y: unhex(f[4]),
                    active_from: f[5].parse().unwrap(),
                    revoked_at: f[6].parse().unwrap(),
                    added_seq: 0,
                    revoked_seq: 0,
                    bump: ProviderKey::find_address(key_id).1,
                });
            }
            "registry" => {
                v.registries.insert(
                    f[1].to_string(),
                    Reg {
                        version: f[2].parse().unwrap(),
                        buffer: f[3].parse().unwrap(),
                        node_count: f[4].parse().unwrap(),
                        records: BTreeMap::new(),
                    },
                );
            }
            "record" => {
                v.registries.get_mut(f[1]).unwrap().records.insert(
                    f[2].parse().unwrap(),
                    (f[3].parse().unwrap(), (unhex(f[4]), unhex(f[5]))),
                );
            }
            "case" => v.cases.push(Case {
                name: f[1].to_string(),
                registry: f[2].to_string(),
                timestamp: f[3].parse().unwrap(),
                required: f[4].parse().unwrap(),
                node_bitmap: u64::from_str_radix(f[5], 16).unwrap(),
                provider_key_id: f[6].parse().unwrap(),
                s: unhex(f[7]),
                commitment: unhex(f[8]),
                verify: f[10].to_string(),
            }),
            other => panic!("unknown record {other}"),
        }
    }
    v
}

/// The `Registry` account bytes for `reg`: header, then the node table.
fn registry_account(reg: &Reg, min_signatures: u8, bump: u8) -> Vec<u8> {
    let mut data = vec![0u8; Registry::SPACE];
    data[..8].copy_from_slice(Registry::DISCRIMINATOR);
    // grace_active_until = 0 (current), active_from = 0.
    data[24..28].copy_from_slice(&reg.version.to_le_bytes());
    data[28] = reg.node_count as u8;
    data[29] = reg.buffer;
    data[30] = bump;
    data[31] = min_signatures;
    for (slot, (member_id, (x, y))) in &reg.records {
        let at = 64 + 68 * slot;
        data[at..at + 4].copy_from_slice(&member_id.to_le_bytes());
        data[at + 4..at + 36].copy_from_slice(x);
        data[at + 36..at + 68].copy_from_slice(y);
    }
    data
}

#[test]
fn the_program_follows_the_provider_key_vectors() {
    let vectors = parse();
    let mut p = Protocol::builder().without_molpha_signer().start();
    let min_signers = p.config().min_signers;
    for reg in vectors.registries.values() {
        let (address, bump) = Pubkey::find_program_address(
            &[Registry::SEED_PREFIX, &reg.version.to_le_bytes()],
            &molpha::ID,
        );
        p.env
            .plant_program_account(&address, registry_account(reg, min_signers, bump));
    }
    for key in &vectors.keys {
        let mut data = Vec::new();
        key.try_serialize(&mut data).unwrap();
        p.env
            .plant_program_account(&pda::provider_key(key.key_id), data);
    }

    assert!(vectors.cases.len() >= 29);
    for case in &vectors.cases {
        // The program refuses a round the clock has not reached, or one that is too old.
        p.env.warp_to((case.timestamp / 1_000) as i64 + 1);
        let reg = &vectors.registries[&case.registry];
        let attestation = Attestation {
            payload: AttestationPayload {
                value: vectors.value,
                source_id: vectors.source_id,
                registry_version: reg.version,
                timestamp: case.timestamp,
                signatures_required: case.required,
            },
            signature: SchnorrSignature {
                agg_sig_s: case.s,
                commitment: case.commitment,
                node_bitmap: case.node_bitmap,
                provider_key_id: case.provider_key_id,
            },
        };
        // The coalition key a client derives: the sum of the keys the attestation names, zero when
        // one does not exist (those cases fail before the key is looked at).
        let provider = vectors
            .keys
            .iter()
            .find(|key| key.key_id == case.provider_key_id)
            .map(ProviderKey::xy);
        let coalition_key = crypto::bitmap_bits(case.node_bitmap)
            .iter()
            .map(|slot| reg.records.get(slot).map(|(_, key)| *key))
            .chain((case.provider_key_id != 0).then_some(provider))
            .collect::<Option<Vec<_>>>()
            .and_then(|xy| molpha_verifier::coalition_key(&xy).ok())
            .unwrap_or(ZERO_COALITION_KEY);

        let submitter = p.env.keypair();
        let ix = p.submit_attestation_ix_with_args(
            &submitter.pubkey(),
            SubmitAttestationArgs {
                attestation,
                raw_value: None,
                coalition_key,
            },
        );
        let result = p.env.send(&[ix], &[&submitter]);
        let nodes = case.node_bitmap.count_ones() as u8;
        let expected = match case.verify.as_str() {
            // The program checks its floor on `signatures_required` and the node quorum before the
            // verifier runs.
            _ if case.required < min_signers => MolphaError::SignaturesBelowMinSigners,
            // Credit has a cap on Solana that the verifier does not know about.
            "ok" if nodes > case.required - u8::from(case.provider_key_id != 0) + reg.buffer => {
                MolphaError::CreditedExceedsSelection
            }
            "ok" => {
                result.unwrap_or_else(|e| panic!("{}: {e:?}", case.name));
                continue;
            }
            "InsufficientSigners" => MolphaError::QuorumBelowThreshold,
            _ if nodes < case.required - u8::from(case.provider_key_id != 0) => {
                MolphaError::QuorumBelowThreshold
            }
            "InvalidSignersBitmap" => MolphaError::InvalidSignersBitmap,
            "InvalidAggregateSignature" => MolphaError::InvalidAggregateSignature,
            "UnknownProviderKey" => MolphaError::UnknownProviderKey,
            "ProviderKeyNotActive" => MolphaError::ProviderKeyNotActive,
            "ProviderKeyRevoked" => MolphaError::ProviderKeyRevoked,
            other => panic!("{}: unknown outcome {other}", case.name),
        };
        assert_molpha_error(&result.expect_err(&case.name), expected);
    }
}

/// The copy in this repository is the verifier's file: regenerate it there, then copy it here.
/// Skipped when the sibling checkout is not next to this one.
#[test]
fn the_vectors_are_the_verifiers_file() {
    let sibling = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../molpha-verifier/tests/fixtures/provider_keys.vectors");
    let Ok(original) = std::fs::read_to_string(&sibling) else {
        eprintln!("molpha-verifier checkout not found; skipping the sync check");
        return;
    };
    assert_eq!(
        original, VECTORS,
        "copy molpha-verifier/tests/fixtures/provider_keys.vectors over molpha-tests/tests/fixtures/"
    );
}
