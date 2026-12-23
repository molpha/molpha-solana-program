import { BN } from "@coral-xyz/anchor";
import * as crypto from "crypto";
import * as secp256k1 from "@noble/secp256k1";
import { Point } from "@noble/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, fixedBytes, hexToBytes } from "../utils";
import { fixtureSourceId, VerifyAttestationFixture } from "./fixtures";

const MESSAGE_PREFIX = Buffer.from(
  keccak_256(Buffer.from("MOLPHA_MESSAGE_V2")),
);
/**
 * Width of the selection window in milliseconds. `timestamp` is unix milliseconds;
 * selection reads only `floor(timestamp / SELECTION_WINDOW_MS)`, so sub-second
 * precision never changes who is selected. Mirrors `SELECTION_WINDOW_MS` in `molpha-verifier`.
 */
export const SELECTION_WINDOW_MS = 1000;
/** Node slots of a registry, and the width of a node bitmap: node slot `i` signs at bit `i`. */
export const NODE_SLOTS = 64;
const U64_MASK = (1n << 64n) - 1n;
const SELECTION_SEED_PREFIX = Buffer.from(
  keccak_256(Buffer.from("MOLPHA_SELECTION_V1")),
);
/** `keccak256("MOLPHA_SELECTION_DERIVE")` — EVM `NodeGroupBitmapLib.SELECTION_DOMAIN`. */
const SELECTION_DOMAIN = keccak_256(Buffer.from("MOLPHA_SELECTION_DERIVE"));
const DERIVE_GROUP_BITMAP_MAX_ROUNDS = 65_536;
const SECP256K1_ORDER_N = BigInt(
  "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
);
/** `Feed::MAX_VALUE_LEN` — upper bound on a `raw_value` preimage. */
export const MAX_RAW_VALUE_LEN = 256;

export type E2eSignerMaterial = {
  privKeys: bigint[];
  compressedPubkeys: Uint8Array[];
};

export type E2eAttestationFields = {
  value: Uint8Array;
  timestamp: number;
  /** Preimage of `value`; submitted as `raw_value` so the feed stores `FeedValueKind::Hash`. */
  rawValue?: Uint8Array;
};

/** Aggregate signature parts as raw bytes (`SchnorrSignature` on chain). */
export type SchnorrSignatureBytes = {
  /** The nodes that signed, bit `i` for node slot `i`. */
  nodeBitmap: bigint;
  /** The provider key that signed with them; 0 or left out when none did. */
  providerKeyId?: number;
  aggSigS?: Uint8Array;
  commitment?: Uint8Array;
};

/** Anchor `Attestation` instruction argument. */
export type AttestationArgs = {
  payload: {
    value: number[];
    sourceId: number[];
    registryVersion: number;
    signaturesRequired: number;
    timestamp: BN;
  };
  signature: {
    aggSigS: number[];
    commitment: number[];
    nodeBitmap: BN;
    providerKeyId: number;
  };
};

/** Anchor `CoalitionKey`: affine sum of the signers' secp256k1 keys, big-endian. */
export type CoalitionKeyArgs = { x: number[]; y: number[] };

/**
 * Anchor `SubmitAttestationArgs`. `coalitionKey` may be left out while building offline; `submit`
 * then sums it from the registry snapshot and the `ProviderKey`.
 */
export type SubmitAttestationArgs = {
  attestation: AttestationArgs;
  rawValue: Buffer | null;
  coalitionKey?: CoalitionKeyArgs;
};

export type SignedAttestation = {
  submitArgs: SubmitAttestationArgs;
  nodeBitmap: bigint;
  aggSigS: Uint8Array;
  commitment: Uint8Array;
};

/**
 * Build the Anchor `Attestation` arg. Omitted signature parts are zeroed for callers that only
 * need to construct or serialize a payload; on-chain verification rejects them.
 */
export function buildAttestation(
  fields: {
    value: Uint8Array;
    sourceId: Uint8Array;
    registryVersion: number;
    signaturesRequired: number;
    timestamp: number | BN;
  } & SchnorrSignatureBytes,
): AttestationArgs {
  if (fields.signaturesRequired < 0 || fields.signaturesRequired > 0xff) {
    throw new Error(
      `signatures required must fit in u8, got ${fields.signaturesRequired}`,
    );
  }
  return {
    payload: {
      value: Array.from(fixedBytes(fields.value, 32, "value")),
      sourceId: Array.from(fixedBytes(fields.sourceId, 32, "source id")),
      registryVersion: fields.registryVersion,
      signaturesRequired: fields.signaturesRequired,
      timestamp: new BN(fields.timestamp.toString()),
    },
    signature: {
      aggSigS: Array.from(
        fixedBytes(fields.aggSigS ?? new Uint8Array(32), 32, "agg sig s"),
      ),
      commitment: Array.from(
        fixedBytes(fields.commitment ?? new Uint8Array(20), 20, "commitment"),
      ),
      nodeBitmap: new BN(parseNodeBitmap(fields.nodeBitmap).toString()),
      providerKeyId: fields.providerKeyId ?? 0,
    },
  };
}

/**
 * A node bitmap from any form it is written in: a number, a decimal string (as this CLI prints
 * one), `0x` hex, or an Anchor BN.
 */
export function parseNodeBitmap(value: unknown, label = "node bitmap"): bigint {
  let bitmap: bigint;
  try {
    bitmap = BN.isBN(value)
      ? BigInt(value.toString())
      : BigInt(value as string | number | bigint);
  } catch (_error) {
    throw new Error(`Invalid ${label}: ${value}`);
  }
  if (bitmap < 0n || bitmap > U64_MASK)
    throw new Error(`${label} must fit in u64`);
  return bitmap;
}

/** Anchor `raw_value` arg (`null` when absent). */
export function rawValueArg(rawValue: Uint8Array | undefined): Buffer | null {
  if (!rawValue) {
    return null;
  }
  if (rawValue.length > MAX_RAW_VALUE_LEN) {
    throw new Error(
      `raw value must be <= ${MAX_RAW_VALUE_LEN} bytes, got ${rawValue.length}`,
    );
  }
  return Buffer.from(rawValue);
}

function modN(x: bigint): bigint {
  const r = x % SECP256K1_ORDER_N;
  return r >= 0n ? r : r + SECP256K1_ORDER_N;
}

function bigintFromBytesBE(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
}

function bytes32FromBigintBE(value: bigint): Uint8Array {
  let normalized = value;
  if (normalized < 0n) {
    normalized =
      ((normalized % SECP256K1_ORDER_N) + SECP256K1_ORDER_N) %
      SECP256K1_ORDER_N;
  }
  normalized %= SECP256K1_ORDER_N;
  return Uint8Array.from(
    Buffer.from(normalized.toString(16).padStart(64, "0"), "hex"),
  );
}

function keccakConcat(chunks: Uint8Array[]): Uint8Array {
  return keccak_256(Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))));
}

function u32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

function u64be(value: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function u256BeFromU64(counter: number): Uint8Array {
  const out = new Uint8Array(32);
  new DataView(out.buffer).setBigUint64(24, BigInt(counter), false);
  return out;
}

function selectionHashRound(seed: Uint8Array, counter: number): Uint8Array {
  return keccak_256(
    Buffer.concat([
      Buffer.from(seed),
      Buffer.from(SELECTION_DOMAIN),
      Buffer.from(u256BeFromU64(counter)),
    ]),
  );
}

/** The bitmap of node slots `0..count`. */
export function firstNodes(count: number): bigint {
  return (1n << BigInt(count)) - 1n;
}

function sampleWithoutReplacement(
  seed: Uint8Array,
  nodeCount: number,
  groupSize: number,
): bigint {
  const limit = BigInt(Math.floor(0xffffffff / nodeCount) * nodeCount);
  let bitmap = 0n;
  let selected = 0;
  let counter = 0;
  while (selected < groupSize) {
    if (counter >= DERIVE_GROUP_BITMAP_MAX_ROUNDS) {
      throw new Error("deriveGroupBitmap exceeded Keccak-256 round limit");
    }
    const digest = selectionHashRound(seed, counter);
    counter += 1;
    let word = bigintFromBytesBE(digest);
    for (let w = 0; w < 8 && selected < groupSize; w += 1) {
      const limb = Number(word >> 224n);
      word = (word << 32n) & ((1n << 256n) - 1n);
      if (BigInt(limb) < limit) {
        const pos = limb % nodeCount;
        const bit = 1n << BigInt(pos);
        if ((bitmap & bit) === 0n) {
          bitmap |= bit;
          selected += 1;
        }
      }
    }
  }
  return bitmap;
}

/** The node slots set in `bitmap`, in ascending order. */
export function bitmapBits(bitmap: bigint): number[] {
  const bits: number[] = [];
  for (let slot = 0; slot < NODE_SLOTS; slot += 1) {
    if ((bitmap >> BigInt(slot)) & 1n) bits.push(slot);
  }
  return bits;
}

/**
 * The committee size of a round: `signaturesRequired`, less one when a provider signed (it is the
 * last signer of the quorum). Selection, tickets and slashing draw by this number, and the two draws
 * are not nested. Mirrors `molpha_verifier::node_quorum`.
 */
export function nodeQuorum(
  signaturesRequired: number,
  providerKeyId: number,
): number {
  return providerKeyId === 0
    ? signaturesRequired
    : Math.max(signaturesRequired - 1, 0);
}

/** Port of `NodeGroupBitmapLib.derive` / `derive_group_bitmap` in the on-chain program. */
export function deriveGroupBitmap(
  seed: Uint8Array,
  nodeCount: number,
  groupSize: number,
): bigint {
  if (nodeCount <= 0) {
    throw new Error("nodeCount must be > 0");
  }
  if (nodeCount > NODE_SLOTS) {
    throw new Error(`nodeCount cannot exceed ${NODE_SLOTS}`);
  }
  if (groupSize > nodeCount) {
    throw new Error("groupSize cannot exceed nodeCount");
  }
  if (groupSize === 0) return 0n;
  if (groupSize === nodeCount) return firstNodes(nodeCount);
  return groupSize > nodeCount / 2
    ? firstNodes(nodeCount) ^
        sampleWithoutReplacement(seed, nodeCount, nodeCount - groupSize)
    : sampleWithoutReplacement(seed, nodeCount, groupSize);
}

/** `timestamp` is unix milliseconds; the seed reads its 1 s window index. */
export function deriveSelectionSeed(
  sourceId: Uint8Array,
  registryVersion: number,
  timestamp: number,
): Uint8Array {
  return keccak_256(
    Buffer.concat([
      SELECTION_SEED_PREFIX,
      Buffer.from(sourceId),
      Buffer.from(u32be(registryVersion)),
      Buffer.from(u64be(Math.floor(timestamp / SELECTION_WINDOW_MS))),
    ]),
  );
}

/** Mirrors `effective_selection_size` in `programs/molpha/src/utils/bitmap.rs`. */
export function effectiveSelectionSize(
  signaturesRequired: number,
  redundancyBuffer: number,
  nodeCount: number,
): number {
  return Math.min(nodeCount, signaturesRequired + redundancyBuffer);
}

/**
 * The selection bitmap for a round. `nodeCount` is the registry's slot count, holes included, and
 * `nodes` its table. When `nodes` is given and some slots are holes, the draw runs over the live
 * nodes with each drawn rank mapped to that node's slot, as the program does.
 */
export function deriveSignersBitmap(
  sourceId: Uint8Array,
  registryVersion: number,
  nodeCount: number,
  signaturesRequired: number,
  redundancyBuffer = 2,
  timestamp = 0,
  nodes?: RegistryNodeLike[],
): bigint {
  const live = nodes ? liveSlots({ nodeCount, nodes }) : undefined;
  const drawn = live ? live.length : nodeCount;
  const ranks = deriveGroupBitmap(
    deriveSelectionSeed(sourceId, registryVersion, timestamp),
    drawn,
    effectiveSelectionSize(signaturesRequired, redundancyBuffer, drawn),
  );
  if (!live || live.length === nodeCount) return ranks;
  return bitmapBits(ranks).reduce(
    (slots, rank) => slots | (1n << BigInt(live[rank])),
    0n,
  );
}

/**
 * The committee a signed round is held to: drawn by its node quorum, so for one node less than
 * `signaturesRequired` when a provider signed. Mirrors `molpha_verifier::attestation_selection`.
 */
export function attestationSelection(
  sourceId: Uint8Array,
  registryVersion: number,
  registry: {
    nodeCount: number;
    redundancyBuffer: number;
    nodes?: RegistryNodeLike[];
  },
  signaturesRequired: number,
  timestamp: number,
  providerKeyId: number,
): bigint {
  return deriveSignersBitmap(
    sourceId,
    registryVersion,
    Number(registry.nodeCount),
    nodeQuorum(signaturesRequired, providerKeyId),
    Number(registry.redundancyBuffer),
    timestamp,
    registry.nodes,
  );
}

export function generateE2eSignerMaterialFromSeed(
  seed: string,
  signerCount: number,
): E2eSignerMaterial {
  const privKeys: bigint[] = [];
  const compressedPubkeys: Uint8Array[] = [];

  for (let index = 0; index < signerCount; index += 1) {
    const skSeed = keccak_256(
      Buffer.concat([
        Buffer.from(seed),
        Buffer.from([signerCount]),
        Buffer.from([index]),
      ]),
    );
    const ecdh = crypto.createECDH("secp256k1");
    ecdh.setPrivateKey(Buffer.from(skSeed));
    const compressed = ecdh.getPublicKey(undefined, "compressed");
    privKeys.push(bigintFromBytesBE(skSeed));
    compressedPubkeys.push(Uint8Array.from(compressed));
  }

  return { privKeys, compressedPubkeys };
}

/** Mirrors `molpha_verifier::compute_message_hash`. */
export function computeMessageHash(params: {
  sourceId: Uint8Array;
  registryVersion: number;
  signaturesRequired: number;
  nodeBitmap: bigint;
  providerKeyId?: number;
  value: Uint8Array;
  timestamp: number;
}): Uint8Array {
  return keccakConcat([
    MESSAGE_PREFIX,
    params.value,
    params.sourceId,
    u32be(params.registryVersion),
    Uint8Array.from([params.signaturesRequired]),
    u64be(params.timestamp),
    u64be(params.nodeBitmap),
    u32be(params.providerKeyId ?? 0),
  ]);
}

function commitmentAddrFromPoint(point: Point): Uint8Array {
  const uncompressed = point.toRawBytes(false);
  const digest = keccak_256(uncompressed.subarray(1));
  return digest.subarray(12, 32);
}

/**
 * Aggregate-format Schnorr signature `(s, commitment)` over `messageHash`, for a key (or a sum of
 * keys) `coalitionPubkeyCompressed` whose secret is `coalitionPrivkey`.
 */
export function schnorrSignForVerifier(params: {
  coalitionPubkeyCompressed: Uint8Array;
  messageHash: Uint8Array;
  coalitionPrivkey: bigint;
  /** Test-vector hook. Production callers must leave this unset. */
  nonce?: Uint8Array;
}): { s: Uint8Array; commitment: Uint8Array } {
  const px = params.coalitionPubkeyCompressed.subarray(1, 33);
  const recoveryId = params.coalitionPubkeyCompressed[0] & 1;
  let k = params.nonce ? modN(bigintFromBytesBE(params.nonce)) : 0n;
  while (k === 0n) {
    k = modN(bigintFromBytesBE(secp256k1.utils.randomPrivateKey()));
  }
  const commitmentPoint = Point.BASE.multiply(k);
  const commitment = commitmentAddrFromPoint(commitmentPoint);
  const challengeHash = keccakConcat([
    px,
    Uint8Array.from([recoveryId]),
    params.messageHash,
    commitment,
  ]);
  const challenge = modN(bigintFromBytesBE(challengeHash));
  const s = modN(k + challenge * modN(params.coalitionPrivkey));
  return { s: bytes32FromBigintBE(s), commitment };
}

/** Sign a node round with test keys: `signerMaterial[i]` signs for node slot `i`. */
export function signE2eAttestation(
  registryVersion: number,
  signerMaterial: E2eSignerMaterial,
  signerCountOrBitmap: number | bigint,
  sourceId: Uint8Array,
  attestation: E2eAttestationFields,
  signaturesRequired?: number,
): SignedAttestation {
  const nodeBitmap =
    typeof signerCountOrBitmap === "number"
      ? firstNodes(signerCountOrBitmap)
      : signerCountOrBitmap;
  const signers = bitmapBits(nodeBitmap);
  const required = signaturesRequired ?? signers.length;
  const messageHash = computeMessageHash({
    sourceId,
    registryVersion,
    signaturesRequired: required,
    nodeBitmap,
    value: attestation.value,
    timestamp: attestation.timestamp,
  });

  let coalitionPoint = Point.ZERO;
  let coalitionSecretKey = 0n;
  for (const bit of signers) {
    if (bit >= signerMaterial.privKeys.length) {
      throw new Error(`Missing signer material for registry index ${bit}`);
    }
    coalitionSecretKey = modN(
      coalitionSecretKey + signerMaterial.privKeys[bit],
    );
    coalitionPoint = coalitionPoint.add(
      Point.fromHex(
        Buffer.from(signerMaterial.compressedPubkeys[bit]).toString("hex"),
      ),
    );
  }

  const coalitionCompressed = coalitionPoint.toRawBytes(true);
  const coalitionAffine = coalitionPoint.toAffine();
  const { s, commitment } = schnorrSignForVerifier({
    coalitionPubkeyCompressed: coalitionCompressed,
    messageHash,
    coalitionPrivkey: coalitionSecretKey,
  });

  return {
    submitArgs: {
      attestation: buildAttestation({
        value: attestation.value,
        sourceId,
        registryVersion,
        signaturesRequired: required,
        timestamp: attestation.timestamp,
        nodeBitmap,
        aggSigS: s,
        commitment,
      }),
      rawValue: rawValueArg(attestation.rawValue),
      coalitionKey: {
        x: Array.from(secp256k1.etc.numberToBytesBE(coalitionAffine.x)),
        y: Array.from(secp256k1.etc.numberToBytesBE(coalitionAffine.y)),
      },
    },
    nodeBitmap,
    aggSigS: s,
    commitment,
  };
}

export function buildSubmitArgsFromFixture(
  fixture: VerifyAttestationFixture,
): SubmitAttestationArgs {
  const nodeBitmap = parseNodeBitmap(fixture.schnorrSignature.nodeBitmap);
  return {
    attestation: buildAttestation({
      value: hexToBytes(fixture.dataUpdate.value, 32, "value"),
      sourceId: hexToBytes(fixtureSourceId(fixture), 32, "source id"),
      registryVersion: fixture.dataUpdate.registryVersion,
      signaturesRequired:
        fixture.dataUpdate.signaturesRequired ?? bitmapBits(nodeBitmap).length,
      timestamp: fixture.dataUpdate.timestamp,
      nodeBitmap,
      providerKeyId: fixture.schnorrSignature.providerKeyId,
      aggSigS: hexToBytes(fixture.schnorrSignature.signature, 32, "signature"),
      commitment: hexToBytes(
        fixture.schnorrSignature.commitment.toLowerCase(),
        20,
        "commitment",
      ),
    }),
    rawValue: null,
  };
}

/** One registry record: a member id and the key that version verifies it with. */
export type RegistryNodeLike = {
  memberId: number;
  x: number[] | Uint8Array;
  y: number[] | Uint8Array;
};

/**
 * A decoded `Registry` snapshot: `nodeCount` slots, node slot `i` signing at bit `i`. The count
 * includes the holes: a removed node leaves an all-zero record, and the others keep their slots.
 */
export type RegistryLike = {
  nodeCount: number;
  nodes: RegistryNodeLike[];
};

/** A hole: the slot of a removed node. */
export function isVacant(node: RegistryNodeLike): boolean {
  return Array.from(node.x).every((byte) => byte === 0);
}

/** The slots that hold a live node, in ascending order. */
export function liveSlots(registry: RegistryLike): number[] {
  const slots: number[] = [];
  for (let slot = 0; slot < Number(registry.nodeCount); slot += 1) {
    if (!isVacant(registry.nodes[slot])) slots.push(slot);
  }
  return slots;
}

/** The slot of the node with member id `memberId`, or -1 when this version does not hold it. */
export function registrySlotOf(
  registry: RegistryLike,
  memberId: number,
): number {
  return (
    liveSlots(registry).find(
      (slot) => Number(registry.nodes[slot].memberId) === memberId,
    ) ?? -1
  );
}

/**
 * The slot a node registering now would take: the lowest hole, else the slot after the last while
 * there are fewer than `NODE_SLOTS`. -1 when all are taken.
 */
export function nextRegistrySlot(registry: RegistryLike): number {
  const count = Number(registry.nodeCount);
  for (let slot = 0; slot < count; slot += 1) {
    if (isVacant(registry.nodes[slot])) return slot;
  }
  return count < NODE_SLOTS ? count : -1;
}

/** The live node at `slot`. A hole or a slot past the table is an error. */
export function registryNode(
  registry: RegistryLike,
  slot: number,
): RegistryNodeLike {
  if (slot < 0 || slot >= Number(registry.nodeCount)) {
    throw new Error(`registry slot ${slot} is outside node_count`);
  }
  const node = registry.nodes[slot];
  if (isVacant(node)) {
    throw new Error(`registry slot ${slot} is a hole`);
  }
  return node;
}

export function describeSignedPayload(signed: SignedAttestation) {
  return {
    submitArgs: signed.submitArgs,
    nodeBitmapHex: `0x${signed.nodeBitmap.toString(16).padStart(16, "0")}`,
    aggSigSHex: bytesToHex(signed.aggSigS),
    commitmentAddrHex: bytesToHex(signed.commitment),
  };
}
