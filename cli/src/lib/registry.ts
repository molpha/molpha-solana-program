import { Program } from "@coral-xyz/anchor";
import { PublicKey } from "@solana/web3.js";
import { findRegistryStatePda } from "./pdas";
import { RegistryLike, RegistryNodeLike } from "./signing/attestation";

/** Bytes before a registry's node table: the Anchor discriminator and the header. */
export const REGISTRY_HEADER_LEN = 64;
/** One node record: member id (u32, little-endian), then the signing key's `x` and `y`. */
export const REGISTRY_NODE_LEN = 68;

/** Size of a registry account with `nodes` node slots. Mirrors `Registry::space`. */
export function registrySpace(nodes: number): number {
  return REGISTRY_HEADER_LEN + nodes * REGISTRY_NODE_LEN;
}

/**
 * The node table of a registry account, read from its raw data: a fixed header, then exactly
 * `nodeCount` records. The IDL describes the header only, so the table is decoded here.
 */
export function decodeRegistryNodes(
  data: Uint8Array,
  nodeCount: number,
): RegistryNodeLike[] {
  if (data.length !== registrySpace(nodeCount)) {
    throw new Error(
      `registry account is ${data.length} bytes, not the ${registrySpace(nodeCount)} of ${nodeCount} node slots`,
    );
  }
  return Array.from({ length: nodeCount }, (_, slot) => {
    const start = REGISTRY_HEADER_LEN + slot * REGISTRY_NODE_LEN;
    const record = Buffer.from(data.subarray(start, start + REGISTRY_NODE_LEN));
    return {
      memberId: record.readUInt32LE(0),
      x: Uint8Array.from(record.subarray(4, 36)),
      y: Uint8Array.from(record.subarray(36, 68)),
    };
  });
}

/** A registry snapshot: its decoded header fields, and its node table. */
export type RegistryAccount = RegistryLike & {
  version: number;
  redundancyBuffer: number;
  [field: string]: unknown;
};

/** Fetch a registry snapshot with its nodes, or `null` if the account is not a registry. */
export async function fetchRegistry(
  program: Program,
  address: PublicKey,
): Promise<RegistryAccount | null> {
  const info = await program.provider.connection.getAccountInfo(address);
  if (!info) return null;
  let header: any;
  try {
    header = program.coder.accounts.decode("registry", info.data);
  } catch (_error) {
    return null;
  }
  const nodeCount = Number(header.nodeCount);
  return {
    ...header,
    nodeCount,
    nodes: decodeRegistryNodes(info.data, nodeCount),
  };
}

/** The admission delay in force at `nowSeconds`, from `RegistryState.admissionDelay`. */
export function admissionDelayAt(
  delay: {
    delaySeconds: number;
    nextDelaySeconds: number;
    nextEffectiveAt: { toString(): string };
  },
  nowSeconds: number,
): number {
  const effectiveAt = Number(delay.nextEffectiveAt.toString());
  return effectiveAt !== 0 && nowSeconds >= effectiveAt
    ? Number(delay.nextDelaySeconds)
    : Number(delay.delaySeconds);
}

/** The admission delay a registration sent now waits out; 0 when it is admitted at once. */
export function currentAdmissionDelay(state: any): number {
  return admissionDelayAt(state.admissionDelay, Math.floor(Date.now() / 1000));
}

/** The live registry version, read again after a transaction that may or may not publish one. */
export async function currentRegistryVersion(
  program: Program,
): Promise<number> {
  const state = await (program.account as any).registryState.fetch(
    findRegistryStatePda(program.programId)[0],
    "confirmed",
  );
  return Number(state.currentVersion);
}
