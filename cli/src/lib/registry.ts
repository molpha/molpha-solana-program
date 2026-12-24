import { Program } from "@coral-xyz/anchor";
import { PublicKey } from "@solana/web3.js";
import { findRegistryStatePda } from "./pdas";
import { RegistryLike, RegistryNodeLike } from "./signing/attestation";

/** The node slots in use of a decoded registry account, holes included. */
export function registryNodes(registry: any): RegistryNodeLike[] {
  return registry.nodes
    .slice(0, Number(registry.nodeCount))
    .map((node: any) => ({
      memberId: Buffer.from(node.memberId).readUInt32LE(0),
      x: Uint8Array.from(node.x),
      y: Uint8Array.from(node.y),
    }));
}

/** A registry snapshot: its header fields, and the node slots in use. */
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
  let registry: any;
  try {
    registry = program.coder.accounts.decode("registry", info.data);
  } catch (_error) {
    return null;
  }
  return {
    ...registry,
    nodeCount: Number(registry.nodeCount),
    nodes: registryNodes(registry),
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
