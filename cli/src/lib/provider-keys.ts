import { PublicKey } from "@solana/web3.js";
import { CliContext } from "./client";
import { findProviderKeyPda } from "./pdas";

/** A `ProviderKey` as Anchor decodes it, with its address. */
export type ProviderKeyAccount = {
  address: PublicKey;
  keyId: number;
  key: any;
};

/** The provider keys with these ids; an id without an account is an error. */
export async function loadProviderKeys(
  ctx: CliContext,
  keyIds: number[],
): Promise<ProviderKeyAccount[]> {
  if (keyIds.length === 0) return [];
  const addresses = keyIds.map(
    (id) => findProviderKeyPda(ctx.programId, id)[0],
  );
  const keys = await (ctx.program.account as any).providerKey.fetchMultiple(
    addresses,
  );
  return keyIds.map((keyId, i) => {
    if (!keys[i]) throw new Error(`Provider key ${keyId} not found`);
    return { address: addresses[i], keyId, key: keys[i] };
  });
}

/** The provider key an attestation names, or null for the id 0, which names none. */
export async function loadNamedProviderKey(
  ctx: CliContext,
  keyId: number,
): Promise<ProviderKeyAccount | null> {
  return keyId === 0 ? null : (await loadProviderKeys(ctx, [keyId]))[0];
}

/** Ids of a member's active keys. */
export function activeKeyIds(member: any): number[] {
  return Array.from(member.providerKeyIds as ArrayLike<number>, Number).filter(
    (id) => id !== 0,
  );
}
