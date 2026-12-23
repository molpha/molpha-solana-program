import { etc, Point } from "@noble/secp256k1";
import { bytesField, offenceSigners } from "./slash";
import {
  bitmapBits,
  CoalitionKeyArgs,
  RegistryLike,
  registryNode,
} from "./signing/attestation";

/** A signing key as an account stores it: affine, big-endian. */
export type KeyXy = { x: number[] | Uint8Array; y: number[] | Uint8Array };

export function coalitionKeyFromPoint(point: Point): CoalitionKeyArgs {
  if (point.is0())
    throw new Error("coalition key sum is the point at infinity");
  const { x, y } = point.toAffine();
  return {
    x: Array.from(etc.numberToBytesBE(x)),
    y: Array.from(etc.numberToBytesBE(y)),
  };
}

/** Parse a user-supplied `{ x, y }` (hex strings or byte arrays). */
export function parseCoalitionKey(
  value: unknown,
  label = "coalition key",
): CoalitionKeyArgs {
  const key = value as { x?: unknown; y?: unknown } | undefined;
  if (!key || key.x === undefined || key.y === undefined) {
    throw new Error(`${label} must be { x, y }`);
  }
  return {
    x: Array.from(bytesField(key.x, `${label}.x`, 32)),
    y: Array.from(bytesField(key.y, `${label}.y`, 32)),
  };
}

/**
 * Coalition key of a round: the sum of its nodes' keys in the registry snapshot, and of the provider
 * key when one signed.
 *
 * Every verifying instruction takes it as an untrusted input and checks it against its own sum,
 * so it only has to be the plain point sum (any order, any library).
 */
export function coalitionKeyForSigners(
  registry: RegistryLike,
  nodeBitmap: bigint,
  providerKey?: KeyXy | null,
): CoalitionKeyArgs {
  const keys: KeyXy[] = bitmapBits(nodeBitmap).map((slot) =>
    registryNode(registry, slot),
  );
  if (providerKey) keys.push(providerKey);
  if (keys.length === 0) throw new Error("no signers");
  let sum = Point.ZERO;
  for (const key of keys) {
    sum = sum.add(
      Point.fromAffine({
        x: etc.bytesToNumberBE(Uint8Array.from(key.x)),
        y: etc.bytesToNumberBE(Uint8Array.from(key.y)),
      }),
    );
  }
  return coalitionKeyFromPoint(sum);
}

/**
 * `offence` with every coalition key it needs, summed from the evidence registry and
 * `providerKeys` (by key id) for the ones it does not carry.
 *
 * Keys are verification inputs, not evidence: they do not enter the evidence hash.
 */
export function withOffenceCoalitionKeys(
  registry: RegistryLike,
  offence: Record<string, unknown>,
  providerKeys: Map<number, KeyXy> = new Map(),
): Record<string, unknown> {
  const needed = offenceSigners(offence);
  if (needed.length === 0) return offence;
  const [variantName, body] = Object.entries(offence)[0] as [
    string,
    Record<string, unknown>,
  ];
  const filled: Record<string, unknown> = { ...body };
  for (const [field, { nodeBitmap, providerKeyId }] of needed) {
    const snake = field.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
    const supplied = filled[field] ?? filled[snake];
    delete filled[snake];
    if (supplied !== undefined) {
      filled[field] = parseCoalitionKey(supplied, field);
      continue;
    }
    const providerKey = providerKeys.get(providerKeyId);
    if (providerKeyId !== 0 && !providerKey)
      throw new Error(`provider key ${providerKeyId} is unknown`);
    filled[field] = coalitionKeyForSigners(registry, nodeBitmap, providerKey);
  }
  return { [variantName]: filled };
}
