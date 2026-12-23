import { PublicKey } from "@solana/web3.js";
import { CliContext } from "./client";
import { findMemberPda, findRegistryStatePda } from "./pdas";
import { parseInteger, parsePublicKey } from "./utils";

/** `Member.slot` of a node no registry version has held yet, and of every provider. */
export const NO_SLOT = 255;

/** A registry member as Anchor decodes it: a node, a provider or the Molpha signer. */
export type MemberAccount = { address: PublicKey; id: number; member: any };

/** An Anchor enum value (`{ molphaSigner: {} }`) as its variant name. */
export function variantName(value: unknown): string {
  if (value && typeof value === "object") {
    const keys = Object.keys(value as object);
    if (keys.length === 1) return keys[0];
  }
  return String(value);
}

export function isNodeMember(member: any): boolean {
  return variantName(member.kind) === "node";
}

export async function loadMember(
  ctx: CliContext,
  id: number,
): Promise<MemberAccount> {
  const [address] = findMemberPda(ctx.programId, id);
  const member = await (ctx.program.account as any).member.fetchNullable(
    address,
  );
  if (!member) throw new Error(`Member ${id} not found`);
  return { address, id, member };
}

/** Every member registered so far, by id. Ids are dense: a member account is never closed. */
export async function loadMembers(ctx: CliContext): Promise<MemberAccount[]> {
  const state = await (ctx.program.account as any).registryState.fetch(
    findRegistryStatePda(ctx.programId)[0],
  );
  const addresses = Array.from(
    { length: Number(state.nextMemberId) },
    (_, id) => findMemberPda(ctx.programId, id)[0],
  );
  const members: MemberAccount[] = [];
  // `getMultipleAccounts` takes at most 100 addresses.
  for (let start = 0; start < addresses.length; start += 100) {
    const batch = await (ctx.program.account as any).member.fetchMultiple(
      addresses.slice(start, start + 100),
    );
    batch.forEach((member: any, i: number) => {
      const id = start + i;
      if (member) members.push({ address: addresses[id], id, member });
    });
  }
  return members;
}

/**
 * The node among `members` that `owner` runs. An owner may run several nodes, past ones included:
 * the one that has not left is meant, and anything still ambiguous needs an id.
 */
export function nodeOfOwner(
  members: MemberAccount[],
  owner: PublicKey,
): MemberAccount {
  const owned = members.filter(
    ({ member }) => isNodeMember(member) && owner.equals(member.authority),
  );
  if (owned.length === 0)
    throw new Error(`No node is registered to ${owner.toBase58()}`);
  if (owned.length === 1) return owned[0];
  const present = owned.filter(({ member }) =>
    ["active", "frozen", "pending"].includes(variantName(member.status)),
  );
  if (present.length === 1) return present[0];
  throw new Error(
    `${owner.toBase58()} has nodes ${owned.map(({ id }) => id).join(", ")}: name one with --id`,
  );
}

/** The node an `--id`, or else an owner (`--node-owner`, by default `signer`), names. */
export async function resolveNode(
  ctx: CliContext,
  options: { id?: string; nodeOwner?: string },
  signer: PublicKey = ctx.wallet.publicKey,
): Promise<MemberAccount> {
  if (options.id !== undefined) {
    const loaded = await loadMember(ctx, parseInteger(options.id, "id"));
    if (!isNodeMember(loaded.member))
      throw new Error(
        `Member ${loaded.id} is a ${variantName(loaded.member.kind)}, not a node`,
      );
    return loaded;
  }
  const owner = options.nodeOwner
    ? parsePublicKey(options.nodeOwner, "node owner")
    : signer;
  return nodeOfOwner(await loadMembers(ctx), owner);
}
