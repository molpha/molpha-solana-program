import { SystemProgram } from "@solana/web3.js";
import { CliContext } from "./client";
import {
  findMemberPda,
  findProtocolConfigPda,
  findProviderKeyPda,
  findRegistryPda,
  findRegistryStatePda,
} from "./pdas";

/**
 * `activate_member` for member `id`, given the registry state it is sent against, and what the
 * member gets from it. The member may be registered by an earlier instruction of the same
 * transaction, so `isNode` comes from the caller. It publishes registry version `N + 1` for a node,
 * and takes the next provider key id for a provider or the Molpha signer.
 */
export function buildActivateMember(
  ctx: CliContext,
  { id, isNode, state }: { id: number; isNode: boolean; state: any },
) {
  const currentVersion = Number(state.currentVersion);
  const [newRegistry] = findRegistryPda(ctx.programId, currentVersion + 1);
  const providerKeyId = Number(state.nextProviderKeyId);
  const [providerKey] = findProviderKeyPda(ctx.programId, providerKeyId);
  const builder = (ctx.program.methods as any)
    .activateMember()
    .accountsPartial({
      caller: ctx.wallet.publicKey,
      protocolConfig: findProtocolConfigPda(ctx.programId)[0],
      registryState: findRegistryStatePda(ctx.programId)[0],
      currentRegistry: isNode
        ? findRegistryPda(ctx.programId, currentVersion)[0]
        : null,
      newRegistry: isNode ? newRegistry : null,
      providerKey: isNode ? null : providerKey,
      member: findMemberPda(ctx.programId, id)[0],
      systemProgram: SystemProgram.programId,
    });
  const result = isNode
    ? {
        registryVersion: currentVersion + 1,
        registry: newRegistry.toBase58(),
      }
    : { providerKeyId, providerKey: providerKey.toBase58() };
  return { builder, result };
}
