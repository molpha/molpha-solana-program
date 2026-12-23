import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  getAssociatedTokenAddressSync,
  TOKEN_PROGRAM_ID,
} from "@solana/spl-token";
import { SystemProgram } from "@solana/web3.js";
import { Command } from "commander";
import { fetchAccountOrNull } from "../lib/accounts";
import { getCliContext } from "../lib/client";
import { resolveNode, variantName } from "../lib/members";
import { findProtocolConfigPda, findTreasuryAta } from "../lib/pdas";
import { writeJson } from "../lib/utils";

export function registerRewardsCommands(program: Command): void {
  const rewards = program
    .command("rewards")
    .description("Inspect and claim epoch rewards");

  rewards
    .command("balance")
    .description("Show claimable rewards of a node")
    .option("--id <number>", "member id of the node")
    .option("--owner <pubkey>", "node owner; defaults to wallet")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const { address, id, member } = await resolveNode(ctx, {
        id: options.id,
        nodeOwner: options.owner,
      });
      writeJson({
        id,
        owner: member.authority.toBase58(),
        node: address.toBase58(),
        status: variantName(member.status),
        claimableRewards: member.claimableRewards.toString(),
      });
    });

  rewards
    .command("claim-node")
    .description("Claim epoch rewards credited to the signer's node")
    .option(
      "--id <number>",
      "member id of the node; needed when the signer has several",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const [protocolConfigPda] = findProtocolConfigPda(ctx.programId);
      const protocolConfig = await fetchAccountOrNull<any>(
        ctx.program,
        "protocolConfig",
        protocolConfigPda,
      );
      if (!protocolConfig)
        throw new Error("Protocol config is not initialized");
      const { address: node, id } = await resolveNode(ctx, { id: options.id });
      const destination = getAssociatedTokenAddressSync(
        protocolConfig.usdcMint,
        ctx.wallet.publicKey,
      );
      const signature = await (ctx.program.methods as any)
        .claimNodeRewards()
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          protocolConfig: protocolConfigPda,
          member: node,
          treasury: findTreasuryAta(ctx.programId, protocolConfig.usdcMint),
          destination,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
      writeJson({
        signature,
        id,
        node: node.toBase58(),
        destination: destination.toBase58(),
      });
    });
}
