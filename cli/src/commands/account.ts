import { Command } from "commander";
import { accountJson, fetchAccountOrNull } from "../lib/accounts";
import { getCliContext } from "../lib/client";
import { fetchRegistry } from "../lib/registry";
import {
  findDelegatePda,
  findEpochPda,
  findFeedPda,
  findGatewayPda,
  findMemberPda,
  findPlanPda,
  findProtocolConfigPda,
  findProviderKeyPda,
  findPunishmentCasePda,
  findRegistryPda,
  findRegistryStatePda,
  findKeyXClaimPda,
  findSubscriptionPda,
  findTicketMarkerPda,
} from "../lib/pdas";
import {
  hexToBytes,
  parseInteger,
  parsePublicKey,
  requireValue,
  writeJson,
} from "../lib/utils";

async function printNamedAccount(
  command: Command,
  accountName: string,
  address: Parameters<typeof parsePublicKey>[0],
) {
  const ctx = await getCliContext(command);
  const pubkey = parsePublicKey(address);
  const account = await fetchAccountOrNull(ctx.program, accountName, pubkey);
  if (!account) {
    throw new Error(`${accountName} not found at ${pubkey.toBase58()}`);
  }
  writeJson(accountJson(pubkey, account));
}

export function registerAccountCommands(program: Command): void {
  const account = program
    .command("account")
    .description("Read Molpha accounts");

  account
    .command("protocol-config")
    .description("Fetch protocol config")
    .option("--address <pubkey>", "override PDA")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ?? findProtocolConfigPda(ctx.programId)[0].toBase58();
      await printNamedAccount(command, "protocolConfig", address);
    });

  account
    .command("registry")
    .description("Fetch the current-version registry pointer")
    .option("--address <pubkey>", "override PDA")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ?? findRegistryStatePda(ctx.programId)[0].toBase58();
      await printNamedAccount(command, "registryState", address);
    });

  account
    .command("registry-version")
    .description("Fetch an immutable registry snapshot")
    .option("--address <pubkey>", "registry account address")
    .option("--version <number>", "registry version")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findRegistryPda(
          ctx.programId,
          parseInteger(
            requireValue(options.version, "Missing --version"),
            "version",
          ),
        )[0].toBase58();
      // The IDL describes a registry's header; its nodes are the rest of the account.
      const pubkey = parsePublicKey(address);
      const registry = await fetchRegistry(ctx.program, pubkey);
      if (!registry)
        throw new Error(`registry not found at ${pubkey.toBase58()}`);
      const { nodes, ...header } = registry;
      // Node slot i signs at bit i.
      writeJson({
        ...(accountJson(pubkey, header) as object),
        nodes: nodes.map(({ memberId, x, y }, bit) => ({
          bit,
          memberId,
          x: `0x${Buffer.from(Uint8Array.from(x)).toString("hex")}`,
          y: `0x${Buffer.from(Uint8Array.from(y)).toString("hex")}`,
        })),
      });
    });

  account
    .command("member")
    .description(
      "Fetch a registry member (a node, a provider or the Molpha signer) by id or address",
    )
    .option("--address <pubkey>", "member account address")
    .option("--id <number>", "member id; the Molpha signer is 0")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findMemberPda(
          ctx.programId,
          parseInteger(requireValue(options.id, "Missing --id"), "id"),
        )[0].toBase58();
      await printNamedAccount(command, "member", address);
    });

  account
    .command("provider-key")
    .description("Fetch a provider key by its id, as an attestation names it")
    .option("--address <pubkey>", "provider key account address")
    .option("--key-id <number>", "provider key id; ids start at 1")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findProviderKeyPda(
          ctx.programId,
          parseInteger(
            requireValue(options.keyId, "Missing --key-id"),
            "key id",
          ),
        )[0].toBase58();
      await printNamedAccount(command, "providerKey", address);
    });

  account
    .command("plan")
    .description("Fetch plan account")
    .option("--address <pubkey>", "plan address")
    .option("--plan-id <number>", "plan id")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findPlanPda(
          ctx.programId,
          parseInteger(
            requireValue(options.planId, "Missing --plan-id"),
            "plan id",
          ),
        )[0].toBase58();
      await printNamedAccount(command, "plan", address);
    });

  account
    .command("subscription")
    .description("Fetch subscription account")
    .option("--address <pubkey>", "subscription address")
    .option("--owner <pubkey>", "subscription owner")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const owner = options.owner
        ? parsePublicKey(options.owner, "owner")
        : ctx.wallet.publicKey;
      const address =
        options.address ??
        findSubscriptionPda(ctx.programId, owner)[0].toBase58();
      await printNamedAccount(command, "subscription", address);
    });

  account
    .command("feed")
    .description("Fetch feed account")
    .option("--address <pubkey>", "feed address")
    .option("--source-id <hex>", "32-byte source identifier")
    .option(
      "--signatures-required <number>",
      "quorum used when the feed was created",
    )
    .option("--submitter <pubkey>", "feed submitter (defaults to wallet)")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address = options.address
        ? options.address
        : findFeedPda(
            ctx.programId,
            hexToBytes(
              requireValue(options.sourceId, "Missing --source-id"),
              32,
              "source id",
            ),
            parseInteger(
              requireValue(
                options.signaturesRequired,
                "Missing --signatures-required",
              ),
              "signatures required",
            ),
            options.submitter
              ? parsePublicKey(options.submitter, "submitter")
              : ctx.wallet.publicKey,
          )[0].toBase58();
      await printNamedAccount(command, "feed", address);
    });

  account
    .command("delegate")
    .description("Fetch delegate account")
    .option("--address <pubkey>", "delegate account address")
    .option("--owner <pubkey>", "subscription owner")
    .option("--delegate <pubkey>", "delegate pubkey")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findDelegatePda(
          ctx.programId,
          parsePublicKey(
            requireValue(options.owner, "Missing --owner"),
            "owner",
          ),
          parsePublicKey(
            requireValue(options.delegate, "Missing --delegate"),
            "delegate",
          ),
        )[0].toBase58();
      await printNamedAccount(command, "delegate", address);
    });

  account
    .command("gateway")
    .description("Fetch gateway account")
    .option("--address <pubkey>", "gateway address")
    .option("--authority <pubkey>", "gateway authority")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findGatewayPda(
          ctx.programId,
          parsePublicKey(
            requireValue(options.authority, "Missing --authority"),
            "authority",
          ),
        )[0].toBase58();
      await printNamedAccount(command, "gateway", address);
    });

  account
    .command("epoch")
    .description("Fetch an epoch state by index or address")
    .option("--address <pubkey>", "epoch state address")
    .option("--epoch <number>", "epoch index")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findEpochPda(
          ctx.programId,
          parseInteger(requireValue(options.epoch, "Missing --epoch"), "epoch"),
        )[0].toBase58();
      await printNamedAccount(command, "epochState", address);
    });

  account
    .command("ticket-marker")
    .description("Fetch a ticket marker by address or ticket id")
    .option("--address <pubkey>", "ticket marker address")
    .option("--ticket-id <hex>", "32-byte ticket id")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findTicketMarkerPda(
          ctx.programId,
          hexToBytes(
            requireValue(options.ticketId, "Missing --ticket-id"),
            32,
            "ticket id",
          ),
        )[0].toBase58();
      await printNamedAccount(command, "ticketMarker", address);
    });

  account
    .command("key-claim")
    .description("Fetch the claim on a secp256k1 key's x coordinate")
    .option("--address <pubkey>", "claim address")
    .option(
      "--secp-pubkey <hex>",
      "33-byte compressed secp256k1 pubkey (or the 32-byte x)",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const key = requireValue(options.secpPubkey, "Missing --secp-pubkey");
      const address =
        options.address ??
        findKeyXClaimPda(
          ctx.programId,
          hexToBytes(key, key.replace(/^0x/, "").length / 2, "secp pubkey"),
        )[0].toBase58();
      await printNamedAccount(command, "keyXClaim", address);
    });

  account
    .command("punishment-case")
    .description("Fetch a punishment case by evidence hash or address")
    .option("--address <pubkey>", "punishment case address")
    .option("--evidence-hash <hex>", "32-byte evidence hash")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address =
        options.address ??
        findPunishmentCasePda(
          ctx.programId,
          hexToBytes(
            requireValue(options.evidenceHash, "Missing --evidence-hash"),
            32,
            "evidence hash",
          ),
        )[0].toBase58();
      await printNamedAccount(command, "punishmentCase", address);
    });
}
