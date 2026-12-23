import { TOKEN_PROGRAM_ID } from "@solana/spl-token";
import {
  ComputeBudgetProgram,
  PublicKey,
  SystemProgram,
} from "@solana/web3.js";
import { randomBytes } from "crypto";
import { Command } from "commander";
import fs from "fs";
import { fetchAccountOrNull } from "../lib/accounts";
import { CliContext, getCliContext } from "../lib/client";
import {
  findKeyXClaimPda,
  findMemberPda,
  findProtocolConfigPda,
  findProviderKeyPda,
  findRegistryStatePda,
} from "../lib/pdas";
import {
  MemberAccount,
  isNodeMember,
  loadMember,
  loadMembers,
  variantName,
} from "../lib/members";
import {
  activeKeyIds,
  loadProviderKeys,
  ProviderKeyAccount,
} from "../lib/provider-keys";
import { currentAdmissionDelay } from "../lib/registry";
import {
  buildKeyRotationArgs,
  deriveKeyRotationDigest,
} from "../lib/signing/key-rotation";
import { deriveNodeId } from "../lib/ids";
import {
  secp256k1PublicKeyCompressed,
  signNodePop,
} from "../lib/signing/node-pop";
import {
  hexToBytes,
  loadKeypair,
  parseInteger,
  parsePublicKey,
  writeJson,
} from "../lib/utils";

/** A provider's libp2p identity: 32 bytes as hex, or an ed25519 public key in base58. */
function parseP2pKey(value: string): Uint8Array {
  const clean = value.startsWith("0x") ? value.slice(2) : value;
  if (/^[0-9a-fA-F]{64}$/.test(clean)) return hexToBytes(clean, 32, "p2p key");
  return parsePublicKey(value, "p2p key").toBytes();
}

/**
 * The `register_node` argument for a provider or the Molpha signer. Anchor camel-cases the IDL field `p2p_key` to `p2PKey`
 * (a digit starts a new word); any other spelling serialises as 32 zero bytes, which the program
 * refuses as `InvalidP2pKey`. The proof of possession is the node one, over the node id of the
 * provider authority, the key and the salt (`signNodePop`).
 */
export function registerProviderArgs(a: {
  registrationSalt: Uint8Array;
  p2pKey: Uint8Array;
  secpPubkey: Uint8Array;
  popSigR: Uint8Array;
  popSigS: Uint8Array;
  molphaSigner?: boolean;
}) {
  const identity = { p2PKey: Array.from(a.p2pKey) };
  return {
    registrationSalt: Array.from(a.registrationSalt),
    endpoint: a.molphaSigner
      ? { molphaSigner: identity }
      : { provider: identity },
    secp256K1PubkeyCompressed: Array.from(a.secpPubkey),
    popSigR: Array.from(a.popSigR),
    popSigS: Array.from(a.popSigS),
  };
}

function formatKey({ address, keyId, key }: ProviderKeyAccount) {
  return {
    keyId,
    address: address.toBase58(),
    x: Buffer.from(key.x).toString("hex"),
    y: Buffer.from(key.y).toString("hex"),
    activeFrom: key.activeFrom.toString(),
    revokedAt: key.revokedAt.isZero() ? null : key.revokedAt.toString(),
  };
}

function formatProvider(
  { address, id, member }: MemberAccount,
  keys: ProviderKeyAccount[],
) {
  return {
    address: address.toBase58(),
    id,
    kind: variantName(member.kind),
    authority: member.authority.toBase58(),
    status: variantName(member.status),
    // The keys it can sign with now; none before it is admitted or after it has left.
    keys: keys.map(formatKey),
    // Anchor camel-cases the IDL field `p2p_key` to `p2PKey` (a digit starts a new word).
    p2pKey: Buffer.from(member.p2PKey).toString("hex"),
  };
}

/** The provider or Molpha signer with member id `id`. */
async function loadProvider(
  ctx: CliContext,
  id: number,
): Promise<MemberAccount> {
  const loaded = await loadMember(ctx, id);
  if (isNodeMember(loaded.member))
    throw new Error(`Member ${id} is a node, not a provider`);
  return loaded;
}

async function loadRegistryState(ctx: CliContext) {
  const [address] = findRegistryStatePda(ctx.programId);
  const state = await fetchAccountOrNull<any>(
    ctx.program,
    "registryState",
    address,
  );
  if (!state) throw new Error("Registry state is not initialized");
  return { address, state };
}

export function registerProviderCommands(program: Command): void {
  const provider = program
    .command("provider")
    .description(
      "Provider signers: register (with the protocol authority, through register_node), eject, add and revoke keys. An attestation names a provider key by its id; at most one signs per attestation, and it counts toward the quorum like a node.",
    );

  provider
    .command("pop")
    .description(
      "Sign the proof of possession provider register needs: the node PoP over the node id of the provider authority, the key and a registration salt. Reads the secp256k1 private key from a file; never prints it.",
    )
    .requiredOption(
      "--secp-privkey-file <path>",
      "file holding the 32-byte secp256k1 private key as hex",
    )
    .option(
      "--authority <pubkey>",
      "the provider authority that will register it; defaults to the wallet",
    )
    .option(
      "--registration-salt <hex>",
      "32-byte registration salt; a random one when omitted",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const authority = options.authority
        ? parsePublicKey(options.authority, "authority")
        : ctx.wallet.publicKey;
      const secret = hexToBytes(
        fs.readFileSync(options.secpPrivkeyFile, "utf8").trim(),
        32,
        "secp256k1 private key",
      );
      const registrationSalt = options.registrationSalt
        ? hexToBytes(options.registrationSalt, 32, "registration salt")
        : Uint8Array.from(randomBytes(32));
      const secpPubkey = secp256k1PublicKeyCompressed(secret);
      const pop = signNodePop({
        programId: ctx.programId,
        nodeId: deriveNodeId(authority, secpPubkey, registrationSalt),
        secp256k1PrivateKey: secret,
      });
      writeJson({
        authority: authority.toBase58(),
        registrationSalt: `0x${Buffer.from(registrationSalt).toString("hex")}`,
        secpPubkey: `0x${Buffer.from(pop.secp256k1PubkeyCompressed).toString("hex")}`,
        popSigR: `0x${Buffer.from(pop.popSigR).toString("hex")}`,
        popSigS: `0x${Buffer.from(pop.popSigS).toString("hex")}`,
      });
    });

  provider
    .command("register")
    .description(
      "Register a provider signer through register_node, co-signed by the protocol authority (the wallet). Its key can sign at once, or after the admission delay if one is set. No registry version, no deposit.",
    )
    .requiredOption(
      "--secp-pubkey <hex>",
      "33-byte compressed secp256k1 signing key",
    )
    .requiredOption(
      "--p2p-key <hex|base58>",
      "ed25519 libp2p identity the gateway dials",
    )
    .requiredOption("--registration-salt <hex>", "32-byte registration salt")
    .requiredOption("--pop-sig-r <hex>", "32-byte even-Y Schnorr nonce x")
    .requiredOption("--pop-sig-s <hex>", "32-byte Schnorr response scalar")
    .option("--authority-wallet <path>", "separate provider authority keypair")
    .option(
      "--molpha-signer",
      "register the Molpha signer instead: the first member (id 0), before any node or provider",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const { address: registryState, state } = await loadRegistryState(ctx);
      const molphaSigner = Boolean(options.molphaSigner);
      const id = Number(state.nextMemberId);
      const authority = options.authorityWallet
        ? loadKeypair(options.authorityWallet)
        : ctx.payer;
      const secpPubkey = hexToBytes(options.secpPubkey, 33, "secp pubkey");
      const [member] = findMemberPda(ctx.programId, id);
      const [keyXClaim] = findKeyXClaimPda(ctx.programId, secpPubkey);
      const args = registerProviderArgs({
        registrationSalt: hexToBytes(
          options.registrationSalt,
          32,
          "registration salt",
        ),
        p2pKey: parseP2pKey(options.p2pKey),
        secpPubkey,
        popSigR: hexToBytes(options.popSigR, 32, "PoP r"),
        popSigS: hexToBytes(options.popSigS, 32, "PoP s"),
        molphaSigner,
      });
      const delaySeconds = currentAdmissionDelay(state);
      const providerKeyId = Number(state.nextProviderKeyId);
      const [providerKey] = findProviderKeyPda(ctx.programId, providerKeyId);
      const builder = (ctx.program.methods as any)
        .registerNode(args)
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          nodeOwner: authority.publicKey,
          protocolConfig: findProtocolConfigPda(ctx.programId)[0],
          registryState,
          currentRegistry: null,
          newRegistry: null,
          providerKey: delaySeconds > 0 ? null : providerKey,
          member,
          keyXClaim,
          ownerUsdc: null,
          nodeDepositVault: null,
          systemProgram: SystemProgram.programId,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .preInstructions([
          // The proof of possession is a Schnorr verification: more than the default 200k units.
          ComputeBudgetProgram.setComputeUnitLimit({ units: 600_000 }),
        ]);
      if (!authority.publicKey.equals(ctx.wallet.publicKey))
        builder.signers([authority]);
      const signature = await builder.rpc();
      writeJson({
        signature,
        id,
        provider: member.toBase58(),
        authority: authority.publicKey.toBase58(),
        ...(delaySeconds > 0
          ? // `registry activate` gives it its key once the delay has passed.
            { admissionDelaySeconds: delaySeconds }
          : { providerKeyId, providerKey: providerKey.toBase58() }),
      });
    });

  provider
    .command("eject")
    .description(
      "Eject the provider (its authority only; no one else can remove a provider) through deactivate_node: revokes its keys at once.",
    )
    .requiredOption("--id <number>", "member id")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const id = parseInteger(options.id, "id");
      const { address, member } = await loadProvider(ctx, id);
      const keyIds = activeKeyIds(member);
      const [providerKey = null, otherProviderKey = null] = keyIds.map(
        (keyId) => findProviderKeyPda(ctx.programId, keyId)[0],
      );
      const signature = await (ctx.program.methods as any)
        .deactivateNode()
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          protocolConfig: findProtocolConfigPda(ctx.programId)[0],
          registryState: findRegistryStatePda(ctx.programId)[0],
          currentRegistry: null,
          newRegistry: null,
          providerKey,
          otherProviderKey,
          member: address,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
      writeJson({ signature, id, revokedKeyIds: keyIds });
    });

  provider
    .command("rotation-digest")
    .description(
      "Print the digest the provider's current and new signing keys both sign for add-key",
    )
    .requiredOption("--id <number>", "member id")
    .requiredOption(
      "--new-secp-pubkey <hex>",
      "33-byte compressed secp256k1 pubkey of the new key",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const id = parseInteger(options.id, "id");
      const { address } = await loadProvider(ctx, id);
      const newKey = hexToBytes(options.newSecpPubkey, 33, "new secp pubkey");
      writeJson({
        provider: address.toBase58(),
        digest: `0x${Buffer.from(
          deriveKeyRotationDigest(ctx.programId, address, newKey),
        ).toString("hex")}`,
      });
    });

  provider
    .command("add-key")
    .description(
      "Add a second signing key through add_provider_key (the provider's authority, and the current key's signature). Both keys work until revoke-key; wait for the other chains to have the new one before you switch the signer over",
    )
    .requiredOption("--id <number>", "member id")
    .requiredOption(
      "--new-secp-pubkey <hex>",
      "33-byte compressed secp256k1 pubkey of the new key",
    )
    .requiredOption(
      "--old-sig-s <hex>",
      "32-byte s of the current key's signature over the rotation digest",
    )
    .requiredOption(
      "--old-sig-commitment <hex>",
      "20-byte nonce address of the current key's signature",
    )
    .requiredOption("--pop-sig-r <hex>", "32-byte even-Y Schnorr nonce x")
    .requiredOption("--pop-sig-s <hex>", "32-byte Schnorr response scalar")
    .option(
      "--revoke-current",
      "revoke the current key in the same transaction, for a stolen key: rounds it signs stop verifying at once",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const id = parseInteger(options.id, "id");
      const { address, member } = await loadProvider(ctx, id);
      const keyIds = activeKeyIds(member);
      if (keyIds.length !== 1)
        throw new Error(
          `Member ${id} has ${keyIds.length} active keys (${keyIds.join(", ")}); add-key needs exactly one`,
        );
      const { address: registryState, state } = await loadRegistryState(ctx);
      const [currentKey] = findProviderKeyPda(ctx.programId, keyIds[0]);
      const providerKeyId = Number(state.nextProviderKeyId);
      const [providerKey] = findProviderKeyPda(ctx.programId, providerKeyId);
      const proof = buildKeyRotationArgs({
        newPublicKeyCompressed: hexToBytes(
          options.newSecpPubkey,
          33,
          "new secp pubkey",
        ),
        oldKeySigS: hexToBytes(options.oldSigS, 32, "old key signature s"),
        oldKeyCommitment: hexToBytes(
          options.oldSigCommitment,
          20,
          "old key signature commitment",
        ),
        popSigR: hexToBytes(options.popSigR, 32, "PoP signature r"),
        popSigS: hexToBytes(options.popSigS, 32, "PoP signature s"),
      });
      const [keyXClaim] = findKeyXClaimPda(
        ctx.programId,
        Uint8Array.from(proof.newPublicKeyCompressed),
      );
      const builder = (ctx.program.methods as any)
        .addProviderKey(proof)
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          registryState,
          member: address,
          currentKey,
          providerKey,
          keyXClaim,
          systemProgram: SystemProgram.programId,
        })
        .preInstructions([
          // Two signature checks, one of them a proof of possession: close to a registration.
          ComputeBudgetProgram.setComputeUnitLimit({ units: 600_000 }),
        ]);
      if (options.revokeCurrent)
        builder.postInstructions([
          await revokeKeyBuilder(ctx, address, currentKey).instruction(),
        ]);
      const signature = await builder.rpc();
      writeJson({
        signature,
        id,
        providerKeyId,
        providerKey: providerKey.toBase58(),
        revokedKeyId: options.revokeCurrent ? keyIds[0] : null,
      });
    });

  provider
    .command("revoke-key")
    .description(
      "Revoke one of the provider's two active keys through revoke_provider_key (its authority only). Rounds stamped before now keep verifying. The last key cannot be revoked: eject the provider instead",
    )
    .requiredOption("--id <number>", "member id")
    .requiredOption("--key-id <number>", "provider key id")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const id = parseInteger(options.id, "id");
      const keyId = parseInteger(options.keyId, "key id");
      const { address } = await loadProvider(ctx, id);
      const signature = await revokeKeyBuilder(
        ctx,
        address,
        findProviderKeyPda(ctx.programId, keyId)[0],
      ).rpc();
      writeJson({ signature, id, revokedKeyId: keyId });
    });

  provider
    .command("p2p-key")
    .description(
      "Replace the provider's p2p identity through update_node_endpoint (its authority only)",
    )
    .requiredOption("--id <number>", "member id")
    .requiredOption("--p2p-key <hex|base58>", "new ed25519 libp2p identity")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const id = parseInteger(options.id, "id");
      const { address } = await loadProvider(ctx, id);
      const signature = await (ctx.program.methods as any)
        // Anchor camel-cases the IDL field `p2p_key` to `p2PKey`; see `registerProviderArgs`.
        .updateNodeEndpoint({
          provider: { p2PKey: Array.from(parseP2pKey(options.p2pKey)) },
        })
        .accountsPartial({
          nodeOwner: ctx.wallet.publicKey,
          member: address,
        })
        .rpc();
      writeJson({ signature, id });
    });

  provider
    .command("show")
    .description("Fetch a provider and its active signing keys")
    .requiredOption("--id <number>", "member id")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const loaded = await loadProvider(ctx, parseInteger(options.id, "id"));
      writeJson(
        formatProvider(
          loaded,
          await loadProviderKeys(ctx, activeKeyIds(loaded.member)),
        ),
      );
    });

  provider
    .command("list")
    .description(
      "Every provider registered so far, the Molpha signer included, by id",
    )
    .action(async (_options, command: Command) => {
      const ctx = await getCliContext(command);
      const { state } = await loadRegistryState(ctx);
      const providers = (await loadMembers(ctx)).filter(
        ({ member }) => !isNodeMember(member),
      );
      writeJson({
        nextMemberId: Number(state.nextMemberId),
        nextProviderKeyId: Number(state.nextProviderKeyId),
        providers: await Promise.all(
          providers.map(async (loaded) =>
            formatProvider(
              loaded,
              await loadProviderKeys(ctx, activeKeyIds(loaded.member)),
            ),
          ),
        ),
      });
    });
}

/** `revoke_provider_key`, sent by the provider's authority (the wallet). */
function revokeKeyBuilder(
  ctx: CliContext,
  member: PublicKey,
  providerKey: PublicKey,
) {
  return (ctx.program.methods as any).revokeProviderKey().accountsPartial({
    authority: ctx.wallet.publicKey,
    registryState: findRegistryStatePda(ctx.programId)[0],
    member,
    providerKey,
  });
}
