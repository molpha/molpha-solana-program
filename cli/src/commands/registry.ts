import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  getAssociatedTokenAddressSync,
  TOKEN_PROGRAM_ID,
} from "@solana/spl-token";
import {
  ComputeBudgetProgram,
  PublicKey,
  SystemProgram,
} from "@solana/web3.js";
import { Command } from "commander";
import { fetchAccountOrNull } from "../lib/accounts";
import { CliContext, getCliContext } from "../lib/client";
import { deriveNodeId } from "../lib/ids";
import {
  admissionAccounts,
  currentRegistryVersion,
  fetchRegistry,
  registryExtendInstructions,
  registryRootAccounts,
} from "../lib/registry";
import {
  liveProviderSlots,
  liveSlots,
  nextRegistrySlot,
  PROVIDER_BIT_BASE,
  registryMember,
  registryNode,
  registryRecords,
  registrySlotOf,
} from "../lib/signing/attestation";
import {
  buildKeyRotationArgs,
  deriveKeyRotationDigest,
} from "../lib/signing/key-rotation";
import {
  findAdmissionPolicyPda,
  findNodeDepositVault,
  findNodePda,
  findPendingAdditionPda,
  findProtocolConfigPda,
  findRegistryHeadPda,
  findRegistryPda,
  findRegistryRootPda,
  findRegistryStatePda,
  findKeyXClaimPda,
} from "../lib/pdas";
import { buildRegisterNodeArgs } from "../lib/signing/register-node";
import {
  hexToBytes,
  loadKeypair,
  parseInteger,
  parseIpv4,
  parsePublicKey,
  writeJson,
} from "../lib/utils";

export function registerRegistryCommands(program: Command): void {
  const registry = program
    .command("registry")
    .description("Manage versioned node registries");

  registry
    .command("state")
    .description("Fetch the registry state pointer")
    .action(async (_options, command: Command) => {
      const ctx = await getCliContext(command);
      const loaded = await loadRegistryState(ctx);
      const currentVersion = Number(loaded.state.currentVersion);
      const nextVersion = Number(loaded.state.nextVersion);
      writeJson({
        address: loaded.address.toBase58(),
        currentVersion,
        nextVersion,
        currentRegistry: findRegistryPda(
          ctx.programId,
          currentVersion,
        )[0].toBase58(),
        nextRegistry: findRegistryPda(ctx.programId, nextVersion)[0].toBase58(),
      });
    });

  registry
    .command("show")
    .description("Fetch a registry snapshot and its member nodes")
    .option("--version <number>", "registry version; defaults to current")
    .option("--address <pubkey>", "registry account address")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const loaded = await resolveRegistry(ctx, options);
      // The snapshot holds two tables: `nodeCount` node slots (node slot i signs at bit i) and
      // `providerCount` provider slots (provider slot p signs at bit 64 + p), holes included. A
      // removed member leaves a hole and the others keep their slot, so `index` below is the bit
      // each member signs with. `nodes` are the node slots only; the providers are listed apart.
      const nodeCount = Number(loaded.registry.nodeCount);
      const slots = liveSlots(loaded.registry);
      const addresses: PublicKey[] = slots.map((slot) =>
        registryNode(loaded.registry, slot),
      );
      const nodes = await fetchNodes(ctx, addresses);
      writeJson({
        address: loaded.address.toBase58(),
        version: Number(loaded.registry.version),
        nodeCount,
        providerCount: Number(loaded.registry.providerCount),
        records: registryRecords(loaded.registry),
        liveCount: slots.length,
        providers: liveProviderSlots(loaded.registry).map((slot) => {
          const member = registryMember(
            loaded.registry,
            PROVIDER_BIT_BASE + slot,
          );
          return {
            slot,
            bit: PROVIDER_BIT_BASE + slot,
            provider: new PublicKey(Uint8Array.from(member.node)).toBase58(),
            signingKey: {
              x: bytesHex(member.x),
              y: bytesHex(member.y),
            },
          };
        }),
        redundancyBuffer: Number(loaded.registry.redundancyBuffer),
        graceActiveUntil: amountString(loaded.registry.graceActiveUntil),
        // `signingKey` is the key this version verifies the member with; the node account's own
        // key is its current one, which differs after a rotation.
        nodes: addresses.map((address, position) => ({
          ...formatMember(slots[position], address, nodes[position]),
          signingKey: {
            x: bytesHex(loaded.registry.members[slots[position]].x),
            y: bytesHex(loaded.registry.members[slots[position]].y),
          },
        })),
      });
    });

  registry
    .command("node")
    .description("Fetch a permanent node account")
    .option("--owner <pubkey>", "node owner; defaults to wallet")
    .option("--address <pubkey>", "node account address")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const address = options.address
        ? parsePublicKey(options.address, "node address")
        : findNodePda(
            ctx.programId,
            options.owner
              ? parsePublicKey(options.owner, "node owner")
              : ctx.wallet.publicKey,
          )[0];
      const node = await fetchAccountOrNull<any>(ctx.program, "node", address);
      if (!node) throw new Error(`Node not found at ${address.toBase58()}`);

      const membership = await currentMembership(ctx, address);
      writeJson({
        ...formatNode(address, node),
        currentRegistry: membership,
      });
    });

  registry
    .command("register")
    .description(
      "Register a permanent node and create the next registry version",
    )
    .requiredOption(
      "--secp-pubkey <hex>",
      "33-byte compressed secp256k1 pubkey",
    )
    .requiredOption("--registration-salt <hex>", "32-byte registration salt")
    .requiredOption("--pop-sig-r <hex>", "32-byte even-Y Schnorr nonce x")
    .requiredOption("--pop-sig-s <hex>", "32-byte Schnorr response scalar")
    .option("--ip <dotted>", "IPv4 endpoint", "127.0.0.1")
    .option("--port <number>", "TCP port", "8080")
    .option("--node-owner-wallet <path>", "separate node owner keypair")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const [protocolConfig] = findProtocolConfigPda(ctx.programId);
      const [registryState] = findRegistryStatePda(ctx.programId);
      const config = await fetchAccountOrNull<any>(
        ctx.program,
        "protocolConfig",
        protocolConfig,
      );
      const state = await fetchAccountOrNull<any>(
        ctx.program,
        "registryState",
        registryState,
      );
      if (!config || !state) throw new Error("Protocol is not initialized");

      const currentVersion = Number(state.currentVersion);
      const newRegistryVersion = currentVersion + 1;
      const [currentRegistry] = findRegistryPda(ctx.programId, currentVersion);
      const [newRegistry] = findRegistryPda(ctx.programId, newRegistryVersion);
      const current = await fetchRegistry(ctx.program, currentRegistry);
      if (!current)
        throw new Error(`Current registry ${currentVersion} is missing`);

      if (nextRegistrySlot(current) < 0) {
        throw new Error("All 64 node slots are taken");
      }
      const nodeOwner = options.nodeOwnerWallet
        ? loadKeypair(options.nodeOwnerWallet)
        : ctx.payer;
      const secpPubkey = hexToBytes(options.secpPubkey, 33, "secp pubkey");
      const registrationSalt = hexToBytes(
        options.registrationSalt,
        32,
        "registration salt",
      );
      const nodeId = deriveNodeId(
        nodeOwner.publicKey,
        secpPubkey,
        registrationSalt,
      );
      const [node] = findNodePda(ctx.programId, nodeOwner.publicKey);
      const [keyXClaim] = findKeyXClaimPda(ctx.programId, secpPubkey);
      const ownerUsdc = getAssociatedTokenAddressSync(
        config.usdcMint,
        nodeOwner.publicKey,
      );
      // Security deposits live in one vault under registry_state, not in the treasury.
      const nodeDepositVault = findNodeDepositVault(
        ctx.programId,
        config.usdcMint,
      );

      const args = {
        ...buildRegisterNodeArgs({
          registrationSalt,
          secp256k1PubkeyCompressed: secpPubkey,
          popSigR: hexToBytes(options.popSigR, 32, "PoP signature r"),
          popSigS: hexToBytes(options.popSigS, 32, "PoP signature s"),
          ip: parseIpv4(options.ip, "ip"),
          port: parseInteger(options.port, "port"),
        }),
      };

      const admission = await admissionAccounts(
        ctx.program,
        secpPubkey.subarray(1),
      );
      const builder = (ctx.program.methods as any)
        .registerNode(args)
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          nodeOwner: nodeOwner.publicKey,
          protocolConfig,
          registryState,
          currentRegistry,
          newRegistry,
          ...registryRootAccounts(ctx.programId, newRegistryVersion),
          node,
          provider: null,
          ...admission.accounts,
          keyXClaim,
          usdcMint: config.usdcMint,
          ownerUsdc,
          nodeDepositVault,
          systemProgram: SystemProgram.programId,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .preInstructions([
          ComputeBudgetProgram.setComputeUnitLimit({ units: 450_000 }),
          // Past 106 members the next version is allocated ahead of the registration.
          ...(await registryExtendInstructions(
            ctx.program,
            ctx.wallet.publicKey,
            currentVersion,
            registryRecords(current) + 1,
          )),
        ]);
      if (!nodeOwner.publicKey.equals(ctx.wallet.publicKey))
        builder.signers([nodeOwner]);
      const signature = await builder.rpc();
      writeJson({
        signature,
        nodeOwner: nodeOwner.publicKey.toBase58(),
        nodeId: `0x${Buffer.from(nodeId).toString("hex")}`,
        node: node.toBase58(),
        ...(admission.delaySeconds > 0
          ? {
              // `registry activate` publishes the version once the delay has passed.
              pendingAddition: admission.accounts.pendingAddition!.toBase58(),
              admissionDelaySeconds: admission.delaySeconds,
            }
          : {
              // The lowest hole, else the slot after the last.
              nodeIndex: nextRegistrySlot(current),
              registryVersion: newRegistryVersion,
              registry: newRegistry.toBase58(),
            }),
      });
    });

  registry
    .command("rotation-digest")
    .description(
      "Print the digest the current and the new key both sign to rotate a node key",
    )
    .requiredOption(
      "--new-secp-pubkey <hex>",
      "33-byte compressed secp256k1 pubkey of the new key",
    )
    .option("--node-owner <pubkey>", "node owner; defaults to the signer")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const owner = options.nodeOwner
        ? parsePublicKey(options.nodeOwner, "node owner")
        : ctx.wallet.publicKey;
      const [node] = findNodePda(ctx.programId, owner);
      const newKey = hexToBytes(options.newSecpPubkey, 33, "new secp pubkey");
      writeJson({
        node: node.toBase58(),
        digest: `0x${Buffer.from(
          deriveKeyRotationDigest(ctx.programId, node, newKey),
        ).toString("hex")}`,
      });
    });

  registry
    .command("rotate-key")
    .description(
      "Replace the signer's node signing key and create the next registry version",
    )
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
    .option("--node-owner-wallet <path>", "separate node owner keypair")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const [protocolConfig] = findProtocolConfigPda(ctx.programId);
      const [registryState] = findRegistryStatePda(ctx.programId);
      const state = await fetchAccountOrNull<any>(
        ctx.program,
        "registryState",
        registryState,
      );
      if (!state) throw new Error("Registry state is not initialized");

      const currentVersion = Number(state.currentVersion);
      const newRegistryVersion = currentVersion + 1;
      const [currentRegistry] = findRegistryPda(ctx.programId, currentVersion);
      const [newRegistry] = findRegistryPda(ctx.programId, newRegistryVersion);
      const current = await fetchRegistry(ctx.program, currentRegistry);
      if (!current)
        throw new Error(`Current registry ${currentVersion} is missing`);

      const nodeOwner = options.nodeOwnerWallet
        ? loadKeypair(options.nodeOwnerWallet)
        : ctx.payer;
      const [node] = findNodePda(ctx.programId, nodeOwner.publicKey);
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
        .rotateNodeKey(proof)
        .accountsPartial({
          nodeOwner: nodeOwner.publicKey,
          protocolConfig,
          registryState,
          currentRegistry,
          newRegistry,
          ...registryRootAccounts(ctx.programId, newRegistryVersion),
          node,
          provider: null,
          keyXClaim,
          systemProgram: SystemProgram.programId,
        })
        .preInstructions([
          // Two signature checks, one of them a proof of possession: close to a registration.
          ComputeBudgetProgram.setComputeUnitLimit({ units: 600_000 }),
          ...(await registryExtendInstructions(
            ctx.program,
            ctx.wallet.publicKey,
            currentVersion,
            registryRecords(current),
          )),
        ]);
      if (!nodeOwner.publicKey.equals(ctx.wallet.publicKey))
        builder.signers([nodeOwner]);
      const signature = await builder.rpc();
      writeJson({
        signature,
        nodeOwner: nodeOwner.publicKey.toBase58(),
        node: node.toBase58(),
        registryVersion: newRegistryVersion,
        registry: newRegistry.toBase58(),
      });
    });

  registry
    .command("update-endpoint")
    .description("Update the signer's active node endpoint")
    .requiredOption("--ip <dotted>", "IPv4 endpoint")
    .requiredOption("--port <number>", "TCP port")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const [node] = findNodePda(ctx.programId, ctx.wallet.publicKey);
      const signature = await (ctx.program.methods as any)
        .updateNodeEndpoint({
          node: {
            ip: parseIpv4(options.ip, "ip"),
            port: parseInteger(options.port, "port"),
          },
        })
        .accountsPartial({
          nodeOwner: ctx.wallet.publicKey,
          node,
          provider: null,
        })
        .rpc();
      writeJson({
        signature,
        node: node.toBase58(),
        ip: options.ip,
        port: options.port,
      });
    });

  registry
    .command("deactivate")
    .description(
      "Deactivate the signer's own node and create the next registry version. Only a node's owner removes it; the protocol authority cannot.",
    )
    .option(
      "--node-owner <pubkey>",
      "the node owner; must be the signer (defaults to signer)",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const [protocolConfig] = findProtocolConfigPda(ctx.programId);
      const [registryState] = findRegistryStatePda(ctx.programId);
      const state = await fetchAccountOrNull<any>(
        ctx.program,
        "registryState",
        registryState,
      );
      if (!state) throw new Error("Registry state is not initialized");
      const currentVersion = Number(state.currentVersion);
      const newRegistryVersion = currentVersion + 1;
      const [currentRegistry] = findRegistryPda(ctx.programId, currentVersion);
      const [newRegistry] = findRegistryPda(ctx.programId, newRegistryVersion);
      const current = await fetchRegistry(ctx.program, currentRegistry);
      if (!current)
        throw new Error(`Current registry ${currentVersion} is missing`);
      const nodeOwner = options.nodeOwner
        ? parsePublicKey(options.nodeOwner, "node owner")
        : ctx.wallet.publicKey;
      const [node] = findNodePda(ctx.programId, nodeOwner);
      const removeIndex = registrySlotOf(current, node);
      if (removeIndex < 0)
        throw new Error("Node is not a current registry member");

      const signature = await (ctx.program.methods as any)
        .deactivateNode(nodeOwner)
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          protocolConfig,
          registryState,
          currentRegistry,
          newRegistry,
          ...registryRootAccounts(ctx.programId, newRegistryVersion),
          node,
          provider: null,
          systemProgram: SystemProgram.programId,
        })
        // The handler copies every current member before it removes one.
        .preInstructions(
          await registryExtendInstructions(
            ctx.program,
            ctx.wallet.publicKey,
            currentVersion,
            registryRecords(current),
          ),
        )
        .rpc();
      writeJson({
        signature,
        nodeOwner: nodeOwner.toBase58(),
        node: node.toBase58(),
        removeIndex,
        registryVersion: newRegistryVersion,
      });
    });

  registry
    .command("withdraw-deposit")
    .description("Withdraw a cooled-down node security deposit")
    .option(
      "--node-owner-wallet <path>",
      "node owner keypair; defaults to provider wallet",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const owner = options.nodeOwnerWallet
        ? loadKeypair(options.nodeOwnerWallet)
        : ctx.payer;
      const [protocolConfig] = findProtocolConfigPda(ctx.programId);
      const config = await fetchAccountOrNull<any>(
        ctx.program,
        "protocolConfig",
        protocolConfig,
      );
      if (!config) throw new Error("Protocol is not initialized");

      const [registryState] = findRegistryStatePda(ctx.programId);
      const [node] = findNodePda(ctx.programId, owner.publicKey);
      const destination = getAssociatedTokenAddressSync(
        config.usdcMint,
        owner.publicKey,
      );
      const builder = (ctx.program.methods as any)
        .withdrawNodeDeposit()
        .accountsPartial({
          owner: owner.publicKey,
          protocolConfig,
          registryState,
          node,
          nodeDepositVault: findNodeDepositVault(
            ctx.programId,
            config.usdcMint,
          ),
          destination,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        });
      if (!owner.publicKey.equals(ctx.wallet.publicKey)) {
        builder.signers([owner]);
      }

      const signature = await builder.rpc();
      writeJson({
        signature,
        owner: owner.publicKey.toBase58(),
        node: node.toBase58(),
        destination: destination.toBase58(),
      });
    });

  registry
    .command("set-buffer")
    .description(
      "Change redundancy buffer by creating the next registry version",
    )
    .requiredOption("--value <number>", "new redundancy buffer")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const value = parseInteger(options.value, "redundancy buffer");
      if (value < 0 || value > 255)
        throw new Error("redundancy buffer must fit u8");
      const [protocolConfig] = findProtocolConfigPda(ctx.programId);
      const [registryState] = findRegistryStatePda(ctx.programId);
      const state = await fetchAccountOrNull<any>(
        ctx.program,
        "registryState",
        registryState,
      );
      if (!state) throw new Error("Registry state is not initialized");
      const currentVersion = Number(state.currentVersion);
      const newRegistryVersion = currentVersion + 1;
      const [currentRegistry] = findRegistryPda(ctx.programId, currentVersion);
      const [newRegistry] = findRegistryPda(ctx.programId, newRegistryVersion);
      const current = await fetchRegistry(ctx.program, currentRegistry);
      if (!current)
        throw new Error(`Current registry ${currentVersion} is missing`);
      const signature = await (ctx.program.methods as any)
        .updateRegistryPolicy(value)
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          protocolConfig,
          registryState,
          currentRegistry,
          newRegistry,
          ...registryRootAccounts(ctx.programId, newRegistryVersion),
          systemProgram: SystemProgram.programId,
        })
        .preInstructions(
          await registryExtendInstructions(
            ctx.program,
            ctx.wallet.publicKey,
            currentVersion,
            registryRecords(current),
          ),
        )
        .rpc();
      writeJson({
        signature,
        // Once the root chain has started this publishes nothing: the change waits for the next
        // version.
        staged: (await currentRegistryVersion(ctx.program)) === currentVersion,
        redundancyBuffer: value,
      });
    });

  registry
    .command("reinstate")
    .description(
      "Restore a frozen node to the current registry after its freeze window (or earlier as protocol authority)",
    )
    .option(
      "--node-owner <pubkey>",
      "target owner (defaults to signer; protocol authority may target another owner)",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const [protocolConfig] = findProtocolConfigPda(ctx.programId);
      const [registryState] = findRegistryStatePda(ctx.programId);
      const state = await fetchAccountOrNull<any>(
        ctx.program,
        "registryState",
        registryState,
      );
      if (!state) throw new Error("Registry state is not initialized");
      const currentVersion = Number(state.currentVersion);
      const newRegistryVersion = currentVersion + 1;
      const [currentRegistry] = findRegistryPda(ctx.programId, currentVersion);
      const [newRegistry] = findRegistryPda(ctx.programId, newRegistryVersion);
      const nodeOwner = options.nodeOwner
        ? parsePublicKey(options.nodeOwner, "node owner")
        : ctx.wallet.publicKey;
      const [node] = findNodePda(ctx.programId, nodeOwner);
      const current = await fetchRegistry(ctx.program, currentRegistry);
      if (!current)
        throw new Error(`Current registry ${currentVersion} is missing`);

      const signature = await (ctx.program.methods as any)
        .reinstateNode()
        .accountsPartial({
          caller: ctx.wallet.publicKey,
          protocolConfig,
          registryState,
          currentRegistry,
          newRegistry,
          ...registryRootAccounts(ctx.programId, newRegistryVersion),
          node,
          systemProgram: SystemProgram.programId,
        })
        // The node rejoins as one more member.
        .preInstructions(
          await registryExtendInstructions(
            ctx.program,
            ctx.wallet.publicKey,
            currentVersion,
            registryRecords(current) + 1,
          ),
        )
        .rpc();
      writeJson({
        signature,
        nodeOwner: nodeOwner.toBase58(),
        node: node.toBase58(),
        registryVersion: newRegistryVersion,
      });
    });

  registry
    .command("init-head")
    .description(
      "Start the registry's root chain at the current version. Runs once, after the Molpha signer is registered; every later version extends the chain",
    )
    .action(async (_options, command: Command) => {
      const ctx = await getCliContext(command);
      const loaded = await loadRegistryState(ctx);
      const version = Number(loaded.state.currentVersion);
      const [registryHead] = findRegistryHeadPda(ctx.programId);
      const [registryRoot] = findRegistryRootPda(ctx.programId, version);
      const signature = await (ctx.program.methods as any)
        .initRegistryHead()
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          protocolConfig: findProtocolConfigPda(ctx.programId)[0],
          registryState: loaded.address,
          currentRegistry: findRegistryPda(ctx.programId, version)[0],
          registryHead,
          registryRoot,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
      const root = await (ctx.program.account as any).registryRoot.fetch(
        registryRoot,
        "confirmed",
      );
      writeJson({
        signature,
        anchorVersion: version,
        registryHead: registryHead.toBase58(),
        root: `0x${Buffer.from(root.root).toString("hex")}`,
      });
    });

  registry
    .command("set-admission-delay")
    .description(
      "Set how long a registration waits before it enters the registry. Raising it applies at once, lowering it after the delay in force has passed",
    )
    .requiredOption("--seconds <count>", "0 to 604800; 0 publishes at once")
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const seconds = parseInteger(options.seconds, "admission delay");
      const [admissionPolicy] = findAdmissionPolicyPda(ctx.programId);
      const signature = await (ctx.program.methods as any)
        .setAdmissionDelay(seconds)
        .accountsPartial({
          authority: ctx.wallet.publicKey,
          protocolConfig: findProtocolConfigPda(ctx.programId)[0],
          admissionPolicy,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
      const policy = await (ctx.program.account as any).admissionPolicy.fetch(
        admissionPolicy,
        "confirmed",
      );
      writeJson({
        signature,
        delaySeconds: Number(policy.delaySeconds),
        nextDelaySeconds: Number(policy.nextDelaySeconds),
        nextEffectiveAt: Number(policy.nextEffectiveAt),
      });
    });

  registry
    .command("activate")
    .description(
      "Put a node or provider whose admission delay has passed into the registry. Anyone may call it",
    )
    .requiredOption(
      "--secp-pubkey <hex>",
      "33-byte compressed secp256k1 signing key it registered",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const pending = await loadPendingAddition(ctx, options.secpPubkey);
      const loaded = await loadRegistryState(ctx);
      const currentVersion = Number(loaded.state.currentVersion);
      const newRegistryVersion = currentVersion + 1;
      const [currentRegistry] = findRegistryPda(ctx.programId, currentVersion);
      const [newRegistry] = findRegistryPda(ctx.programId, newRegistryVersion);
      const current = await fetchRegistry(ctx.program, currentRegistry);
      if (!current)
        throw new Error(`Current registry ${currentVersion} is missing`);
      const signature = await (ctx.program.methods as any)
        .activateAddition()
        .accountsPartial({
          caller: ctx.wallet.publicKey,
          protocolConfig: findProtocolConfigPda(ctx.programId)[0],
          registryState: loaded.address,
          currentRegistry,
          newRegistry,
          ...registryRootAccounts(ctx.programId, newRegistryVersion),
          ...pending.accounts,
          systemProgram: SystemProgram.programId,
        })
        .preInstructions(
          await registryExtendInstructions(
            ctx.program,
            ctx.wallet.publicKey,
            currentVersion,
            // The first provider brings the reserved provider slot 0 with it.
            registryRecords(current) + 2,
          ),
        )
        .rpc();
      writeJson({
        signature,
        member: pending.member.toBase58(),
        registryVersion: newRegistryVersion,
        registry: newRegistry.toBase58(),
      });
    });

  registry
    .command("cancel")
    .description(
      "Withdraw a node or provider that is still waiting out the admission delay, as its owner or the protocol authority",
    )
    .requiredOption(
      "--secp-pubkey <hex>",
      "33-byte compressed secp256k1 signing key it registered",
    )
    .action(async (options, command: Command) => {
      const ctx = await getCliContext(command);
      const pending = await loadPendingAddition(ctx, options.secpPubkey);
      const signature = await (ctx.program.methods as any)
        .cancelAddition()
        .accountsPartial({
          caller: ctx.wallet.publicKey,
          protocolConfig: findProtocolConfigPda(ctx.programId)[0],
          ...pending.accounts,
        })
        .rpc();
      writeJson({ signature, member: pending.member.toBase58() });
    });
}

/** The pending record of the member that registered `secpPubkey`, and the accounts that name it. */
async function loadPendingAddition(ctx: CliContext, secpPubkey: string) {
  const key = hexToBytes(secpPubkey, 33, "secp pubkey");
  const [address] = findPendingAdditionPda(ctx.programId, key.subarray(1));
  const pending = await fetchAccountOrNull<any>(
    ctx.program,
    "pendingAddition",
    address,
  );
  if (!pending) throw new Error("No member with that key is waiting");
  const member: PublicKey = pending.member;
  // The record does not say which kind it holds; the member account's discriminator does.
  const isNode =
    (await fetchAccountOrNull<any>(ctx.program, "node", member)) !== null;
  return {
    member,
    accounts: {
      pendingAddition: address,
      rentPayer: pending.payer as PublicKey,
      node: isNode ? member : null,
      provider: isNode ? null : member,
    },
  };
}

async function loadRegistryState(ctx: CliContext): Promise<{
  address: PublicKey;
  state: any;
}> {
  const [address] = findRegistryStatePda(ctx.programId);
  const state = await fetchAccountOrNull<any>(
    ctx.program,
    "registryState",
    address,
  );
  if (!state) throw new Error("Registry state is not initialized");
  return { address, state };
}

async function resolveRegistry(
  ctx: CliContext,
  options: { version?: string; address?: string },
): Promise<{ address: PublicKey; registry: any }> {
  let address: PublicKey;
  if (options.address) {
    address = parsePublicKey(options.address, "registry address");
  } else if (options.version !== undefined) {
    address = findRegistryPda(
      ctx.programId,
      parseInteger(options.version, "version"),
    )[0];
  } else {
    const loaded = await loadRegistryState(ctx);
    address = findRegistryPda(
      ctx.programId,
      Number(loaded.state.currentVersion),
    )[0];
  }
  const registry = await fetchRegistry(ctx.program, address);
  if (!registry) throw new Error(`Registry not found at ${address.toBase58()}`);
  return { address, registry };
}

async function fetchNodes(
  ctx: CliContext,
  addresses: PublicKey[],
): Promise<Array<any | null>> {
  if (addresses.length === 0) return [];
  return (ctx.program.account as any).node.fetchMultiple(addresses);
}

async function currentMembership(
  ctx: CliContext,
  node: PublicKey,
): Promise<{ version: number; member: boolean; index: number | null } | null> {
  const loaded = await fetchAccountOrNull<any>(
    ctx.program,
    "registryState",
    findRegistryStatePda(ctx.programId)[0],
  );
  if (!loaded) return null;
  const version = Number(loaded.currentVersion);
  const registry = await fetchRegistry(
    ctx.program,
    findRegistryPda(ctx.programId, version)[0],
  );
  if (!registry) return { version, member: false, index: null };
  const index = registrySlotOf(registry, node);
  if (index >= 0) return { version, member: true, index };
  return { version, member: false, index: null };
}

function formatMember(index: number, address: PublicKey, node: any | null) {
  if (!node) {
    return { index, address: address.toBase58(), account: null };
  }
  return { index, ...formatNode(address, node) };
}

function formatNode(address: PublicKey, node: any) {
  return {
    address: address.toBase58(),
    owner: new PublicKey(node.authority).toBase58(),
    status: anchorEnumName(node.status),
    ip: formatIpv4(node.ip),
    port: Number(node.port),
    lockedAmount: amountString(node.lockedAmount),
    claimableRewards: amountString(node.claimableRewards),
    registeredAt: amountString(node.registeredAt),
    withdrawableSlot: amountString(node.withdrawableSlot),
    frozenUntil: amountString(node.frozenUntil),
    secp256k1PubkeyX: bytesHex(node.secp256K1PubkeyX),
    secp256k1PubkeyY: bytesHex(node.secp256K1PubkeyY),
    keyRotatedAt: amountString(node.keyRotatedAt),
  };
}

function anchorEnumName(value: unknown): string {
  if (value && typeof value === "object") {
    const keys = Object.keys(value as object);
    if (keys.length === 1) return keys[0];
  }
  return String(value);
}

function formatIpv4(ip: Iterable<number>): string {
  return [...ip].slice(0, 4).join(".");
}

function amountString(value: { toString(): string } | number | string): string {
  return typeof value === "number" || typeof value === "string"
    ? String(value)
    : value.toString();
}

function bytesHex(value: Iterable<number>): string {
  return `0x${Buffer.from(Uint8Array.from(value)).toString("hex")}`;
}
