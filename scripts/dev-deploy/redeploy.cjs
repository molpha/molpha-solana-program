#!/usr/bin/env node
"use strict";

/**
 * Redeploys the Molpha dev program from nothing, keeping its program ID:
 *
 *   1. uploads the new build and the state wiper to buffers, and checks the uploaded bytes
 *   2. upgrades the program to the wiper, sweeps its USDC vaults and closes every account it owns
 *   3. upgrades it to the new build
 *   4. initializes the protocol, then registers the plans, the Molpha signer, the nodes, the gateways
 *   5. checks the result against the configuration, publishes the IDL, writes a deployment record
 *
 * Nothing changes on the program before step 2. From there until step 4 ends, dev is down. Every step
 * works from any state, so after a failure run it again.
 *
 * It refuses any cluster but devnet and a local validator, and any program ID but the dev one.
 *
 * Usage:
 *   node scripts/dev-deploy/redeploy.cjs --rpc <url> --wallet <keypair> --manifest <json> [options]
 *
 *   --rpc <url>        or DEV_DEPLOY_RPC_URL, which keeps a keyed URL off the command line
 *   --wallet <path>    keypair of the program's upgrade authority; it pays, and becomes the admin
 *   --manifest <path>  the nodes and the Molpha signer (scripts/dev-deploy/README.md); holds keys
 *   --config <path>    settings (default: scripts/dev-deploy/dev.json)
 *   --record <path>    where to write the deployment record (default: target/dev-deployment.json)
 *   --fund <pubkey>    top this wallet up to 25 USDC and 0.5 SOL at the end (the smoke test's)
 *   --use-rpc          send the upload through the RPC node instead of to the validators
 *   --check            stop after the checks: sends nothing
 *
 * Needs `solana` on PATH and these builds: target/deploy/molpha.so, target/idl/molpha.json,
 * dev/state-wiper/target/deploy/molpha_state_wiper.so and cli/dist.
 */

require("./retry-fetch.cjs"); // before @solana/web3.js
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isDeepStrictEqual } = require("node:util");
const {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
  sendAndConfirmTransaction,
} = require("@solana/web3.js");
const {
  createAssociatedTokenAccountIdempotentInstruction,
  createTransferInstruction,
  getAssociatedTokenAddressSync,
} = require("@solana/spl-token");
const anchor = require("@coral-xyz/anchor");
const {
  ownedAccounts,
  programDataAddress,
  sleep,
  tokenBalance,
  vaults,
  wipe,
} = require("./wipe.cjs");

const ROOT = path.resolve(__dirname, "../..");
const BUILD = {
  program: path.join(ROOT, "target/deploy/molpha.so"),
  idl: path.join(ROOT, "target/idl/molpha.json"),
  wiper: path.join(ROOT, "dev/state-wiper/target/deploy/molpha_state_wiper.so"),
  cli: path.join(ROOT, "cli/dist/index.js"),
};
const RETRY_FETCH = path.join(__dirname, "retry-fetch.cjs");
const DEV_PROGRAM_ID = "dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe";
const DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
// Loader headers in front of the program bytes.
const BUFFER_HEADER = 37;
const PROGRAM_DATA_HEADER = 45;
// The loader's smallest extension.
const MIN_EXTENSION = 10_240;
// What register-nodes.js tops node owners up to (`OWNER_SOL_LAMPORTS`).
const OWNER_LAMPORTS = LAMPORTS_PER_SOL;
// The longest command, the upload of the program, takes well under a minute on devnet.
const COMMAND_TIMEOUT_MS = 5 * 60_000;
const IDL_TIMEOUT_MS = 90_000;
const PUBLIC_DEVNET_RPC = "https://api.devnet.solana.com";
const FUND_USDC = 25_000_000n;
const FUND_LAMPORTS = LAMPORTS_PER_SOL / 2;

const log = (message) => console.log(`  ${message}`);
const step = (message) => console.log(`\n== ${message}`);

function parseArgs(argv) {
  const options = {
    rpc: process.env.DEV_DEPLOY_RPC_URL,
    config: path.join(__dirname, "dev.json"),
    record: path.join(ROOT, "target/dev-deployment.json"),
  };
  const valued = ["rpc", "wallet", "manifest", "config", "record", "fund"];
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i].replace(/^--/, "");
    if (name === "check" || name === "use-rpc") options[name] = true;
    else if (valued.includes(name) && argv[i + 1]) options[name] = argv[++i];
    else throw new Error(`Unknown or incomplete option ${argv[i]}`);
  }
  for (const name of ["rpc", "wallet", "manifest"]) {
    if (!options[name]) throw new Error(`Missing --${name}`);
  }
  return options;
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const keypair = (secret) => Keypair.fromSecretKey(Uint8Array.from(secret));

/** Everything that can be wrong is reported at once, before anything is sent. */
async function preflight(options) {
  const problems = [];
  const config = readJson(options.config);
  const manifest = readJson(options.manifest);
  const wallet = keypair(readJson(options.wallet));
  const connection = new Connection(options.rpc, "confirmed");
  const programId = new PublicKey(DEV_PROGRAM_ID);
  const mint = new PublicKey(config.init.usdcMint);

  if (config.programId !== DEV_PROGRAM_ID) {
    throw new Error("The configuration does not name the dev program");
  }
  const host = new URL(options.rpc).hostname;
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(host);
  if (!local && (await connection.getGenesisHash()) !== DEVNET_GENESIS) {
    throw new Error(`${host} is neither devnet nor a local validator`);
  }

  for (const file of Object.values(BUILD)) {
    if (!fs.existsSync(file)) {
      throw new Error(`Missing build ${path.relative(ROOT, file)}`);
    }
  }
  const program = fs.readFileSync(BUILD.program);
  const wiper = fs.readFileSync(BUILD.wiper);
  if (readJson(BUILD.idl).address !== DEV_PROGRAM_ID) {
    problems.push("The built IDL names another program ID");
  }
  if (!program.includes(programId.toBuffer())) {
    problems.push("The built program does not hold the dev program ID");
  }

  if (!Array.isArray(manifest.nodes) || manifest.nodes.length === 0) {
    problems.push("The manifest lists no nodes");
  }
  const members = [...(manifest.nodes ?? []), manifest.molphaSigner];
  if (!manifest.molphaSigner) problems.push("The manifest has no molphaSigner");
  for (const member of members.filter(Boolean)) {
    const label =
      member === manifest.molphaSigner
        ? "molphaSigner"
        : `node ${member.index}`;
    if (!member.solana?.secretKey || !member.evm?.privateKey) {
      problems.push(`${label}: missing solana.secretKey or evm.privateKey`);
    }
    if (member !== manifest.molphaSigner && !(member.ip && member.port)) {
      problems.push(`${label}: missing ip or port`);
    }
  }
  const keys = members.filter(Boolean).map((m) => m.evm?.privateKey);
  if (new Set(keys).size !== keys.length) {
    problems.push("Two members of the manifest share a signing key");
  }
  if (problems.length > 0) throw new Error(problems.join("\n"));

  const programData = await connection.getAccountInfo(
    programDataAddress(programId),
  );
  if (!programData) throw new Error("The dev program is not deployed here");
  const upgradeAuthority =
    programData.data[12] === 1
      ? new PublicKey(programData.data.subarray(13, 45)).toBase58()
      : "nobody";
  if (upgradeAuthority !== wallet.publicKey.toBase58()) {
    problems.push(
      `The wallet ${wallet.publicKey.toBase58()} is not the upgrade authority ${upgradeAuthority}`,
    );
  }

  // The buffers' rent comes back at each upgrade, but it has to be there first.
  const extension = extensionFor(program, programData);
  const rents = await Promise.all(
    [
      program.length + BUFFER_HEADER,
      wiper.length + BUFFER_HEADER,
      extension,
    ].map((size) => connection.getMinimumBalanceForRentExemption(size)),
  );
  let lamports = rents.reduce((a, b) => a + b, 0) + 2 * LAMPORTS_PER_SOL;
  for (const owner of memberOwners(manifest)) {
    lamports += Math.max(
      0,
      OWNER_LAMPORTS - (await connection.getBalance(owner)),
    );
  }
  const balance = await connection.getBalance(wallet.publicKey);
  if (balance < lamports) {
    problems.push(
      `The wallet holds ${balance / LAMPORTS_PER_SOL} SOL and needs ${lamports / LAMPORTS_PER_SOL}`,
    );
  }
  // register-nodes.js deposits 110% of the minimum; the old vaults are swept to the wallet first.
  const needed =
    (BigInt(config.init.minimumNodeDeposit) *
      11n *
      BigInt(manifest.nodes.length)) /
      10n +
    (options.fund ? FUND_USDC : 0n);
  let usdc =
    (await tokenBalance(
      connection,
      getAssociatedTokenAddressSync(mint, wallet.publicKey),
    )) ?? 0n;
  for (const vault of vaults(programId, mint)) {
    usdc += (await tokenBalance(connection, vault.address)) ?? 0n;
  }
  if (usdc < needed) {
    problems.push(
      `The wallet and the vaults hold ${usdc} USDC base units, and the setup needs ${needed}`,
    );
  }
  if (problems.length > 0) throw new Error(problems.join("\n"));

  const existing = await ownedAccounts(connection, programId);
  log(`cluster: ${local ? "local validator" : "devnet"}`);
  log(`program: ${DEV_PROGRAM_ID}, ${existing.length} accounts to close`);
  log(`authority: ${wallet.publicKey.toBase58()}`);
  log(`build: ${program.length} bytes, extension: ${extension} bytes`);
  log(`nodes: ${manifest.nodes.length}`);
  return {
    config,
    connection,
    extension,
    local,
    manifest,
    mint,
    options,
    program,
    programId,
    wallet,
    wiper,
  };
}

function extensionFor(program, programData) {
  const missing =
    program.length + PROGRAM_DATA_HEADER - programData.data.length;
  return missing > 0 ? Math.max(missing, MIN_EXTENSION) : 0;
}

// The RPC URL may carry an API key, and the tools quote it in their errors.
let secretUrl = "\0";

function run(command, args, timeout = COMMAND_TIMEOUT_MS) {
  try {
    return execFileSync(command, args, {
      cwd: ROOT,
      encoding: "utf8",
      env: {
        ...process.env,
        NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --require ${JSON.stringify(RETRY_FETCH)}`,
      },
      maxBuffer: 1 << 26,
      timeout,
      killSignal: "SIGKILL",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    const output = `${error.stdout ?? ""}\n${error.stderr ?? ""}`
      .replaceAll(secretUrl, "<rpc>")
      .trim();
    const what = path.basename(
      command === process.execPath ? args[0] : command,
    );
    if (error.code === "ETIMEDOUT") {
      throw new Error(
        `${what} did not return within ${timeout / 60_000} minutes:\n${output.slice(-3_000)}`,
      );
    }
    throw new Error(`${what} failed:\n${output.slice(-3_000)}`);
  }
}

function solana(ctx, ...args) {
  return run("solana", [
    ...args,
    "--url",
    ctx.options.rpc,
    "--keypair",
    ctx.options.wallet,
    "--commitment",
    "confirmed",
  ]);
}

function molpha(ctx, ...args) {
  return run(process.execPath, [
    BUILD.cli,
    "--rpc",
    ctx.options.rpc,
    "--wallet",
    ctx.options.wallet,
    "--program-id",
    DEV_PROGRAM_ID,
    "--idl",
    BUILD.idl,
    ...args.map(String),
  ]);
}

async function upload(ctx, name, file, bytes) {
  const buffer = Keypair.generate();
  const keyFile = path.join(ctx.tmp, `${name}-buffer.json`);
  fs.writeFileSync(keyFile, JSON.stringify([...buffer.secretKey]), {
    mode: 0o600,
  });
  ctx.openBuffers.add(buffer.publicKey.toBase58());
  // Repeating the command continues the same buffer.
  await eventually(() =>
    solana(
      ctx,
      "program",
      "write-buffer",
      file,
      "--buffer",
      keyFile,
      ...(ctx.options["use-rpc"] ? ["--use-rpc"] : []),
    ),
  );
  await eventually(async () => {
    const info = await ctx.connection.getAccountInfo(buffer.publicKey);
    const uploaded = info?.data.subarray(
      BUFFER_HEADER,
      BUFFER_HEADER + bytes.length,
    );
    if (!uploaded?.equals(bytes)) {
      throw new Error(`The uploaded ${name} differs from the build`);
    }
  });
  log(`${name}: ${bytes.length} bytes in ${buffer.publicKey.toBase58()}`);
  return buffer.publicKey.toBase58();
}

/** `after` is a slot before this upgrade: an older deployment of the same bytes does not count. */
async function upgrade(ctx, name, buffer, bytes, after) {
  const address = programDataAddress(ctx.programId);
  const deployedSlot = async () => {
    const info = await ctx.connection.getAccountInfo(address);
    const deployed = info?.data.subarray(
      PROGRAM_DATA_HEADER,
      PROGRAM_DATA_HEADER + bytes.length,
    );
    if (!deployed?.equals(bytes)) return null;
    const slot = Number(info.data.readBigUInt64LE(4));
    return slot > after ? slot : null;
  };
  // An upgrade consumes its buffer, so one that landed cannot run twice: the repeat finds it done.
  const slot = await eventually(async () => {
    const done = await deployedSlot();
    if (done !== null) return done;
    if (ctx.openBuffers.has(buffer)) {
      solana(ctx, "program", "upgrade", buffer, DEV_PROGRAM_ID);
      ctx.openBuffers.delete(buffer);
    }
    const now = await deployedSlot();
    if (now === null) {
      throw new Error(`The deployed program is not the ${name}`);
    }
    return now;
  });
  await waitPast(ctx, slot);
  log(`${name} deployed in slot ${slot}`);
  return slot;
}

/** Repeats a check of what was just written: an RPC node can lag behind the one that confirmed it. */
async function eventually(check) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await check();
    } catch (error) {
      if (attempt === 8) throw error;
      await sleep(2_000);
    }
  }
}

/** A program can neither run nor change again in the slot it was changed in. */
async function waitPast(ctx, slot) {
  while ((await ctx.connection.getSlot("confirmed")) <= slot + 1) {
    await sleep(400);
  }
}

async function publishIdl(ctx) {
  const metadataProgram = new PublicKey(
    "ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S",
  );
  if (ctx.local && !(await ctx.connection.getAccountInfo(metadataProgram))) {
    log("no metadata program on this validator: IDL not published");
    return;
  }
  // The tool waits on a websocket that some RPC nodes end badly: it can fail, or hang, although the
  // write landed. So what counts is the IDL on chain, and the public RPC is the last resort.
  const rpcs = [ctx.options.rpc, ctx.options.rpc];
  if (!ctx.local) rpcs.push(PUBLIC_DEVNET_RPC);
  const file = path.join(ctx.tmp, "idl.json");
  let failure;
  for (const rpc of rpcs) {
    failure = null;
    try {
      run(
        path.join(ROOT, "node_modules/.bin/program-metadata"),
        [
          "--keypair",
          path.resolve(ctx.options.wallet),
          "--rpc",
          rpc,
          "write",
          "idl",
          DEV_PROGRAM_ID,
          BUILD.idl,
          "--format",
          "json",
        ],
        IDL_TIMEOUT_MS,
      );
    } catch (error) {
      failure = error;
    }
    await settle();
    try {
      run(process.execPath, [
        path.join(ROOT, "scripts/keeper/fetch-onchain-idl.cjs"),
        "--rpc",
        rpc,
        "--program",
        DEV_PROGRAM_ID,
        "--out",
        file,
      ]);
      if (isDeepStrictEqual(readJson(file), readJson(BUILD.idl))) {
        failure = null;
        break;
      }
      failure ??= new Error("The IDL on chain is not the one of this build");
    } catch (error) {
      failure ??= error;
    }
  }
  if (failure) throw failure;
  log("IDL published");
}

/** Each setup step reads what the one before it wrote, from an RPC node that may lag. */
const settle = () => sleep(2_000);

async function setUp(ctx) {
  const { config, manifest } = ctx;
  const initFile = path.join(ctx.tmp, "init.json");
  fs.writeFileSync(initFile, JSON.stringify(config.init));
  molpha(ctx, "init", "--config", initFile);
  log("protocol initialized");
  await settle();

  for (const plan of config.plans) {
    molpha(
      ctx,
      "plan",
      "add",
      "--plan-type",
      plan.planType,
      "--subscription-price",
      plan.subscriptionPrice,
      "--max-signers",
      plan.maxSigners,
      "--max-delegates",
      plan.maxDelegates,
      "--max-rounds",
      plan.maxRounds,
      ...(plan.privateApiEnabled ? ["--private-api-enabled"] : []),
    );
    log(`plan ${plan.planType}`);
    await settle();
  }

  await topUpOwners(ctx, manifest);
  registerMolphaSigner(ctx, manifest.molphaSigner);
  log("Molpha signer registered");
  await settle();

  const manifestFile = path.join(ctx.tmp, "nodes.json");
  fs.writeFileSync(
    manifestFile,
    JSON.stringify({
      ...manifest,
      programId: DEV_PROGRAM_ID,
      rpcUrl: undefined,
    }),
    { mode: 0o600 },
  );
  run(process.execPath, [
    path.join(ROOT, "scripts/register-nodes.js"),
    "--input",
    manifestFile,
    "--cluster",
    ctx.local ? "localnet" : "devnet",
    "--rpc",
    ctx.options.rpc,
    "--wallet",
    ctx.options.wallet,
  ]);
  log(`${manifest.nodes.length} nodes registered`);
  await settle();

  for (const gateway of config.gateways) {
    molpha(
      ctx,
      "gateway",
      "register",
      "--gateway-authority",
      gateway.authority,
      "--ip",
      gateway.ip,
      "--port",
      gateway.port,
    );
    log(`gateway ${gateway.authority}`);
  }
}

/** Members pay the rent of their own accounts, and a wipe returns that rent to the wallet. */
async function topUpOwners(ctx, manifest) {
  const tx = new Transaction();
  for (const owner of memberOwners(manifest)) {
    const lamports =
      OWNER_LAMPORTS - (await ctx.connection.getBalance(owner, "confirmed"));
    if (lamports > 0) {
      tx.add(
        SystemProgram.transfer({
          fromPubkey: ctx.wallet.publicKey,
          toPubkey: owner,
          lamports,
        }),
      );
    }
  }
  if (tx.instructions.length === 0) return;
  await sendAndConfirmTransaction(ctx.connection, tx, [ctx.wallet], {
    commitment: "confirmed",
  });
  log(`${tx.instructions.length} member owners topped up`);
}

const memberOwners = (manifest) =>
  [...manifest.nodes, manifest.molphaSigner].map(
    (member) => keypair(member.solana.secretKey).publicKey,
  );

function registerMolphaSigner(ctx, signer) {
  const authority = keypair(signer.solana.secretKey);
  const secpFile = path.join(ctx.tmp, "signer.sec");
  const walletFile = path.join(ctx.tmp, "signer.json");
  fs.writeFileSync(secpFile, signer.evm.privateKey.replace(/^0x/, ""), {
    mode: 0o600,
  });
  fs.writeFileSync(walletFile, JSON.stringify(signer.solana.secretKey), {
    mode: 0o600,
  });
  const pop = JSON.parse(
    molpha(
      ctx,
      "provider",
      "pop",
      "--secp-privkey-file",
      secpFile,
      "--authority",
      authority.publicKey.toBase58(),
    ),
  );
  molpha(
    ctx,
    "provider",
    "register",
    "--molpha-signer",
    "--authority-wallet",
    walletFile,
    "--p2p-key",
    signer.p2pKey ?? authority.publicKey.toBase58(),
    "--secp-pubkey",
    pop.secpPubkey,
    "--pop-sig-r",
    pop.popSigR,
    "--pop-sig-s",
    pop.popSigS,
  );
}

async function fund(ctx, recipient) {
  const { connection, mint, wallet } = ctx;
  const owner = new PublicKey(recipient);
  const to = getAssociatedTokenAddressSync(mint, owner);
  const from = getAssociatedTokenAddressSync(mint, wallet.publicKey);
  const tx = new Transaction().add(
    createAssociatedTokenAccountIdempotentInstruction(
      wallet.publicKey,
      to,
      owner,
      mint,
    ),
  );
  const usdc = FUND_USDC - ((await tokenBalance(connection, to)) ?? 0n);
  if (usdc > 0n) {
    tx.add(createTransferInstruction(from, to, wallet.publicKey, usdc));
  }
  const lamports = FUND_LAMPORTS - (await connection.getBalance(owner));
  if (lamports > 0) {
    tx.add(
      SystemProgram.transfer({
        fromPubkey: wallet.publicKey,
        toPubkey: owner,
        lamports,
      }),
    );
  }
  await sendAndConfirmTransaction(connection, tx, [wallet], {
    commitment: "confirmed",
  });
  log(`${recipient} topped up`);
}

/** Reads the deployment back with the new IDL and compares it with what was asked for. */
async function verify(ctx, slot, wiped) {
  const { config, connection, manifest, programId } = ctx;
  const program = new anchor.Program(
    readJson(BUILD.idl),
    new anchor.AnchorProvider(connection, new anchor.Wallet(ctx.wallet), {
      commitment: "confirmed",
    }),
  );
  const pda = (...seeds) =>
    PublicKey.findProgramAddressSync(
      seeds.map((seed) => Buffer.from(seed)),
      programId,
    )[0];
  const protocol = await program.account.protocolConfig.fetch(
    pda("molpha_config"),
  );
  const state = await program.account.registryState.fetch(
    pda("molpha_registry"),
  );
  const version = Number(state.currentVersion);
  const versionSeed = Buffer.alloc(4);
  versionSeed.writeUInt32LE(version);
  const registry = await program.account.registry.fetch(
    pda("molpha_registry", versionSeed),
  );

  const problems = [];
  const expect = (what, actual, wanted) => {
    if (String(actual) !== String(wanted)) {
      problems.push(`${what} is ${actual}, expected ${wanted}`);
    }
  };
  expect("authority", protocol.authority, ctx.wallet.publicKey);
  for (const [name, wanted] of Object.entries(config.init)) {
    if (name in protocol) expect(name, protocol[name], wanted);
  }
  expect("node count", registry.nodeCount, manifest.nodes.length);
  expect(
    "plans",
    (await program.account.plan.all()).length,
    config.plans.length,
  );
  expect(
    "gateways",
    (await program.account.gateway.all()).length,
    config.gateways.length,
  );
  if (problems.length > 0) throw new Error(problems.join("\n"));

  return {
    commit: process.env.DEPLOY_COMMIT || null,
    deployedAt: new Date().toISOString(),
    solana: {
      cluster: ctx.local ? "localnet" : "devnet",
      programId: DEV_PROGRAM_ID,
      slot,
      registryVersion: version,
      registryRoot: Buffer.from(state.root).toString("hex"),
      nodeCount: Number(registry.nodeCount),
      wiped,
    },
  };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  secretUrl = options.rpc;
  step("Checks");
  const ctx = await preflight(options);
  if (options.check) {
    console.log("\nReady. Nothing was sent.");
    return;
  }
  ctx.tmp = fs.mkdtempSync(path.join(os.tmpdir(), "molpha-dev-deploy-"));
  ctx.openBuffers = new Set();
  let down = false;
  try {
    step("Upload both builds");
    const wiperBuffer = await upload(ctx, "wiper", BUILD.wiper, ctx.wiper);
    const programBuffer = await upload(
      ctx,
      "program",
      BUILD.program,
      ctx.program,
    );
    if (ctx.extension > 0) {
      solana(ctx, "program", "extend", DEV_PROGRAM_ID, String(ctx.extension));
      await waitPast(ctx, await ctx.connection.getSlot("confirmed"));
      log(`program data extended by ${ctx.extension} bytes`);
    }

    step("Wipe the old state");
    down = true;
    const wiperSlot = await upgrade(
      ctx,
      "wiper",
      wiperBuffer,
      ctx.wiper,
      await ctx.connection.getSlot("confirmed"),
    );
    const wiped = await wipe({ ...ctx, authority: ctx.wallet, log });

    step("Deploy the new build");
    const slot = await upgrade(
      ctx,
      "program",
      programBuffer,
      ctx.program,
      wiperSlot,
    );

    step("Set up");
    await setUp(ctx);
    if (options.fund) await fund(ctx, options.fund);

    step("Verify");
    const record = await eventually(() => verify(ctx, slot, wiped));
    down = false;
    // Last: it is the one step whose failure leaves a working deployment.
    await publishIdl(ctx);
    fs.mkdirSync(path.dirname(options.record), { recursive: true });
    fs.writeFileSync(options.record, `${JSON.stringify(record, null, 2)}\n`);
    log(`registry version ${record.solana.registryVersion}`);
    log(`record: ${path.relative(process.cwd(), options.record)}`);
  } catch (error) {
    if (down) {
      console.error(
        "\nThe dev program is DOWN: the old state is going or gone and the new one is not complete. Run this again.",
      );
    }
    throw error;
  } finally {
    // An unused buffer holds several SOL of rent.
    for (const buffer of ctx.openBuffers) {
      if (!(await ctx.connection.getAccountInfo(new PublicKey(buffer)))) {
        continue;
      }
      try {
        solana(ctx, "program", "close", buffer);
      } catch {
        console.error(`Buffer ${buffer} was not closed; close it by hand.`);
      }
    }
    fs.rmSync(ctx.tmp, { recursive: true, force: true });
  }
}

main()
  // Explicitly: a websocket that web3.js keeps opening again would hold the finished process.
  .then(() => process.stdout.write("", () => process.exit()))
  .catch((error) => {
    console.error(`\nerror: ${error.message.replaceAll(secretUrl, "<rpc>")}`);
    process.exit(1);
  });
