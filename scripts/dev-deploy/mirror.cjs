#!/usr/bin/env node
"use strict";

/**
 * Deploys a verifier that mirrors the Solana dev registry which redeploy.cjs just set up. The verifier
 * starts as a copy of the finalized registry and provider log, and must show both of Solana's roots.
 *
 * It keeps the verifier of the previous record when that one was built from the same commit and still
 * holds this very registry: a rerun for the same Solana deployment. Every redeploy of the registry has
 * another root, also with the same nodes, because the root covers when each version was published. A
 * verifier of an earlier one could not follow the new root chain.
 *
 *   node scripts/dev-deploy/mirror.cjs evm|starknet --source <verifier checkout> \
 *     --record <json> [--previous <json>] [--config <json>] --out <json>
 *
 *   --record    what redeploy.cjs wrote; read only
 *   --previous  the last published deployment record, if there is one
 *   --config    default dev.json; `mirror` holds what the verifier pins for its life
 *   --out       gets this chain's entry of the record
 *
 * Environment:
 *   both      SOLANA_RPC_URL
 *   evm       EVM_RPC_URL, EVM_DEPLOYER_KEY, EVM_CHAIN_ID (default 84532)
 *   starknet  STARKNET_RPC_URL, STARKNET_ACCOUNT_ADDRESS, STARKNET_PRIVATE_KEY,
 *             STARKNET_ACCOUNT_TYPE (default oz)
 *
 * The deploying accounts only pay: a verifier has no owner. Needs forge and cast, or scarb 2.22 and
 * sncast, on PATH.
 */

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isDeepStrictEqual } = require("node:util");

// The longest command, a build or a deploy that waits for its transaction, takes a few minutes.
const COMMAND_TIMEOUT_MS = 10 * 60_000;
const READ_ATTEMPTS = 12;
const READ_PAUSE_MS = 10_000;

const secrets = [];

function env(name, fallback) {
  const value = process.env[name] || fallback;
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

function secret(name) {
  const value = env(name);
  secrets.push(value, value.replace(/^0x/, ""));
  return value;
}

const redact = (text) =>
  secrets.reduce((out, value) => out.replaceAll(value, "<redacted>"), text);

function run(command, args, options = {}) {
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      maxBuffer: 1 << 26,
      stdio: ["ignore", "pipe", "pipe"],
      timeout: COMMAND_TIMEOUT_MS,
      ...options,
      env: { ...process.env, ...options.env },
    });
  } catch (error) {
    const output = `${error.stdout ?? ""}\n${error.stderr ?? ""}`.trim();
    const reason = error.code === "ETIMEDOUT" ? "timed out" : "failed";
    throw new Error(
      `${command} ${args[0]} ${reason}:\n${output.slice(-3_000)}`,
    );
  }
}

/** The tools print progress around their JSON, which is one line or a block that ends the output. */
function field(output, name) {
  const lines = output.trim().split("\n");
  for (let i = lines.length - 1; i >= 0; i--) {
    if (!lines[i].startsWith("{")) continue;
    for (const text of [lines[i], lines.slice(i).join("\n")]) {
      try {
        const value = JSON.parse(text)[name];
        if (value !== undefined) return value;
      } catch {
        // not a whole JSON object
      }
    }
  }
  throw new Error(`No ${name} in the output:\n${output.slice(-2_000)}`);
}

/** Public RPCs answer from nodes that lag behind each other, so a read is repeated until it fits. */
function eventually(read) {
  for (let attempt = 1; ; attempt++) {
    try {
      return read();
    } catch (error) {
      if (attempt === READ_ATTEMPTS) throw error;
      Atomics.wait(
        new Int32Array(new SharedArrayBuffer(4)),
        0,
        0,
        READ_PAUSE_MS,
      );
    }
  }
}

const withPrefix = (hex) => (hex.startsWith("0x") ? hex : `0x${hex}`);

function evm(ctx) {
  const rpc = secret("EVM_RPC_URL");
  const key = withPrefix(secret("EVM_DEPLOYER_KEY"));
  const chainId = Number(env("EVM_CHAIN_ID", "84532"));
  const cwd = ctx.source;
  const cast = (...args) => run("cast", [...args, "--rpc-url", rpc]).trim();
  const actual = Number(cast("chain-id"));
  if (actual !== chainId) {
    throw new Error(`The RPC serves chain ${actual}, expected ${chainId}`);
  }
  const call = (address, ...args) =>
    cast("call", address, ...args).split(/\s+/);

  return {
    network: { chainId },
    roots: (address, { registry }) => ({
      registryRoot: call(
        address,
        "getRegistryRoot(uint256)(bytes32)",
        String(registry.version),
      )[0],
      providerLogRoot: call(address, "getProviderLog()(uint32,bytes32)")[1],
    }),
    deploy(file) {
      // The script may only read files inside its own checkout.
      const local = path.join(cwd, ".dev-deploy-mirror.json");
      try {
        fs.copyFileSync(file, local);
        const output = run(
          "forge",
          [
            "script",
            "script/Deploy.s.sol:Deploy",
            "--broadcast",
            "--json",
            "--rpc-url",
            rpc,
          ],
          {
            cwd,
            env: { PRIVATE_KEY: key, MIRROR_STATE: path.basename(local) },
          },
        );
        return field(output, "returns").verifier.value;
      } finally {
        fs.rmSync(local, { force: true });
      }
    },
  };
}

function starknet(ctx) {
  const rpc = secret("STARKNET_RPC_URL");
  const key = secret("STARKNET_PRIVATE_KEY");
  const account = env("STARKNET_ACCOUNT_ADDRESS");
  const cwd = ctx.source;
  const accounts = path.join(ctx.tmp, "accounts.json");
  const sncast = (globals, ...args) =>
    run("sncast", ["--json", ...globals, ...args, "--url", rpc], { cwd });
  const signed = ["--accounts-file", accounts, "--account", "dev"];

  const call = (address, name, ...calldata) =>
    field(
      sncast(
        [],
        "call",
        "--contract-address",
        address,
        "--function",
        name,
        ...(calldata.length > 0 ? ["--calldata", ...calldata] : []),
      ),
      "response_raw",
    );
  // A u256 is two felts, the low half first.
  const u256 = ([low, high]) =>
    `0x${((BigInt(high) << 128n) | BigInt(low)).toString(16).padStart(64, "0")}`;

  return {
    network: { chainId: "SN_SEPOLIA" },
    roots: (address, { registry }) => ({
      registryRoot: u256(
        call(address, "get_registry_root", String(registry.version)),
      ),
      // The entry count, then the root.
      providerLogRoot: u256(call(address, "get_provider_log").slice(1)),
    }),
    deploy(file) {
      // The sequencer refuses a declare with any other Sierra version as "Invalid contract class".
      if (!/^sierra: 1\.10\./m.test(run("scarb", ["--version"], { cwd }))) {
        throw new Error("The deploy needs Scarb 2.22 (Sierra 1.10) on PATH");
      }
      const calldata = run(
        process.execPath,
        ["scripts/constructor-calldata.mjs", file],
        { cwd },
      );
      const keyFile = path.join(ctx.tmp, "key");
      fs.writeFileSync(keyFile, key, { mode: 0o600 });
      sncast(
        ["--accounts-file", accounts],
        "account",
        "import",
        "--name",
        "dev",
        "--address",
        account,
        "--type",
        env("STARKNET_ACCOUNT_TYPE", "oz"),
        "--private-key-file",
        keyFile,
        "--silent",
      );
      run("scarb", ["--profile", "release", "build", "--package", "verifier"], {
        cwd,
      });
      return field(
        sncast(
          [...signed, "--wait"],
          "deploy",
          "--package",
          "verifier",
          "--contract-name",
          "Verifier",
          "--constructor-calldata",
          ...calldata.trim().split("\n"),
          "--unique",
        ),
        "contract_address",
      );
    },
  };
}

/** Writes the state the verifier starts at to `file`, once finalized Solana shows this deployment. */
function readMirrorState(ctx, config, solana, file) {
  const rpc = secret("SOLANA_RPC_URL");
  const { registrySource, providerLogSource, syncMaxAgeSeconds } =
    config.mirror;
  return eventually(() => {
    run(
      process.execPath,
      [
        "scripts/mirror-state.mjs",
        "--program",
        solana.programId,
        "--registry-source",
        registrySource.id,
        "--provider-log-source",
        providerLogSource.id,
        "--max-age",
        String(syncMaxAgeSeconds),
        "--out",
        file,
      ],
      { cwd: ctx.source, env: { SOLANA_RPC_URL: rpc }, timeout: 60_000 },
    );
    const state = readJson(file);
    const { version } = state.registry;
    // Before the slot of this deployment, the old registry is still there. It may have been changed
    // by hand since, but not lose a version.
    if (
      state.solana.slot <= solana.slot ||
      version < solana.registryVersion ||
      (version === solana.registryVersion &&
        state.solana.root !== withPrefix(solana.registryRoot))
    ) {
      throw new Error(
        `Finalized Solana at slot ${state.solana.slot} shows registry version ${version} with root ${state.solana.root}, not the version ${solana.registryVersion} just deployed`,
      );
    }
    return state;
  });
}

function parseArgs([chain, ...argv]) {
  if (chain !== "evm" && chain !== "starknet") {
    throw new Error("The first argument is evm or starknet");
  }
  const options = { chain, config: path.join(__dirname, "dev.json") };
  const names = ["source", "record", "previous", "config", "out"];
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i].replace(/^--/, "");
    if (!names.includes(name) || !argv[i + 1]) {
      throw new Error(`Unknown or incomplete option ${argv[i]}`);
    }
    options[name] = path.resolve(argv[i + 1]);
  }
  for (const name of ["source", "record", "out"]) {
    if (!options[name]) throw new Error(`Missing --${name}`);
  }
  return options;
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));

function main() {
  const options = parseArgs(process.argv.slice(2));
  const config = readJson(options.config);
  const { solana } = readJson(options.record);
  if (!/^[0-9a-f]{64}$/.test(solana.registryRoot ?? "")) {
    throw new Error("The Solana record has no registryRoot");
  }
  // The two sources read accounts of this program only.
  if (solana.programId !== config.programId) {
    throw new Error("The record and the configuration name different programs");
  }
  const commit = run("git", ["rev-parse", "HEAD"], {
    cwd: options.source,
  }).trim();

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "molpha-mirror-"));
  try {
    const ctx = { source: options.source, tmp };
    const chain = { evm, starknet }[options.chain](ctx);
    const file = path.join(tmp, "mirror-state.json");
    const state = readMirrorState(ctx, config, solana, file);
    const { root, providerLogRoot } = state.solana;
    const checkRoots = (address) => {
      const found = chain.roots(address, state);
      if (
        found.registryRoot !== root ||
        found.providerLogRoot !== providerLogRoot
      ) {
        throw new Error(
          `The verifier ${address} has the roots ${found.registryRoot} and ${found.providerLogRoot}; Solana has ${root} and ${providerLogRoot}`,
        );
      }
    };

    const previous =
      options.previous && fs.existsSync(options.previous)
        ? readJson(options.previous)[options.chain]
        : undefined;
    let address = previous?.verifier;
    let reused = false;
    if (
      previous?.commit === commit &&
      previous.chainId === chain.network.chainId &&
      previous.registryRoot === root.slice(2) &&
      isDeepStrictEqual(previous.config, state.config)
    ) {
      try {
        checkRoots(address);
        reused = true;
      } catch {
        // Gone, unreadable or behind: deploy a new one.
      }
    }
    if (!reused) {
      address = chain.deploy(file);
      console.log(`${options.chain}: deployed ${address}`);
      eventually(() => checkRoots(address));
    }
    const entry = {
      ...chain.network,
      verifier: address,
      registryVersion: state.registry.version,
      registryRoot: root.slice(2),
      providerLogRoot: providerLogRoot.slice(2),
      config: state.config,
      commit,
    };
    fs.writeFileSync(options.out, `${JSON.stringify(entry, null, 2)}\n`);
    console.log(
      `${options.chain}: ${reused ? "kept" : "ready"} ${address}, registry version ${entry.registryVersion}, ${state.providerLog.length} provider log entries`,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

try {
  main();
} catch (error) {
  console.error(`error: ${redact(error.message)}`);
  process.exit(1);
}
