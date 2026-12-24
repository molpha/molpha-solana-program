#!/usr/bin/env node
"use strict";

/**
 * Brings a mirror verifier in line with the Solana dev registry that redeploy.cjs just set up:
 * deploys a fresh Verifier and registers the same nodes in the same order, so both chains hold the
 * same registry version with every node at the same index.
 *
 * It keeps the verifier of the previous record when that one was built from the same commit for this
 * very registry, by its root, and still answers with it: a rerun for the same Solana deployment. Every
 * redeploy of the registry has another root, also with the same nodes, because the root covers when
 * each version was published. A verifier of an earlier one could not follow the new root chain.
 *
 *   node scripts/dev-deploy/mirror.cjs evm|starknet --source <verifier checkout> \
 *     --manifest <json> --record <json> [--previous <json>] --out <json>
 *
 *   --record    what redeploy.cjs wrote; read only
 *   --previous  the last published deployment record, if there is one
 *   --out       gets this chain's entry of the record
 *
 * Environment:
 *   evm       EVM_RPC_URL, EVM_DEPLOYER_KEY (becomes the admin), EVM_CHAIN_ID (default 84532)
 *   starknet  STARKNET_RPC_URL, STARKNET_ACCOUNT_ADDRESS (becomes the admin), STARKNET_PRIVATE_KEY,
 *             STARKNET_ACCOUNT_TYPE (default oz)
 *
 * Needs forge and cast, or scarb 2.18 and sncast, on PATH.
 */

const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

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
      ...options,
      env: { ...process.env, ...options.env },
    });
  } catch (error) {
    const output = `${error.stdout ?? ""}\n${error.stderr ?? ""}`.trim();
    throw new Error(`${command} ${args[0]} failed:\n${output.slice(-3_000)}`);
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
  // `cast` appends a rounded form to large numbers: "5 [5e0]".
  const read = (address, call) =>
    Number(cast("call", address, call).split(" ")[0]);

  return {
    network: { chainId },
    state: (address) => ({
      version: read(address, "getRegistryVersion()(uint256)"),
      nodes: read(address, "getTotalNodes()(uint256)"),
    }),
    deploy() {
      const admin = run("cast", ["wallet", "address", "--private-key", key]);
      return field(
        run(
          "forge",
          [
            "create",
            "src/Verifier.sol:Verifier",
            "--broadcast",
            "--json",
            "--rpc-url",
            rpc,
            "--private-key",
            key,
            "--constructor-args",
            admin.trim(),
          ],
          { cwd },
        ),
        "deployedTo",
      );
    },
    addNodes(address, nodes) {
      // The script may only read files inside its own checkout.
      const file = path.join(cwd, ".dev-deploy-nodes.json");
      try {
        fs.writeFileSync(
          file,
          JSON.stringify({
            nodes: nodes.map((privateKey) => ({ evm: { privateKey } })),
          }),
          { mode: 0o600 },
        );
        run(
          "forge",
          [
            "script",
            "script/AddNode.s.sol",
            "--broadcast",
            "--slow",
            "--rpc-url",
            rpc,
          ],
          {
            cwd,
            env: {
              VERIFIER: address,
              PRIVATE_KEY: key,
              NODES_FILE: path.basename(file),
            },
          },
        );
      } finally {
        fs.rmSync(file, { force: true });
      }
    },
  };
}

function starknet(ctx) {
  const rpc = secret("STARKNET_RPC_URL");
  const key = secret("STARKNET_PRIVATE_KEY");
  const admin = env("STARKNET_ACCOUNT_ADDRESS");
  const cwd = ctx.source;
  const accounts = path.join(ctx.tmp, "accounts.json");
  const sncast = (globals, ...args) =>
    run("sncast", ["--json", ...globals, ...args, "--url", rpc], { cwd });
  const signed = ["--accounts-file", accounts, "--account", "dev"];

  let imported = false;
  const importAccount = () => {
    if (imported) return;
    const keyFile = path.join(ctx.tmp, "key");
    fs.writeFileSync(keyFile, key, { mode: 0o600 });
    sncast(
      ["--accounts-file", accounts],
      "account",
      "import",
      "--name",
      "dev",
      "--address",
      admin,
      "--type",
      env("STARKNET_ACCOUNT_TYPE", "oz"),
      "--private-key-file",
      keyFile,
      "--silent",
    );
    imported = true;
  };
  const read = (address, name) => {
    const response = field(
      sncast([], "call", "--contract-address", address, "--function", name),
      "response_raw",
    );
    // Either one felt, or the low half of a u256.
    return Number(BigInt(response[0]));
  };

  return {
    network: { chainId: "SN_SEPOLIA" },
    state: (address) => ({
      version: read(address, "get_registry_version"),
      nodes: read(address, "get_total_nodes"),
    }),
    deploy() {
      // Sepolia fails fee estimation for newer Sierra; see the repository's deploy_testnet.sh.
      if (!/^sierra: 1\.8\.0/m.test(run("scarb", ["--version"], { cwd }))) {
        throw new Error("The deploy needs Scarb 2.18 (Sierra 1.8.0) on PATH");
      }
      importAccount();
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
          admin,
          "--unique",
        ),
        "contract_address",
      );
    },
    addNodes(address, nodes) {
      importAccount();
      for (const privateKey of nodes) {
        const { calldata } = JSON.parse(
          run(
            process.execPath,
            [
              "scripts/add_node.mjs",
              "--verifier",
              address,
              "--private-key",
              withPrefix(privateKey),
              "--json",
            ],
            { cwd },
          ),
        );
        sncast(
          [...signed, "--wait"],
          "invoke",
          "--contract-address",
          address,
          "--function",
          "add_node",
          "--calldata",
          ...calldata,
        );
      }
    },
  };
}

function parseArgs([chain, ...argv]) {
  if (chain !== "evm" && chain !== "starknet") {
    throw new Error("The first argument is evm or starknet");
  }
  const options = { chain };
  const names = ["source", "manifest", "record", "previous", "out"];
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i].replace(/^--/, "");
    if (!names.includes(name) || !argv[i + 1]) {
      throw new Error(`Unknown or incomplete option ${argv[i]}`);
    }
    options[name] = path.resolve(argv[i + 1]);
  }
  for (const name of ["source", "manifest", "record", "out"]) {
    if (!options[name]) throw new Error(`Missing --${name}`);
  }
  return options;
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));

function main() {
  const options = parseArgs(process.argv.slice(2));
  const { nodes } = readJson(options.manifest);
  const keys = nodes.map((node) => node.evm.privateKey.replace(/^0x/, ""));
  secrets.push(...keys);
  const { registryVersion, registryRoot } = readJson(options.record).solana;
  if (!/^[0-9a-f]{64}$/.test(registryRoot ?? "")) {
    throw new Error("The Solana record has no registryRoot");
  }
  const commit = run("git", ["rev-parse", "HEAD"], {
    cwd: options.source,
  }).trim();
  const nodeSet = createHash("sha256")
    .update(nodes.map((node) => node.evm.publicKeyCompressed).join(","))
    .digest("hex");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "molpha-mirror-"));
  try {
    const chain = { evm, starknet }[options.chain]({
      source: options.source,
      tmp,
    });
    const matches = (address) => {
      const state = chain.state(address);
      return state.version === registryVersion && state.nodes === nodes.length;
    };

    const previous =
      options.previous && fs.existsSync(options.previous)
        ? readJson(options.previous)[options.chain]
        : undefined;
    let address = previous?.verifier;
    let reused = false;
    if (
      previous?.commit === commit &&
      previous.registryRoot === registryRoot &&
      previous.nodeSet === nodeSet &&
      previous.chainId === chain.network.chainId
    ) {
      try {
        reused = matches(address);
      } catch {
        // Gone or unreadable: deploy a new one.
      }
    }
    if (!reused) {
      address = chain.deploy();
      console.log(`${options.chain}: deployed ${address}`);
      chain.addNodes(address, keys);
      if (!matches(address)) {
        const state = chain.state(address);
        throw new Error(
          `The verifier is at registry version ${state.version} with ${state.nodes} nodes; Solana is at ${registryVersion} with ${nodes.length}`,
        );
      }
    }
    fs.writeFileSync(
      options.out,
      `${JSON.stringify({ ...chain.network, verifier: address, registryVersion, registryRoot, commit, nodeSet }, null, 2)}\n`,
    );
    console.log(
      `${options.chain}: ${reused ? "kept" : "ready"} ${address}, registry version ${registryVersion}, ${nodes.length} nodes`,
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
