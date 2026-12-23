#!/usr/bin/env node
"use strict";

/**
 * Prepares the manifest the dev redeploy registers members from.
 *
 *   node scripts/dev-deploy/manifest.cjs <generated-nodes.json> <out.json>
 *
 * Keeps the node fields the setup needs, in their order, and adds a freshly generated Molpha signer if
 * the input has none. The output holds private keys: it is written with mode 0600, must stay outside
 * the repository, and is what goes into the DEV_DEPLOY_MANIFEST secret. Prints public keys only.
 */

const fs = require("node:fs");
const path = require("node:path");
const { Keypair } = require("@solana/web3.js");
const { generateKeypair } = require("../lib/evm-keypair");

const [input, output] = process.argv.slice(2);
if (!input || !output) {
  console.error(
    "Usage: node scripts/dev-deploy/manifest.cjs <generated-nodes.json> <out.json>",
  );
  process.exit(1);
}
const root = path.resolve(__dirname, "../..");
if (!path.relative(root, path.resolve(output)).startsWith("..")) {
  console.error("Write the output outside the repository: it holds keys.");
  process.exit(1);
}

const source = JSON.parse(fs.readFileSync(input, "utf8"));
const member = (record) => ({
  solana: {
    publicKey: record.solana.publicKey,
    secretKey: record.solana.secretKey,
  },
  evm: {
    address: record.evm.address,
    publicKeyCompressed: record.evm.publicKeyCompressed,
    privateKey: record.evm.privateKey.replace(/^0x/, ""),
  },
});

function freshSigner() {
  const owner = Keypair.generate();
  const evm = generateKeypair();
  return {
    solana: {
      publicKey: owner.publicKey.toBase58(),
      secretKey: [...owner.secretKey],
    },
    evm: {
      address: `0x${evm.address.toString("hex")}`,
      publicKeyCompressed: evm.publicKeyCompressed.toString("hex"),
      privateKey: evm.privateKey.toString("hex"),
    },
  };
}

const manifest = {
  nodes: source.nodes.map((record, i) => ({
    index: record.index ?? i,
    registrationSalt: record.registrationSalt,
    ip: record.ip,
    port: record.port,
    ...member(record),
  })),
  molphaSigner: source.molphaSigner
    ? { ...member(source.molphaSigner), p2pKey: source.molphaSigner.p2pKey }
    : freshSigner(),
};
fs.writeFileSync(output, JSON.stringify(manifest), { mode: 0o600 });
for (const node of manifest.nodes) {
  console.log(
    `node ${node.index}: ${node.solana.publicKey} ${node.ip}:${node.port}`,
  );
}
console.log(
  `Molpha signer: ${manifest.molphaSigner.solana.publicKey}${source.molphaSigner ? "" : " (new)"}`,
);
