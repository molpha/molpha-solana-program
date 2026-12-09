#!/usr/bin/env node
// Writes the IDL a deployed program publishes on chain (`anchor idl init`, Program Metadata), so
// the keeper decodes accounts with the layout of the program it talks to and CI needs no Anchor
// toolchain.
//
// Reads only the canonical metadata account (no authority in its seeds), which only the program's
// upgrade authority can write; a non-canonical copy anyone could publish is never used.
//
// Usage: node scripts/keeper/fetch-onchain-idl.cjs --rpc <url> --program <id> --out <file>
"use strict";

const fs = require("fs");
const { address, createSolanaRpc } = require("@solana/kit");
const { fetchMetadataContent } = require("@solana-program/program-metadata");

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  if (i < 0 || i + 1 >= process.argv.length) {
    throw new Error(`missing --${name}`);
  }
  return process.argv[i + 1];
}

async function main() {
  const program = address(arg("program"));
  const out = arg("out");
  const rpc = createSolanaRpc(arg("rpc"));
  const content = await fetchMetadataContent(rpc, program, "idl", null);
  const idl = JSON.parse(content);
  if (!Array.isArray(idl.instructions) || !Array.isArray(idl.accounts)) {
    throw new Error("the published document is not an Anchor IDL");
  }
  fs.writeFileSync(out, JSON.stringify(idl, null, 2));
  console.log(
    `IDL of ${program}: ${idl.instructions.length} instructions, ${idl.accounts.length} accounts`,
  );
}

main().catch((error) => {
  console.error(`fetch-onchain-idl: ${error.message}`);
  process.exit(1);
});
