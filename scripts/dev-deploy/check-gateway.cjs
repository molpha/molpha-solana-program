#!/usr/bin/env node
"use strict";

/**
 * Waits until a gateway serves the registry a redeploy created.
 *
 *   node scripts/dev-deploy/check-gateway.cjs <gateway url> <record.json> [timeout seconds]
 */

const fs = require("node:fs");

const [url, recordFile, timeout = "300"] = process.argv.slice(2);
const { solana } = JSON.parse(fs.readFileSync(recordFile, "utf8"));

async function get(path) {
  const response = await fetch(`${url.replace(/\/$/, "")}${path}`, {
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`${path} answers ${response.status}`);
  return (await response.json()).data;
}

async function problem() {
  try {
    const { programId } = await get("/v1/info");
    if (programId !== solana.programId) return `it serves program ${programId}`;
    const { registry } = await get("/v1/nodes");
    if (
      registry.version !== solana.registryVersion ||
      registry.nodeCount !== solana.nodeCount
    ) {
      return `its registry is version ${registry.version} with ${registry.nodeCount} nodes`;
    }
    return null;
  } catch (error) {
    return error.message;
  }
}

async function main() {
  const deadline = Date.now() + Number(timeout) * 1_000;
  for (;;) {
    const found = await problem();
    if (!found) break;
    if (Date.now() >= deadline)
      throw new Error(`The gateway is not ready: ${found}`);
    await new Promise((resolve) => setTimeout(resolve, 5_000));
  }
  console.log(
    `${url} serves registry version ${solana.registryVersion}, ${solana.nodeCount} nodes`,
  );
}

main().catch((error) => {
  console.error(`error: ${error.message}`);
  process.exit(1);
});
