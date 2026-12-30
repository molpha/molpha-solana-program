const assert = require("node:assert/strict");
const { test } = require("node:test");
const { keccak_256 } = require("@noble/hashes/sha3.js");
const { PublicKey } = require("@solana/web3.js");

const config = require("../../scripts/dev-deploy/dev.json");

const DEVNET = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";

/** The canonical form of a source: keys sorted, no whitespace, no numbers. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const entries = Object.keys(value).sort();
    return `{${entries.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  assert.notEqual(typeof value, "number");
  return JSON.stringify(value);
}

// A mirror pins the two ids for its life: with a wrong one it could never sync.
for (const [name, offset] of [
  ["registrySource", "12"],
  ["providerLogSource", "44"],
]) {
  test(`${name} reads its root from the RegistryState of the dev program`, () => {
    const { id, document } = config.mirror[name];
    const [address] = PublicKey.findProgramAddressSync(
      [Buffer.from("molpha_registry")],
      new PublicKey(config.programId),
    );
    const { chain, commitment, read, decode } = document.inputs.registry;
    assert.equal(chain, DEVNET);
    assert.equal(commitment, "finalized");
    assert.equal(read.address, address.toBase58());
    assert.deepEqual(read.dataSlice, { offset, length: "32" });
    assert.deepEqual(decode.fields, { root: { offset, type: "bytes[32]" } });
    // Provider 0 is the Molpha signer, without which no mirror accepts a sync.
    assert.deepEqual(document.provenance, { provider: "0" });
    assert.deepEqual(document.transform, { ref: "registry.root" });
    assert.equal(document.output.type, "bytes32");
    assert.equal(
      id,
      `0x${Buffer.from(keccak_256(Buffer.from(canonical(document)))).toString("hex")}`,
    );
  });
}
