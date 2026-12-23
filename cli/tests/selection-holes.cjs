const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const {
  deriveSignersBitmap,
  isVacant,
  liveSlots,
  nextRegistrySlot,
  registryNode,
  registrySlotOf,
} = require("../dist/lib/signing/attestation");

const hex = (bitmap) => bitmap.toString(16).padStart(64, "0");

/** A registry of `slots` slots whose live ones are the set bits of `liveHex`. */
function registryFromLive(liveHex) {
  // The shared file has bits from 64 up in some cases; no node has such a slot.
  const live = BigInt(`0x${liveHex}`) & ((1n << 64n) - 1n);
  const nodes = [];
  for (let slot = 0; live >> BigInt(slot) !== 0n; slot += 1) {
    const taken = ((live >> BigInt(slot)) & 1n) === 1n;
    nodes.push({
      memberId: taken ? slot + 100 : 0,
      x: new Uint8Array(32).fill(taken ? slot + 1 : 0),
      y: new Uint8Array(32),
    });
  }
  return { nodeCount: nodes.length, nodes };
}

// The same vectors the verifier crate pins (`molpha-verifier/tests/fixtures/selection_holes.vectors`).
test("selection over a registry with holes matches the shared vectors", () => {
  const lines = fs
    .readFileSync(
      path.join(__dirname, "fixtures", "selection_holes.vectors"),
      "utf8",
    )
    .trim()
    .split("\n");
  assert.equal(lines.length, 48);
  for (const line of lines) {
    const [liveHex, source, version, timestamp, required, buffer, expected] =
      line.split(" ");
    const registry = registryFromLive(liveHex);
    const got = deriveSignersBitmap(
      Buffer.from(source, "hex"),
      Number(version),
      registry.nodeCount,
      Number(required),
      Number(buffer),
      Number(timestamp),
      registry.nodes,
    );
    assert.equal(hex(got), expected, line);
  }
});

test("without holes the selection is the plain draw over the slots", () => {
  const registry = registryFromLive("00".repeat(30) + "0fff");
  const source = new Uint8Array(32).fill(7);
  const withNodes = deriveSignersBitmap(
    source,
    3,
    12,
    5,
    2,
    1_705_257_421_000,
    registry.nodes,
  );
  const without = deriveSignersBitmap(source, 3, 12, 5, 2, 1_705_257_421_000);
  assert.equal(hex(withNodes), hex(without));
});

test("slot helpers skip holes and find the lowest free slot", () => {
  const registry = registryFromLive("00".repeat(30) + "00b5"); // slots 0, 2, 4, 5, 7
  assert.deepEqual(liveSlots(registry), [0, 2, 4, 5, 7]);
  assert.equal(isVacant(registry.nodes[1]), true);
  assert.equal(nextRegistrySlot(registry), 1);
  assert.throws(() => registryNode(registry, 1), /is a hole/);

  assert.equal(registryNode(registry, 4).memberId, 104);
  assert.equal(registrySlotOf(registry, 104), 4);
  // Never the empty slot, whatever number it is asked for.
  assert.equal(registrySlotOf(registry, 0), -1);

  const full = registryFromLive("00".repeat(30) + "000f");
  assert.equal(nextRegistrySlot(full), 4);
});
