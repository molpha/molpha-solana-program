const assert = require("node:assert/strict");
const { test } = require("node:test");
const { registryNodes } = require("../dist/lib/registry");
const { registryNode } = require("../dist/lib/signing/attestation");

test("only the slots in use are read from a decoded registry, in slot order", () => {
  // As the account coder returns them: byte arrays, and a record for each of the 64 slots.
  const nodes = Array.from({ length: 64 }, (_, slot) => ({
    memberId: slot < 3 ? [slot, 3, 2, 1] : [0, 0, 0, 0],
    x: Array(32).fill(slot < 3 ? 0x40 + slot : 0),
    y: Array(32).fill(slot < 3 ? 0x80 + slot : 0),
  }));
  const used = registryNodes({ nodeCount: 3, nodes });
  assert.equal(used.length, 3);
  used.forEach((node, slot) => {
    assert.equal(node.memberId, 0x0102_0300 + slot);
    assert.deepEqual(node.x, new Uint8Array(32).fill(0x40 + slot));
    assert.deepEqual(node.y, new Uint8Array(32).fill(0x80 + slot));
  });
  assert.deepEqual(registryNodes({ nodeCount: 0, nodes }), []);
  assert.equal(
    registryNode({ nodeCount: 3, nodes: used }, 2).memberId,
    0x0102_0302,
  );
});

test("the admission delay in force follows the program: a lower one applies only once due", () => {
  const { admissionDelayAt } = require("../dist/lib/registry");
  const policy = (delaySeconds, nextDelaySeconds, nextEffectiveAt) => ({
    delaySeconds,
    nextDelaySeconds,
    nextEffectiveAt,
  });
  assert.equal(admissionDelayAt(policy(60, 0, 0), 1e9), 60);
  assert.equal(admissionDelayAt(policy(60, 5, 200), 199), 60);
  assert.equal(admissionDelayAt(policy(60, 5, 200), 200), 5);
  assert.equal(admissionDelayAt(policy(60, 0, 200), 200), 0);
});
