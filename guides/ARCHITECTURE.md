# Architecture

How the program's accounts and instructions fit together. For the instruction list see the
[API reference](API_REFERENCE.md); for exact arguments and account constraints use the IDL built
from the same commit.

## Accounts and PDAs

| Account         | Seed prefix           | Additional seeds                                          |
| --------------- | --------------------- | --------------------------------------------------------- |
| Protocol config | `molpha_config`       | none                                                      |
| Registry state  | `molpha_registry`     | none                                                      |
| Registry        | `molpha_registry`     | version (`u32` LE)                                        |
| Member          | `molpha_member`       | member id (`u32` LE)                                      |
| Provider key    | `molpha_provider_key` | provider key id (`u32` LE)                                |
| Key claim       | `molpha_key_x`        | x coordinate of the member's key (32 bytes)               |
| Plan            | `molpha_plan`         | plan type byte                                            |
| Subscription    | `molpha_subscription` | subscriber owner                                          |
| Delegate        | `molpha_delegate`     | owner, delegate                                           |
| Feed            | `molpha_feed`         | `source_id` (32), `signatures_required` (`u8`), submitter |
| Gateway         | `molpha_gateway`      | gateway authority                                         |
| Epoch state     | `molpha_epoch`        | epoch index (`u64` LE)                                    |
| Ticket marker   | `molpha_ticket`       | `keccak("MOLPHA_TICKET_ID_V1" ‖ source_id ‖ k ‖ ts BE)`   |
| Punishment case | `molpha_punishment`   | evidence hash                                             |

Two token accounts are associated token accounts rather than PDAs, with the program enforcing
their addresses:

| Account            | Authority             | Holds                                                    |
| ------------------ | --------------------- | -------------------------------------------------------- |
| Protocol treasury  | `protocol_config` PDA | Subscription and x402 income, epoch pools, rewards, reserve |
| Node deposit vault | `registry_state` PDA  | Every node's security deposit, apart from revenue        |

## Node registry

A `Member` account is one registry member of any kind: a **node**, a **provider** (a data provider's
own signer) or the **Molpha signer**. Ids come from one counter in `RegistryState`, in registration
order, and are never reused; the Molpha signer is always id 0. `kind` says what the member is, and
`register_node`'s `endpoint` argument sets it: `Node { ip, port }`, `Provider { p2p_key }` or
`MolphaSigner { p2p_key }`.

| | Node | Provider | Molpha signer |
| --- | --- | --- | --- |
| Signs as | bit `slot` (0 to 63) of `node_bitmap` | `provider_key_id` | `provider_key_id` 1 |
| Key is in | every registry version | a `ProviderKey` | a `ProviderKey` |
| Deposit, rewards, slashing | yes | no | no |
| Leaves through `deactivate_node` | yes | yes | no |
| Changes its key with | `rotate_node_key` | `add_provider_key`, `revoke_provider_key` | the same two |

`claim_node_rewards`, `withdraw_node_deposit` and slashing take nodes only and refuse the other
kinds with `MemberKindMismatch`. One authority may run several members.

- A member joins in two steps. `register_node` creates the member, takes a node's deposit and claims
  the key; `activate_member` lets the key sign. Without an [admission delay](#admission-delay) both
  go in one transaction, which still fits a legacy packet.
- For a node, `activate_member`, `deactivate_node` and `rotate_node_key` each create an immutable
  `Registry` version `N+1`; so do a new `min_signers` and a punishment. A punishment whose guilty
  nodes have all left the registry already creates none. Provider changes never create one.
- `update_registry_policy` sets what a version is published with: `min_signers` and the redundancy
  buffer, both kept in `ProtocolConfig`. A new `min_signers` publishes a version, once there is a
  node. A new buffer alone waits for the next one (see
  [Registry root chain](#registry-root-chain)).
- A version's `min_signatures` is the quorum floor of every attestation and ticket that names it.
  After `min_signers` is raised, rounds of the previous version still pass at the old floor until its
  grace ends.
- Every version emits one `RegistryPublished` event, whichever instruction published it.
- A `Registry` version stores, for each node slot in order, the node's member id and its secp256k1
  signing key `(x, y)`, 68 bytes per slot. Verification reads node keys from the version a round
  names, so `submit_attestation` and `submit_ticket` take no per-node accounts.
- A version's account is a 64-byte header followed by room for 64 node slots, one per bit of
  `node_bitmap`. See [Registry snapshots](#registry-snapshots).
- `Member` accounts are permanent, so historical rounds and rewards can always be resolved. They
  hold a node's current key and the ids of a provider's active keys.
- A member registers a compressed secp256k1 key with a domain-separated Schnorr proof of possession
  over `keccak256("MOLPHA_NODE_POP_V1" ‖ program_id ‖ node_id)`. The key is stored as affine
  coordinates and reserved forever by a key-claim PDA. The verifier's hot path relies on this
  registration check.
- Deposits sit in the shared node deposit vault; each node's `locked_amount` tracks its share.

### Rotating a node's signing key

`rotate_node_key` replaces a node's signing key and publishes a registry version that names the new
one at the node's existing index. Three things authorize it:

- the **node authority**, as the transaction signer;
- the node's **current signing key**, which signs
  `keccak256("MOLPHA_NODE_KEY_ROTATION_V1" ‖ program_id ‖ node ‖ new_key_compressed)` in the
  aggregate Schnorr format;
- a **proof of possession by the new key** over the same digest, in the registration proof's form
  (`keccak256("MOLPHA_NODE_POP_V1" ‖ program_id ‖ digest)`). The coalition key is a plain sum of
  node keys, so a key installed without proving possession would let its owner cancel an honest
  node's key out of the sum.

The new key is reserved by a key-claim PDA like a registered one, so it is single-use, and the
retired key's claim stays: a retired key can never be registered or rotated in again. A node
rotates at most once per `max_settlement_delay_seconds`, and only while it is an active member.

Because a version keeps the key it was created with, nothing signed before a rotation stops
verifying after it. A round names its registry version, so an attestation or ticket is checked
against the key that signed it, and slashing evidence against a node that has since rotated still
convicts it. The key a node holds now is in its `Member` account; the key a version verifies it with is in that
version. The cost of this is that a rotated-out key still verifies under the versions that named it:
for the grace window when submitting attestations (`max_settlement_delay_seconds`, at most 7
days), and as slashing evidence until one more such window has passed (see Slashing). After that,
a key the node rotated away from, for example because it leaked, can no longer be used against
it.

A rotation publishes a version, so it changes the next version's address. A filing built against
the old address fails and has to be rebuilt; a rotation can delay a punishment this way but not
escape it, and only once per cooldown.

A frozen node cannot rotate: rotation is for active members. `activate_member` brings it back with
the key it was frozen with, and the owner can rotate once it is active again.

## Provider keys

An attestation names at most one provider key, by a permanent number: `provider_key_id`, `0` for
none. The number is in the signed message, so it cannot be swapped afterwards. Each key has a
`ProviderKey` account at the PDA of that number, with the member it belongs to, `(x, y)`,
`active_from`, `revoked_at` and its position in the provider log. Submitters pass that account when
the attestation names a key, and omit it otherwise.

A provider counts toward `signatures_required` like a node: a provider round is
`signatures_required - 1` nodes plus the provider. It is never selected, credited or slashed.

- **Validity is by the round's timestamp**, in whole seconds: the key verifies from `active_from`
  up to, and not including, `revoked_at`. There is no grace. A round stamped before the revocation
  keeps verifying after it.
- **Rotation is two steps.** `add_provider_key` adds a second key; it takes the provider's
  authority, a signature by the current key and a proof of possession by the new one, over the same
  digest as a node's rotation. Both keys then work, for as long as the mirrors and the signer need
  to follow. `revoke_provider_key` ends the old one. For a stolen key put both in one transaction.
- A provider has at most two active keys, and `revoke_provider_key` refuses the last one: leaving is
  `deactivate_node`, which revokes every active key at once. Only the provider's authority can do
  either. The Molpha signer cannot leave.
- Key ids are never reused, and a key's x coordinate stays claimed for good, as a node's does.

A `ProviderKey` account is never closed. It holds 105 bytes.

### The provider log

Provider changes do not touch the registry root. They have a hash chain of their own, in
`RegistryState`: `provider_log_seq` counts the entries and `provider_log_root` commits to all of
them. Every added key and every revocation appends one entry. Mirrors apply entries in order, and a
mirror that is behind on them still accepts registry syncs. The Molpha signer's registration is
entry 1. The encoding is in the same `docs/registry-sync.md`.

## Registry root chain

Solana is the only place the registry changes. Verifiers on EVM chains and Starknet mirror it, and
follow it through a chain of roots: each version's root commits to the previous root, the version,
its publication time, `min_signers` and every node key. The encoding is frozen and
specified in `docs/registry-sync.md` of `molpha-verifier`; this program calls that crate for it.

- `RegistryState` holds the current version and its root; the next version is always one more. `current_version` (offset 8, `u32` LE)
  and `root` (offset 12, 32 bytes) never move: nodes read them straight from the account.
  `next_member_id`, `next_provider_key_id` and the provider log are there too.
- Each `Registry` snapshot keeps its own `root` and `min_signatures`, next to its publication time
  (`active_from`) and keys. The previous root is in the previous snapshot. Snapshots are never
  closed, so a relayer can rebuild any version for a mirror that is behind.
- Every published version extends the chain, whichever instruction publishes it.
- A version that changes no key and not `min_signers` has no valid encoding and would stop every
  mirror for good. That is why a new buffer waits for one, and why the program refuses one with
  `EmptyRegistryVersion`.

### Starting the chain

The Molpha signer is the first member to register, as member 0 with provider key 1. Until it is
registered, `register_node` refuses every other member (`MolphaSignerMissing`). Every mirror requires
its signature on a sync. It cannot be cancelled or removed.

The first node starts the chain: version 1's previous root is the program's anchor value. Only
version 0, the empty registry `initialize` creates, has an all-zero root.

### What mirrors need from the registry

A mirror accepts a sync only from nodes that hold the same live key in its own version and in the
new one, and it needs about two thirds of the live nodes of its own version, never fewer than 3.
Nodes that leave or rotate do not count. So sync the mirrors before the next group of nodes leaves,
and keep at least 3 live nodes: a mirror that falls behind too many departures has to be deployed
again. The program does not check this.

## Admission delay

`set_admission_delay` sets how long a registration waits before the member can sign, from 0 (the
default) to 7 days. It limits what a stolen authority key can do, because a waiting member can be
seen and cancelled before it signs anything.

- `register_node` leaves every member `Pending` until `matures_at`: its key is in no version, in no
  `ProviderKey` and in no log entry. The deposit is locked and the key claimed already.
- Once the delay has passed, anyone can call `activate_member`; with a delay of 0 that is in the same
  transaction. The authority cannot call it earlier for a waiting member.
- Until it is activated, the member's owner or the authority can call `cancel_addition`; a cancelled
  node can withdraw its deposit at once.
- Raising the delay applies at once. Lowering it applies after the delay in force has passed, so a
  stolen key cannot switch it off. Members already waiting keep the time they were given.
- The delay covers new members only. Key changes need the member's own keys, and a reinstated
  node was admitted before.

## Plans, subscriptions and delegates

- The authority defines plans (`add_plan`, `update_plan`) with a price, a signer limit and a
  delegate limit.
- `subscribe` and `extend_subscription` pay monthly in USDC into the treasury.
- A subscription owner can add delegates up to the plan's `max_delegates`.
- Round quotas and delegate request limits are enforced by the gateway at admission. Nothing on
  chain consumes them.

## Publishing a round

`submit_attestation` creates the feed on first use and updates it afterwards. For each round it:

1. Rejects a stale or duplicate round for an existing feed (same source and quorum, timestamp not
   newer, registry not older) before any signature work, at about 17-20K CU.
2. Re-derives the selected node set from the registry snapshot and the round, matching the EVM
   `NodeGroupBitmapLib`.
3. Verifies the coalition Schnorr signature over a message that binds `source_id`, value,
   registry version, quorum, timestamp, node bitmap and provider key id.
4. Writes the value, node bitmap, provider key id, timestamp and registry version to the `Feed` account.

The signed value is 32 bytes. For a longer value (up to 256 bytes) the signers sign
`keccak256(raw_value)`, the submitter passes the preimage, and the feed records
`value_kind = Hash`.

### Coalition key

Every instruction that verifies an aggregate (`submit_attestation`, `submit_ticket`, and the
equivocation, commitment-reuse and unsolicited-signing evidence) also takes
`CoalitionKey { x, y }`: the affine sum of the signers' secp256k1 keys, which any library can
compute from the nodes' keys in the registry snapshot and the provider's key, in any order. It is unsigned and outside
the evidence hash. The
verifier checks it against its own sum instead of inverting that sum, which would cost about
138K CU. A wrong key fails with `InvalidCoalitionKey`.

## Epoch rewards

No account is written per round. Three flows cover income, measurement and payout.

### Income

All income lands in the treasury: subscriptions pay it, and it is the x402 `payTo`. Gateways hold
no funds, take no fee and earn no rewards. The permissionless `sweep_treasury_revenue` books
unswept income into the pool of the epoch open at cluster time and keeps `protocol_fee_bps` as
protocol reserve. `withdraw_protocol_reserve` lets the authority withdraw fees and slashing
proceeds, never pools or rewards.

The treasury ledger is `reward_liability` (sum of claimable rewards) + `pool_liability` (sum of
live pools) + `protocol_reserved`. Anything above it is unswept income.

`reward_per_signature` and `x402_round_base` are published x402 pricing inputs only; they are not
read on chain.

### Measurement

A round is a **ticket** when the big-endian `u64` prefix of
`keccak("MOLPHA_TICKET_V1" ‖ m ‖ s ‖ commitment)` is below its epoch's threshold `tau`. Anyone
may `submit_ticket`. The round must:

- fall inside the epoch window and arrive before `end + ticket_grace`;
- use a registry version created no later than its timestamp and still live then;
- carry, in the immediately preceding instruction, the dispatching gateway's Ed25519 signature
  over `keccak("MOLPHA_DISPATCH_V1" ‖ program_id ‖ source_id ‖ k ‖ version ‖ ts)`;
- verify in full, like a published round.

The round's whole selection is re-derived and counted in the epoch's `EpochState` as selected and
signed per node. Counters are keyed by an epoch roster of member ids, because registry positions
move between versions. A `TicketMarker` keyed by round identity `(source_id, k, ts)` stops the
same round counting twice; it can be closed once the epoch stops accepting tickets. The quorum floor
is the `min_signatures` of the registry version the ticket names, so a later policy change does not
invalidate pending tickets.

The round timestamp `ts` is in unix milliseconds. Epoch boundaries and chain clocks are in
seconds.

### Payout

After the ticket deadline anyone may `finalize_epoch`. Weights freeze, and the epoch two ahead is
created with `tau` rescaled toward `target_tickets_per_epoch` by at most 8x per step, from the
ticket count of the epoch being finalized.

- A node's weight is its sampled signature count, or zero when it has at least
  `min_availability_samples` selections and an inclusion rate below `min_availability_bps` of the
  network rate.
- `credit_epoch_rewards` adds `floor(pool · w / W)` to `Node.claimable_rewards`. Tombstoned nodes
  forfeit.
- `claim_node_rewards` withdraws.
- `close_epoch` waits one more epoch length, the inactivity evidence window, then rolls the
  residual into the open epoch.

### Sizing the first epochs

The two genesis epochs carry `initialize`'s `initial_tau`, which must be at least `TAU_MIN`
(2^32, a sampling probability of 2^-32). `u64::MAX` samples every round. Size it as
`2^64 · target_tickets_per_epoch / expected_rounds_per_epoch`. Because the controller moves the
threshold by at most 8x per epoch with a two-epoch lag, an unsized start makes every round of the
first epochs a ticket transaction.

## Slashing

`slash_offence` is permissionless and takes an `Offence`: equivocation, unsolicited signing,
commitment reuse, nonce reuse or inactivity. Proven evidence writes a `PunishmentCase` PDA seeded
by the evidence hash, so the same filing cannot replay.

Evidence against a superseded registry version has to be filed before one
`max_settlement_delay_seconds` window has passed since that version's grace ended
(`EvidenceExpired` after that). Evidence against the current version has no deadline. This bounds
how long a key a node rotated away from can still be used against it.

- Equivocation, unsolicited signing, commitment reuse and nonce reuse slash the guilty set,
  tombstone it and evict it into a successor registry. The filing's remaining accounts are the
  guilty nodes' `Member` accounts only, in ascending registry position, each checked against the member
  id at that position in the evidence registry. The other nodes' keys are read from that snapshot, so a
  full round costs no accounts and nonce-reuse evidence is checked against the key the snapshot
  recorded, whatever the node holds now. When an attestation in the evidence names a provider key,
  its `ProviderKey` is passed as `provider_key_a` or `provider_key_b`; a revoked one still proves
  what the nodes signed. A provider is never guilty.
- Inactivity freezes a node whose inclusion rate in a finalized epoch is below the availability
  floor, without taking principal. There is one case per node per epoch. `activate_member` restores
  the node after its freeze window, or earlier when called by the authority.

## Withdrawals

- `withdraw_node_deposit` releases a deactivated node's deposit after `withdrawable_at`, or the
  surviving balance of a tombstoned node after its punishment cooldown. Rewards use the separate
  `claim_node_rewards` path.
- `deactivate_gateway` immediately stops the gateway's dispatch signatures from admitting tickets.
  Gateway registration is bondless, and a deactivated identity cannot re-register.

## Limits

The figures come from
`cargo test -p molpha-tests --test suite <file> -- --nocapture` with `limits`, `compute_bench`,
`rotate_node_key` and `registry_allocation` as the file.
The `limits` and `registry_allocation` tests assert the sizes and the compute ceilings rather than
only reporting them.

### `submit_attestation`

| Signers | Compute units | Transaction bytes |
| ------- | ------------- | ----------------- |
| 5       | ~92K          | 558               |
| 10      | ~131K         | 558               |
| 15      | ~175K         | 558               |
| 20      | ~217K         | 558               |
| 30      | ~309K         | 558               |
| 64 and a provider | ~609K | 590             |

Node keys come from the registry snapshot, so the transaction does not grow with the coalition, and
a provider adds one account (32 bytes): it always fits a legacy packet. Compute is about 45K plus
8.6K per signer, so a full registry of 64 nodes and a provider fits one transaction. Set the compute
unit limit to cover the coalition you submit.

### `submit_ticket`

A ticket transaction also carries the gateway's Ed25519 dispatch instruction and one two-byte
roster-slot hint per selected node.

| Signers | Compute units (whole transaction) | Transaction bytes |
| ------- | --------------------------------- | ----------------- |
| 8       | ~128K                             | 864               |
| 12      | ~164K                             | 872               |
| 18      | ~218K                             | 884               |
| 20      | ~239K                             | 888               |

The size is 854 bytes plus 2 per selected node, and 32 more for a provider's key: at most 1,014
bytes, so any ticket fits a legacy packet. Every ticket write-locks its epoch's `EpochState`, which is acceptable at
the sampled rate.

### `rotate_node_key`

About 390K CU, against about 366K for `register_node` and 23K for `deactivate_node`. The
proof of possession is almost all of the cost; the snapshot copy is not: in a full 64-node registry
it measures ~395K. Set the compute unit limit to at least 500,000. The node owner pays the new
version's rent.

### `slash_offence`

A legacy transaction holds up to 8 guilty nodes when neither attestation names a provider. Each
provider key account adds 32 bytes, so it is 7 with one key and 6 with two different ones. For more,
use a version 0 transaction with an address lookup table: 20 guilty nodes take 737 bytes and about
540K CU.

### Registry snapshots

Every instruction that changes the node set publishes a new version. Its account always has room for
all 64 slots: 4,416 bytes, about 0.0117 SOL of rent (at 2,575 lamports per byte, December 2026).

Rent is not returned: versions are never closed. The publishing instruction creates the account
itself, since one instruction can create up to 10 KiB. Lamports sent to a version's address before
it exists do not block it; they stay in the account. A 65th node fails with `NodeCapExceeded`.

## Trust model and known limitations

The program is in beta and assumes a permissioned operator set and a Molpha-operated gateway.

**What the protocol authority can do**

- Change protocol configuration, plans and the registry redundancy policy.
- Admit nodes, provider signers and gateways: `register_node` (every kind) and `register_gateway`
  require its signature. New members wait out the [admission delay](#admission-delay), which starts
  at 0. It cannot change a member's key: `rotate_node_key` and `add_provider_key` need the member's
  own authority and its current key.
- Deactivate any gateway, and reinstate a frozen node before its freeze window ends. It cannot
  remove a node or a provider: a node leaves only by its owner's `deactivate_node` or by slashing
  evidence, a provider only by its own authority.
- Withdraw the protocol reserve (fees and slashing proceeds). It cannot withdraw epoch pools,
  credited rewards or node deposits.

On devnet the authority and the program's upgrade authority are single keys.

**Known limitations**

- `initialize` accepts only the program's upgrade authority, read from the upgradeable loader's
  ProgramData account, and makes it the protocol authority. A fresh deployment cannot be claimed
  by anyone else, but it must be initialized before the upgrade authority is revoked: an
  immutable program can never be initialized.
- The gateway's dispatch signature is the only thing binding a ticket to an admitted round.
- A coalition that forms a round's whole signer set can re-sign that round to re-roll its ticket
  lottery or to exclude a co-signer.
- Subscription quotas are enforced off chain by the gateway.

**What a consumer must still check**

A valid signature shows that a quorum of registered nodes signed a value. It does not replace
the consumer's own policy. Check the feed's owner and discriminator, the expected `source_id`,
submitter and quorum, the freshness of `timestamp`, and how `value` is encoded for your source.
See the [integration guide](INTEGRATION.md).
