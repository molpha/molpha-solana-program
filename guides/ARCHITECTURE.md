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
| Registry head   | `molpha_registry_head` | none                                                     |
| Registry root   | `molpha_registry_root` | version (`u32` LE)                                       |
| Admission policy | `molpha_admission`   | none                                                      |
| Pending addition | `molpha_pending`     | x coordinate of the member's key (32 bytes)               |
| Node            | `molpha_node`         | node owner                                                |
| Key claim       | `molpha_key_x`        | x coordinate of the node or provider key (32 bytes)       |
| Provider        | `molpha_provider`     | provider id (`u32` LE)                                    |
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

- `register_node`, `deactivate_node`, `reinstate_node`, `rotate_node_key`, a new `min_signers` in
  `update_config` and a punishment each create an immutable `Registry` version `N+1`. A punishment
  whose guilty nodes have all left the registry already creates none.
- `update_registry_policy` changes the redundancy buffer. Once the [root chain](#registry-root-chain)
  has started, the change waits for the next version instead of publishing one.
- A `Registry` version stores, for each member in order, the node account and the node's secp256k1
  signing key `(x, y)`, 96 bytes per member. Verification reads signer keys from the version a
  round names, so `submit_attestation` and `submit_ticket` take no per-signer accounts.
- A version's account is a 32-byte header followed by exactly its members, so it costs what its
  membership needs, and a registry holds up to 256 members: one per bit of a signer bitmap. See
  [Registry snapshots](#registry-snapshots) for how the larger ones are allocated.
- `Node` accounts are keyed by owner and are permanent, so historical rounds and rewards can
  always be resolved. `Node` holds the node's current key.
- A node registers a compressed secp256k1 key with a domain-separated Schnorr proof of possession
  over `keccak256("MOLPHA_NODE_POP_V1" ‖ program_id ‖ node_id)`. The key is stored as affine
  coordinates and reserved forever by a key-claim PDA. The verifier's hot path relies on this
  registration check.
- Deposits sit in the shared node deposit vault; each node's `locked_amount` tracks its share.

### Rotating a signing key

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
convicts it. The key a node holds now is in `Node`; the key a version verifies it with is in that
version. The cost of this is that a rotated-out key still verifies under the versions that named it:
for the grace window when submitting attestations (`max_settlement_delay_seconds`, at most 7
days), and as slashing evidence until one more such window has passed (see Slashing). After that,
a key the node rotated away from, for example because it leaked, can no longer be used against
it.

A rotation publishes a version, so it changes the next version's address. A filing built against
the old address fails and has to be rebuilt; a rotation can delay a punishment this way but not
escape it, and only once per cooldown.

`register_node`, `rotate_node_key`, `update_node_endpoint` and `deactivate_node` also serve provider
signers: they take an optional `node` and an optional `provider` account (exactly one). A provider is admitted like a node,
co-signed by the protocol authority, proving possession with the node PoP over its authority's node id,
and enters the registry's provider table at once (it signs at bit `64 + slot`); it locks no deposit,
since nothing slashes a provider.
`register_node`'s `endpoint` names the kind (`Node { ip, port }` or `Provider { p2p_key }`). The
rotation digest is bound to the member's account address, and a provider emits `ProviderRegistered` /
`ProviderKeyRotated` / `ProviderEjected` instead of the node events (see `docs/provider-accounts.md`).

A frozen node cannot rotate: rotation is for active members. `reinstate_node` brings it back with
the key it was frozen with, and the owner can rotate once it is active again.

## Registry root chain

Solana is the only place the registry changes. Verifiers on EVM chains and Starknet mirror it, and
follow it through a chain of roots: each version's root commits to the previous root, the version,
its publication time, `min_signers` and every node and provider key. The encoding is frozen and
specified in `docs/registry-sync.md` of `molpha-verifier`; this program calls that crate for it.

- `RegistryHead` holds the current version and root. `head_version` (offset 8, `u32` LE) and
  `head_root` (offset 12, 32 bytes) never move: nodes read them straight from the account.
- `RegistryRoot` keeps one version's root, previous root, publication time and `min_signers`, so a
  relayer can rebuild that version for a mirror that is behind. The keys come from the `Registry`
  snapshots. Like the snapshots, roots are never closed.
- Every instruction that publishes a version takes both accounts and extends the chain. The program
  derives their addresses, so a caller cannot publish around the chain.
- A version that changes no key and not `min_signers` has no valid encoding and would stop every
  mirror for good. That is why a buffer change is staged, and why the program refuses one with
  `EmptyRegistryVersion`.

### Starting the chain

1. Register the nodes.
2. `register_molpha_signer` puts the Molpha signer in the reserved provider slot 0 (bit 64). Every
   mirror requires its signature on a sync. It is the provider with id 0: its key rotates through
   `rotate_node_key`, and it cannot be removed.
3. `init_registry_head` starts the chain at the current version. It runs once.

Before step 3 versions are published without a root, and a mirror cannot be built on them.

### What mirrors need from the registry

A mirror accepts a sync only from nodes that hold the same live key in its own version and in the
new one, and it needs about two thirds of the live nodes of its own version, never fewer than 3.
Nodes that leave or rotate do not count. So sync the mirrors before the next group of nodes leaves,
and keep at least 3 live nodes: a mirror that falls behind too many departures has to be deployed
again. The program does not check this.

## Admission delay

`set_admission_delay` sets how long a registration waits before it enters the registry, from 0 (the
default) to 7 days. It limits what a stolen authority key can do, because a waiting member can be
seen and cancelled before it signs anything.

- With a delay of 0, `register_node` publishes the version at once.
- With a delay, `register_node` writes a `PendingAddition` and publishes nothing. The deposit is
  locked and the key claimed already. Once the delay has passed, anyone can call
  `activate_addition`. Until then the member's owner or the authority can call `cancel_addition`;
  a cancelled node can withdraw its deposit at once.
- Raising the delay applies at once. Lowering it applies after the delay in force has passed, so a
  stolen key cannot switch it off. Members already waiting keep the time they were given.
- The delay covers new members only. Key rotations need the member's own keys, and a reinstated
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
   registry version, quorum, timestamp and signer bitmap.
4. Writes the value, bitmap, timestamp and registry version to the `Feed` account.

The signed value is 32 bytes. For a longer value (up to 256 bytes) the signers sign
`keccak256(raw_value)`, the submitter passes the preimage, and the feed records
`value_kind = Hash`.

### Coalition key

Every instruction that verifies an aggregate (`submit_attestation`, `submit_ticket`, and the
equivocation, commitment-reuse and unsolicited-signing evidence) also takes
`CoalitionKey { x, y }`: the affine sum of the signers' secp256k1 keys, which any library can
compute from the signers' keys in the registry snapshot, in any order. It is unsigned and outside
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
signed per node. Counters are keyed by an epoch roster of `Node` PDAs, because registry positions
move between versions. A `TicketMarker` keyed by round identity `(source_id, k, ts)` stops the
same round counting twice; it can be closed once the epoch stops accepting tickets. An epoch pins
`min_signers` when it is created, so later config updates do not invalidate its pending tickets.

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
  guilty `Node` accounts only, in ascending registry position, each checked against the evidence
  registry's member at that position. The other signers' keys are read from that snapshot, so a
  full round costs no accounts and nonce-reuse evidence is checked against the key the snapshot
  recorded, whatever the node holds now.
- Inactivity freezes a node whose inclusion rate in a finalized epoch is below the availability
  floor, without taking principal. There is one case per node per epoch. `reinstate_node` restores
  the node after its freeze window, or earlier when called by the authority.

## Withdrawals

- `withdraw_node_deposit` releases a deactivated node's deposit after `withdrawable_at`, or the
  surviving balance of a tombstoned node after its punishment cooldown. Rewards use the separate
  `claim_node_rewards` path.
- `deactivate_gateway` immediately stops the gateway's dispatch signatures from admitting tickets.
  Gateway registration is bondless, and a deactivated identity cannot re-register.

## Limits

The figures come from
`cargo test -p molpha-tests --test suite limits compute_bench rotate_node_key registry_allocation -- --nocapture`.
The `limits` and `registry_allocation` tests assert the sizes and the compute ceilings rather than
only reporting them.

### `submit_attestation`

| Signers | Compute units | Transaction bytes |
| ------- | ------------- | ----------------- |
| 5       | ~89K          | 577               |
| 10      | ~132K         | 577               |
| 15      | ~178K         | 577               |
| 20      | ~220K         | 577               |
| 30      | ~303K         | 577               |

Signer keys come from the registry snapshot, so the transaction does not grow with the coalition
and always fits a legacy packet. Compute is the limit: about 45K plus 8.6K per signer. 96 signers
measure ~871K and 150 signers ~1.34M, so one attestation carries about 155 signers at most,
whatever the registry holds. Set the compute unit limit to cover the coalition you submit.

### `submit_ticket`

A ticket transaction also carries the gateway's Ed25519 dispatch instruction and one two-byte
roster-slot hint per selected node.

| Signers | Compute units (whole transaction) | Transaction bytes |
| ------- | --------------------------------- | ----------------- |
| 8       | ~128K                             | 883               |
| 12      | ~160K                             | 891               |
| 18      | ~214K                             | 903               |
| 20      | ~233K                             | 907               |

The size is 873 bytes plus 2 per signer (1,167 at 150 signers), so any coalition compute admits
fits a legacy packet. Every ticket write-locks its epoch's `EpochState`, which is acceptable at
the sampled rate.

### `rotate_node_key`

About 390K CU, against about 360K for `register_node` and 24K for `deactivate_node`; the root chain
adds about 15K to each instruction that publishes a version: the proof of
possession is almost all of the cost, and the snapshot copy is not. In a full 256-member registry
the whole transaction, with its two `extend_registry` instructions, measures ~419K. Set the
compute unit limit to at least 500,000. The node owner pays the new version's rent.

### Registry snapshots

Every instruction that changes the registry publishes a new version, in an account sized to its
records: `32 + 96 × members` bytes, where `members` counts the node table and the provider table
together (each segment's slots, holes included). Node and provider records are stored as two
compact tables, so a provider costs one record, never padding up to bit 64.

| Members | Account bytes | Rent    | `extend_registry` calls before the publishing instruction |
| ------- | ------------- | ------- | --------------------------------------------------------- |
| 12      | 1,184         | ~0.009  | none                                                      |
| 30      | 2,912         | ~0.021  | none                                                      |
| 106     | 10,208        | ~0.072  | none                                                      |
| 107     | 10,304        | ~0.073  | one                                                       |
| 213     | 20,480        | ~0.143  | one                                                       |
| 214     | 20,576        | ~0.144  | two                                                       |
| 256     | 24,608        | ~0.172  | two                                                       |

Rent is in SOL and is not returned: versions are never closed.

The runtime lets one instruction create or grow an account by at most 10 KiB, which is a snapshot
of 106 members. Up to that size the publishing instruction creates the account itself. Past it,
`extend_registry` allocates the next version first, 10 KiB per call, and the publishing instruction
adds the last 10 KiB. All of it fits one transaction.

`extend_registry` is permissionless and safe to call early or more often than needed. It only ever
touches the next version's account, it grows it no further than one member more than the current
version holds, and it is a no-op past that. The publishing instruction takes whatever has been
allocated, sizes it to the membership it ends with, and returns unneeded rent to its own payer. A
removal copies every current member before it drops one, so it needs the same room as a rotation
and ends smaller. Lamports sent to a version's address before it exists do not block it.

A publishing instruction that would have to grow the account by more than 10 KiB fails with
`RegistryNotAllocated`. A 257th member fails with `NodeCapExceeded`.

## Trust model and known limitations

The program is in beta and assumes a permissioned operator set and a Molpha-operated gateway.

**What the protocol authority can do**

- Change protocol configuration, plans and the registry redundancy policy.
- Admit nodes, provider signers and gateways: `register_node` (both kinds) and `register_gateway`
  require its signature. New members wait out the [admission delay](#admission-delay), which starts
  at 0. It cannot rotate a member's key: `rotate_node_key` needs the owner (or
  provider authority) and the member's own key.
- Deactivate any gateway, and reinstate a frozen node before its freeze window ends. It cannot
  remove a node: a node leaves only by its owner's `deactivate_node` or by slashing evidence.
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
