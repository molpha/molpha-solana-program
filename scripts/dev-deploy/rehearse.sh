#!/usr/bin/env bash
# Runs redeploy.cjs twice against a throwaway local validator, with generated keys: from an empty
# program, then from the state the first run left. CI runs it on every pull request, because a change
# that breaks the setup would otherwise take dev down on merge.
#
# Needs what redeploy.cjs needs (see its header), `solana-test-validator`, and port 8899.
#
# EVM_VERIFIER_SOURCE=<checkout of molpha/evm-verifier> also runs mirror.cjs against a local anvil on
# port 8545. Not in CI.
set -euo pipefail

cd "$(dirname "$0")/../.."
program_id="$(node -p 'require("./scripts/dev-deploy/dev.json").programId')"
url=http://127.0.0.1:8899
if solana --url "$url" cluster-version > /dev/null 2>&1; then
  echo "Something already serves $url" >&2
  exit 1
fi

dir="$(mktemp -d)"
validator=""
anvil=""
cleanup() {
  if [ -n "$anvil" ]; then kill "$anvil" 2> /dev/null || true; fi
  if [ -n "$validator" ]; then
    kill "$validator" 2> /dev/null || true
    wait "$validator" 2> /dev/null || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT

solana-keygen new --silent --no-bip39-passphrase --outfile "$dir/admin.json" > /dev/null
admin="$(solana-keygen pubkey "$dir/admin.json")"

# The USDC mint of dev.json and an account of the admin holding 200 USDC.
node - "$dir" "$admin" <<'JS'
const fs = require("node:fs");
const { PublicKey } = require("@solana/web3.js");
const spl = require("@solana/spl-token");
const [dir, adminKey] = process.argv.slice(2);
const admin = new PublicKey(adminKey);
const mint = new PublicKey(require("./scripts/dev-deploy/dev.json").init.usdcMint);
const save = (name, address, data) =>
  fs.writeFileSync(
    `${dir}/${name}.json`,
    JSON.stringify({
      pubkey: address.toBase58(),
      account: {
        lamports: 10_000_000,
        data: [data.toString("base64"), "base64"],
        owner: spl.TOKEN_PROGRAM_ID.toBase58(),
        executable: false,
        rentEpoch: 0,
        space: data.length,
      },
    }),
  );
const mintData = Buffer.alloc(spl.MINT_SIZE);
spl.MintLayout.encode(
  {
    mintAuthorityOption: 1,
    mintAuthority: admin,
    supply: 200_000_000n,
    decimals: 6,
    isInitialized: true,
    freezeAuthorityOption: 0,
    freezeAuthority: PublicKey.default,
  },
  mintData,
);
save("mint", mint, mintData);
const tokenData = Buffer.alloc(spl.ACCOUNT_SIZE);
spl.AccountLayout.encode(
  {
    mint,
    owner: admin,
    amount: 200_000_000n,
    delegateOption: 0,
    delegate: PublicKey.default,
    delegatedAmount: 0n,
    state: 1,
    isNativeOption: 0,
    isNative: 0n,
    closeAuthorityOption: 0,
    closeAuthority: PublicKey.default,
  },
  tokenData,
);
save("usdc", spl.getAssociatedTokenAddressSync(mint, admin), tokenData);
JS

mkdir "$dir/accounts"
mv "$dir/mint.json" "$dir/usdc.json" "$dir/accounts/"
solana-test-validator --quiet --reset --ledger "$dir/ledger" --mint "$admin" \
  --upgradeable-program "$program_id" target/deploy/molpha.so "$admin" \
  --account-dir "$dir/accounts" > "$dir/validator.log" 2>&1 &
validator=$!
for _ in $(seq 60); do
  height="$(solana --url "$url" block-height 2> /dev/null || echo 0)"
  [ "$height" -ge 2 ] && break
  sleep 0.5
done

node scripts/generate-nodes.js --cluster localnet --rpc "$url" --wallet "$dir/admin.json" \
  --count 5 --output "$dir/generated.json" > /dev/null
node - "$dir/generated.json" <<'JS'
const fs = require("node:fs");
const file = process.argv[2];
const manifest = JSON.parse(fs.readFileSync(file, "utf8"));
manifest.nodes.forEach((node, i) => Object.assign(node, { ip: `10.0.0.${i + 1}`, port: 9000 }));
fs.writeFileSync(file, JSON.stringify(manifest));
JS
node scripts/dev-deploy/manifest.cjs "$dir/generated.json" "$dir/manifest.json"

for run in 1 2; do
  echo
  echo "######## run $run"
  node scripts/dev-deploy/redeploy.cjs --rpc "$url" --wallet "$dir/admin.json" \
    --manifest "$dir/manifest.json" --record "$dir/record.json"
done

echo
echo "######## keeper"
node cli/dist/index.js --rpc "$url" --program-id "$program_id" --idl target/idl/molpha.json \
  --wallet "$dir/admin.json" keeper --once --state-file "$dir/keeper.json"

if [ -n "${EVM_VERIFIER_SOURCE:-}" ]; then
  echo
  echo "######## mirror"
  if cast chain-id --rpc-url http://127.0.0.1:8545 > /dev/null 2>&1; then
    echo "Something already serves port 8545" >&2
    exit 1
  fi
  anvil --silent --port 8545 &
  anvil=$!
  for _ in $(seq 40); do
    cast chain-id --rpc-url http://127.0.0.1:8545 > /dev/null 2>&1 && break
    sleep 0.25
  done
  # The first account of anvil's public test mnemonic.
  key="$(cast wallet private-key "test test test test test test test test test test test junk")"
  for run in 1 2; do
    SOLANA_RPC_URL="$url" EVM_RPC_URL=http://127.0.0.1:8545 EVM_CHAIN_ID=31337 EVM_DEPLOYER_KEY="$key" \
      node scripts/dev-deploy/mirror.cjs evm --source "$EVM_VERIFIER_SOURCE" \
      --record "$dir/record.json" --previous "$dir/evm-record.json" --out "$dir/evm.json" \
      | tee "$dir/mirror.log"
    jq '{evm: .}' "$dir/evm.json" > "$dir/evm-record.json"
  done
  grep -q '^evm: kept ' "$dir/mirror.log" || { echo "The rerun did not keep the verifier" >&2; exit 1; }
fi
