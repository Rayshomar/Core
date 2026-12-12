# ERC-4337 feasibility harness (FEAS-05)

This standalone Foundry project supports [issue #25](../../docs/reviews/2026-10-11-security-ux-review.md#feas-05-erc-4337-validation-constraints). It tests the shared account, storage-reading paymaster, P-256 paths, ballot-sized calldata and `validUntil` windows before production SAC/PSC work. It is outside `contracts/` and the root Cargo workspace.

The `vendor/v07`, `vendor/v08` and `vendor/v09` trees contain the official [eth-infinitism/account-abstraction](https://github.com/eth-infinitism/account-abstraction) EntryPoint `core/`, `interfaces/` and `utils/` sources at release tags `v0.7.0` (`7af70c8993a6f42973f520ae0752386a5032abe7`), `v0.8.0` (`4cbc06072cdc19fd60f285c5997f4f7f57a588de`) and `v0.9.0` (`b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`). Their GPL-3.0 license is in `vendor/LICENSE`. The prototype uses the repository's OpenZeppelin pin and Solidity `0.8.37`. `via_ir` is enabled for the scripts' JSON encoding. Local tests use the Osaka EVM so `0x100` has P-256; `forge test --evm-version cancun` exercises the Solidity fallback when the precompile is absent.

The runner is plain Node.js instead of a separate Rust or TypeScript package: Foundry builds and signs each version's UserOp, while Node only sends JSON-RPC requests and saves responses. This keeps the prototype on one signing implementation and needs no additional package lockfile.

## Simplifications

- `ProtoAccount` binds a leaf to its signature kind and credential but omits Merkle membership, role checks and the production credential schema. It permits only `execute(board, submitBallot(leaf, data))`, checks the signed leaf against the call, and uses `uint192(keccak256(leaf))` as nonce key.
- `ProtoBoard` has only an open/closed phase, registered accounts, a per-leaf allowance and a calldata event. It does not verify the payload as a ballot.
- The normal `ProtoPaymaster` reads the board's phase and counter during validation, tracks sponsored calls, returns a configured `validUntil` without reading `block.timestamp`, and charges actual gas in `postOp`. For C2, two `probeOnly` instances isolate the board read: one staked, one unstaked. They return empty context and do not read mutable paymaster storage, so [EREP-050 and STO-031](https://eips.ethereum.org/EIPS/eip-7562) do not confound the STO-033 check.
- Raw P-256 and WebAuthn use OpenZeppelin. The forced WebAuthn Solidity path is a minimal independent check for gas measurement, not a production verifier. Its fixture has UP and UV flags and a signed challenge, but omits registration and origin policy.
- Forge `handleOps` tests check on-chain behavior. They do not apply ERC-7562 mempool tracing rules. The next task runs the same cases through real bundlers.

## Build and local checks

Requires Foundry with Solidity `0.8.37` and Node.js 20 or later. From this directory:

```bash
forge fmt --check
forge build
forge test -vv
forge test --evm-version cancun
node --check runner.mjs
bash -n run-matrix.sh
```

`test/Proto.t.sol` calls the official EntryPoint `handleOps` for all three versions. It covers secp256k1, raw P-256, WebAuthn, forced Solidity verification, wrong leaf and nonce key, closed phase, exhausted allowance, expired `validUntil`, the C2 board-read probe, and payloads of 18,674 and 28,890 bytes. The direct EntryPoint gas measurements are in [results/local/handleops-gas.md](results/local/handleops-gas.md).

## Deploy and run one case

Use a disposable, funded testnet account. Copy `.env.example` to `.env`, fill required values, and load it with `set -a; . ./.env; set +a`. `.env`, build artifacts and broadcast caches are ignored by Git. Keys and provider URLs stay in the environment.

1. Select `ENTRYPOINT_VERSION=7`, `8` or `9`. On public chains, set `ENTRYPOINT_ADDRESS` to the canonical deployment for that version; verify it independently before funding the fixture. Omit it only for a local chain, where the script deploys the vendored EntryPoint. Deploy with `forge script script/Deploy.s.sol:Deploy --rpc-url "$CHAIN_RPC_URL" --broadcast --slow`.
2. Read `results/deployment.json` and set `ACCOUNT_ADDRESS`, `UNSTAKED_ACCOUNT_ADDRESS`, `FALLBACK_ACCOUNT_ADDRESS`, `PAYMASTER_ADDRESS`, `PROBE_PAYMASTER_ADDRESS`, `UNSTAKED_PAYMASTER_ADDRESS`, `EXPIRED_PAYMASTER_ADDRESS`, `NEAR_PAYMASTER_ADDRESS` and `BOARD_ADDRESS`. The script registers accounts and funds/stakes the relevant entities. `STAKE_WEI`, `DEPOSIT_WEI` and `BUDGET_WEI` override defaults. Size them for the chain and case count; defaults are only a local starting point. `results/deployment.json` is generated and ignored.
3. Run `CASE_ID=C2-staked node runner.mjs`. Foundry builds and signs the UserOp; Node sends it to `BUNDLER_RPC_URL` using the [ERC-7769 RPC shape](https://eips.ethereum.org/EIPS/eip-7769), polls the receipt, fetches the transaction receipt, and writes the request, response or error, gas and any chain-specific `l1Fee` to `results/local/`. It also records `eth_supportedEntryPoints`. Set `RESULTS_DIR` to a provider-specific directory for the public matrix. For high-fee chains, override `MAX_FEE_PER_GAS_WEI` and `MAX_PRIORITY_FEE_PER_GAS_WEI`; `CALL_GAS_LIMIT`, `VERIFICATION_GAS_LIMIT` and `PRE_VERIFICATION_GAS` override case defaults.

Run the whole matrix with `./run-matrix.sh`, once per chain, bundler and EntryPoint fixture:

| Case | Probe |
|---|---|
| C1 | 4, 16 and 64 concurrent UserOps from one shared sender, staked and unstaked; distinct nonce keys |
| C2 | Board storage reads by a staked and an unstaked probe paymaster |
| C3 | Known `eth_call` vector at `0x100`; raw P-256, forced Solidity P-256 and WebAuthn UserOps |
| C4 | 18,674 B, 28,890 B, 64 KiB, 96 KiB and 128 KiB payloads, recording provider refusal |
| C5 | Expired and near-future `validUntil` windows |

The 120-second `nearPaymaster` window starts at deployment. Run C5-near promptly or redeploy it. Fund the paymaster deposit for the sum of all pending UserOps in a C1 batch. C1 uses separate signer key offsets for its three concurrency sizes and sends each batch concurrently. C4 payload bytes are nonzero to approximate encrypted ballot calldata cost. A response hash indicates mempool admission; check the receipt and board event before calling a vote included.

## Local outcome for task #118

The direct `handleOps` suite passed on v0.7, v0.8 and v0.9. Anvil returned a valid result for the `0x100` vector, recorded in `results/local/C3-precompile-0.json`. A local `eth_sendUserOperation` request returned JSON-RPC `-32601 Method not found`, recorded in `results/local/C2-staked-0.json`: Anvil is an execution node, not a reference bundler. No reference bundler with full ERC-7562 validation was configured in this session, so no local mempool-rule acceptance claim is made. The public provider matrix remains task #119.
