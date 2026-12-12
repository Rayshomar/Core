# ERC-4337 case matrix: evidence status

As of 2026-12-12, public testnet operation is unavailable. No public chain, provider, or EntryPoint-version cell has been run. There are no public deployment addresses, transaction hashes, provider error codes, plan tiers, or receipt gas values. Do not interpret the local files as NaaS acceptance.

| Case | Local evidence | Public L2 × provider × version | Required rerun |
|---|---|---|---|
| C1 shared sender, 4/16/64 | Direct `handleOps` tests only | Unmeasured | Staked and unstaked, each refusal twice |
| C2 board storage read | Direct `handleOps`; Anvil `eth_sendUserOperation` returned `-32601` (no bundler) | Unmeasured | Staked and unstaked probe, each refusal twice |
| C3 P-256 and WebAuthn | Local precompile vector and direct gas table | Unmeasured | Native and fallback, on-chain receipts |
| C4 18,674–131,072 B | Direct 18,674/28,890 B gas table | Unmeasured | Every size, receipt and L1 fee if reported |
| C5 `validUntil` | Direct `handleOps` tests | Unmeasured | Expired and near window; redeploy for near window |

The local measurements are in [handleops-gas.md](local/handleops-gas.md); the two raw local RPC files are [C2](local/C2-staked-0.json) and [C3](local/C3-precompile-0.json). No provider refusal or acceptance has been observed. The [FEAS-05 report](../../../docs/reviews/2026-12-12-erc4337-feasibility.md) distinguishes specifications, local execution, and missing field measurements.

## Resume the public matrix

Use Base Sepolia and OP Sepolia, plus Pimlico and Alchemy, if both offer usable testnet endpoints at execution time. These two OP Stack networks give a controlled first comparison; add Arbitrum Sepolia to test a different rollup stack if funded. Record provider plan tiers and run dates. Before deployment, query `eth_supportedEntryPoints` on each actual bundler endpoint and `eth_getCode` at each advertised canonical EntryPoint; do not infer deployment from documentation alone.

For every supported chain × provider × EntryPoint version, deploy the fixture with `STAKE_WEI` at or above that provider's current minimum and at least its unstake delay, populate addresses from `results/deployment.json`, set `RESULTS_DIR=results/<chain>/<provider>/<entrypoint>`, and run `./run-matrix.sh` from `research/erc4337`. Repeat every refusal at least once. Preserve exact JSON-RPC code and message, receipt gas, chain-reported L1 fee, deployment address and transaction hashes. C5-near needs a fresh deployment because its window is 120 seconds. Scrub credentials and credential-bearing URLs from results before committing. The complete environment variable list and funding estimate are in [issue #25](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/25#note_3421).

Revisit the [proposed EntryPoint ADR](../../../docs/adr/0074-select-entrypoint-v08-provisionally.md) after the matrix. A provider or chain refusal may change the version or require a new design decision.
