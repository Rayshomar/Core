# ERC-4337 feasibility: provisional assessment (2026-12-12)

## Question and evidence

Can the shared staked SAC, BBSC-reading PSC, P-256 signatures, and ballot-sized UserOps of [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) pass real bundler validation on target L2s? [FEAS-05](2026-10-11-security-ux-review.md#feas-05-erc-4337-validation-constraints) requires a chain and provider matrix. Public testnets are unavailable now. This assessment is **provisional**; it does not close FEAS-05 or establish production compatibility.

The [prototype](../../research/erc4337/README.md) supplies v0.7, v0.8 and v0.9 EntryPoint fixtures, direct `handleOps` tests, a JSON-RPC runner, and cases C1–C5. The account omits production Merkle membership and role checks; the board accepts opaque payloads without ballot verification; the paymaster simplifies budgets and deadlines. Its local tests ran through the EntryPoint on Osaka and Cancun. Anvil returned `-32601` for `eth_sendUserOperation`, because it is not a bundler. A reference bundler with ERC-7562 mempool tracing was not run. The [raw summary](../../research/erc4337/results/SUMMARY.md) records what remains unmeasured.

No public L2, NaaS provider, EntryPoint deployment, plan tier or public run date is recorded. The proposed first matrix is Base Sepolia and OP Sepolia with Alchemy and Pimlico; the actual `eth_supportedEntryPoints`, code at canonical addresses and provider behavior remain to be checked. Ethereum Sepolia P-256 and permissioned chains are also untested.

## Findings by case and FEAS-05 risk

| Case / risk | Evidence available | What is missing | Confidence |
|---|---|---|---|
| C1 heavily shared sender | Direct `handleOps` tests succeed. [Alchemy documents](https://www.alchemy.com/docs/wallets/reference/bundler-faqs) four parallel nonces for unstaked accounts and no fixed limit for staked accounts, subject to reputation rules. | 4/16/64 concurrent UserOps through each provider, inclusion and throttling; a SAC batch-size benchmark. | Low for target chains |
| C2 PSC reads BBSC storage | [ERC-7562 STO-033](https://eips.ethereum.org/EIPS/eip-7562) permits qualifying staked paymaster reads. Local direct EntryPoint tests execute the probe; Anvil's `-32601` is not a policy refusal. | Provider tracing acceptance and exact errors for staked and unstaked probes. | Low |
| C3 P-256 and WebAuthn | Direct `handleOps` tests pass with native and forced Solidity verification. The [local gas table](../../research/erc4337/results/local/handleops-gas.md) gives v0.8 raw P-256 197,249 and forced fallback 542,272 gas; WebAuthn 206,747 and fallback 582,788 gas, respectively. | Precompile presence and bundler validation allowance per chain, provider acceptance, transaction receipt gas and L1 data fee. | Medium for executable code, low for target chains |
| C4 ballot-sized calldata | v0.8 direct tests consumed 805,407 gas at 18,674 B and 1,215,491 gas at 28,890 B with nonzero payloads. | Provider UserOp size limits, 64/96/128 KiB outcomes, receipts and chain L1 fee. | Low for target chains |
| C5 validity windows | Direct tests cover expired and near `validUntil`; the PSC avoids `TIMESTAMP` during validation as [ERC-7562 OP-011](https://eips.ethereum.org/EIPS/eip-7562) requires. | Bundler minimum future window, clock drift and expiry behavior on target chains. | Low |

These gas figures include the local EntryPoint and prototype execution but exclude a production Merkle proof and real chain pricing. They are inputs for a fee-estimation model, not deployment budgets. No measured SAC batch size can be set from them. For C4, a 28,890-byte payload costs about 410,084 more local gas than an 18,674-byte payload at v0.8; L1 posting fees may materially change the comparison.

## Version and deployment assessment

[Alchemy's bundler FAQ](https://www.alchemy.com/docs/wallets/reference/bundler-faqs) currently documents v0.6–v0.8, a 0.1 ETH minimum stake on Base and Optimism Sepolia, and a one-day minimum unstake delay. [Pimlico Alto's self-host guide](https://docs.pimlico.io/references/bundler/self-host) lists v0.7–v0.9 capability and canonical addresses. Self-host capability is not proof that Pimlico's hosted endpoints expose v0.9 on the chosen networks. The newest version documented by both sources is therefore v0.8; [ADR-0074](../adr/0074-select-entrypoint-v08-provisionally.md) proposes it conditionally. The prototype's default 0.01 ETH stake is below Alchemy's documented minimum and must be overridden in public runs.

No BA-13 constraint is known to fail on a target provider, but none has passed the provider matrix. If C1, C2, C3 or C4 fails, the owner must decide whether to change provider or chain, change the SAC/PSC design, or defer that target. #29 and #31 must wait for that decision. Testnet acceptance, when obtained, will still be weaker evidence than mainnet acceptance. Provider policies, plan tiers and supported versions can change; recheck them before release. Forced-inclusion delay and timestamp drift are tracked separately under BA-10 and are outside this assessment.
