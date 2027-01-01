# Smart Contracts

How to build and test the contracts. **Design:** [Design.md](Design.md). **Function reference:** NatSpec in the sources (`forge doc`).

The [BBSC](src/BulletinBoard.sol) implements one-time configuration, an append-only DKG transcript, key publication, ballot submission, verification, tally and result attestations, partial decryption posts and terminal transitions. Its interface lives in [`src/interfaces/IBulletinBoard.sol`](src/interfaces/IBulletinBoard.sol). The board inherits the [Finishing interface](src/interfaces/IFinishing.sol) and deploys its [setup code](src/BoardSetup.sol) automatically. The shared configuration and party types live in [`src/interfaces/ElectionConfig.sol`](src/interfaces/ElectionConfig.sol).

The [SAC](src/SharedAccount.sol) verifies secp256k1, raw P-256 and WebAuthn UserOps. See [§3](Design.md#3-sac-smart-account-contract) for the deployment choice when a bundler rejects the P-256 precompile. Its tests use the [vendored v0.8 EntryPoint](../research/erc4337/vendor/v08) for local execution. They check storage accesses during validation. Hosted bundler admission remains part of the [FEAS-05 matrix](../research/erc4337/results/SUMMARY.md).

The [PSC](src/Paymaster.sol) reserves sponsorship across a bundle. Use the v0.8 paymaster address and gas fields with a 50,000–100,000 gas callback limit. The [tests](test/Paymaster.t.sol) cover the stake, deposit, DKG rounds, ballot and partial gates, and settlement.

## Requirements
- [Foundry](https://book.getfoundry.sh/) (`forge`, `cast`, `anvil`)
- Foundry dependencies are committed in the repository. The Safe fixture uses the Safe, proxy factory and transitive imports from `@safe-global/safe-contracts` 1.4.1 (`bf943f80fec5ac647159d26161446ac5d716a294`). The [upstream license](lib/safe-contracts/LICENSE) accompanies the unmodified subset. The module itself uses only the Safe module ABI.
- OpenZeppelin Contracts **v5.7.0** (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`): only its `contracts/` sources, `LICENSE` and `README.md`, imported as `@openzeppelin/contracts/...`. To upgrade, replace those files from the new release tag and update `foundry.lock`.

## Commands
```bash
forge build                 # compile
forge test                  # run tests (add -vvv for traces)
forge test --match-contract SharedAccountTest --evm-version cancun  # P-256 Solidity fallback
forge fmt                   # format
forge snapshot --match-test '^test_gas' --check   # omit --check to refresh
forge doc           # generate the NatSpec reference
anvil                       # local chain for development and end-to-end tests
script/encoding-vectors.sh ../test-vectors/encodings.json   # regenerate the encoding vectors (needs cast, jq)
script/ballot-type-vectors.sh ../test-vectors/ballot-types.json   # regenerate the ballot parameter vectors (needs cast, jq)
script/signature-vectors.sh   # regenerate ../test-vectors/signatures.json (needs forge, jq); deterministic, so git diff stays empty
# Merkle vectors (test/MerkleVectors.t.sol): regenerate with Node, see ../test-vectors/generate/merkle/README.md
```

## Deployment

Run `forge build` from `contracts/` with Foundry 1.8.5 before using [Deploy.s.sol](script/Deploy.s.sol). Keep the exact same build artifacts through installation and deployment. The module verifies their creation code hashes. Set `SOLIDITY_P256=true` throughout for the SAC variant that avoids probing the precompile.

### Local Anvil

Start a fresh `anvil --host 127.0.0.1` on the default port. The script uses the first two unlocked accounts as Safe owners and a third as Core operator. The [fixture](test/helpers/DeploymentExample.sol) contains synthetic election data for this smoke test only.

```bash
forge script script/Deploy.s.sol:DeployAnvil --sig 'run(address,address,address)' \
  0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 \
  0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC --sender 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC \
  --rpc-url http://127.0.0.1:8545 --unlocked --slow --broadcast -g 110
```

This installs EntryPoint v0.8, a two-of-two Safe and its module. It creates the PSC, funds one locked election and stakes the PSC and SAC. Check the printed addresses and the receipts in `broadcast/Deploy.s.sol/31337/run-latest.json`.

### Base Sepolia and OP Sepolia

Public deployment awaits the [provider matrix](../research/erc4337/results/SUMMARY.md) and [EntryPoint checks](../docs/adr/0074-select-entrypoint-v08-provisionally.md). Rehearse the stages locally with `forge test --match-contract TestnetScriptTest`. For a verified target, use the following command for each stage. It simulates by default. Add `--broadcast` only for the transaction stages after reviewing the simulation. Use the operator's keystore for `prepare()` and `deploy()`.

```bash
forge script script/Deploy.s.sol:DeployTestnet --sig "$STAGE" --rpc-url "$RPC_URL" --account "$KEYSTORE"
```

1. Set `VERIFIED_CHAIN_ID` to 84532 or 11155420, `ENTRY_POINT` and its verified runtime `ENTRY_POINT_CODEHASH`, and the `OPERATOR` address. Use an existing multisig `SAFE` or run `createSafe()` with verified `SAFE_SINGLETON`, `SAFE_FACTORY`, their respective `_CODEHASH` values, comma-separated `SAFE_OWNERS`, `SAFE_THRESHOLD` and `SAFE_SALT`. Set `SAFE` to the resulting proxy.
2. Run `run()`, record `DSC`, verify the deployed code, operator, treasury, EntryPoint and three pinned init code hashes, then have the owners execute the printed enablement call on the Safe.
3. Fund the Safe. Run `prepare()` once per module. Use the [DSC interface](src/interfaces/IElectionDeployer.sol) through the Safe to stake the PSC. Prepare and stake SACs in advance when required by the route.
4. Set `PLAN` to hex `abi.encode(ElectionPlan)` including the predicted SACs and the approved backend's messages per party. Set `BUDGET_WEI` to the estimated deposit. Run `preview()` and independently check the full plan and budget before the Safe executes the printed approval on the DSC.
5. Run `deploy()` to initialize and fund the predicted board. Check the `ElectionDeployed` event, registered roots and PSC balance before opening round zero. Stake any new SAC through the Safe before using it.

## Layout
```
src/       contracts
src/interfaces/  public contract interfaces and shared ABI types
test/      forge tests
script/    deployment scripts, encoding-vector generator
lib/       vendored forge-std, OpenZeppelin and Safe sources
```
