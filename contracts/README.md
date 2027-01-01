# Smart Contracts

How to build and test the contracts. **Design:** [Design.md](Design.md). **Function reference:** NatSpec in the sources (`forge doc`).

The [BBSC](src/BulletinBoard.sol) implements one-time configuration, an append-only DKG transcript, key publication, ballot submission, verification, tally and result attestations, partial decryption posts and terminal transitions. Its interface lives in [`src/interfaces/IBulletinBoard.sol`](src/interfaces/IBulletinBoard.sol). The board inherits the [Finishing interface](src/interfaces/IFinishing.sol) and deploys its [setup code](src/BoardSetup.sol) automatically. The shared configuration and party types live in [`src/interfaces/ElectionConfig.sol`](src/interfaces/ElectionConfig.sol).

The [SAC](src/SharedAccount.sol) verifies secp256k1, raw P-256 and WebAuthn UserOps. See [§3](Design.md#3-sac-smart-account-contract) for the deployment choice when a bundler rejects the P-256 precompile. Its tests use the [vendored v0.8 EntryPoint](../research/erc4337/vendor/v08) for local execution. They check storage accesses during validation. Hosted bundler admission remains part of the [FEAS-05 matrix](../research/erc4337/results/SUMMARY.md).

The [PSC](src/Paymaster.sol) reserves sponsorship across a bundle. Use the v0.8 paymaster address and gas fields with a 50,000–100,000 gas callback limit. The [tests](test/Paymaster.t.sol) cover the stake, deposit, DKG rounds, ballot and partial gates, and settlement.

## Requirements
- [Foundry](https://book.getfoundry.sh/) (`forge`, `cast`, `anvil`)
- `lib/forge-std` and `lib/openzeppelin-contracts` are committed in the repository (they are not submodules), so no extra step is needed.
- OpenZeppelin Contracts **v5.7.0** (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`): only its `contracts/` sources, `LICENSE` and `README.md`, imported as `@openzeppelin/contracts/...`. To upgrade, replace those files from the new release tag and update `foundry.lock`.

## Commands
```bash
forge build                 # compile
forge test                  # run tests (add -vvv for traces)
forge test --match-contract SharedAccountTest --evm-version cancun  # P-256 Solidity fallback
forge fmt                   # format
forge snapshot              # gas snapshots
forge doc           # generate the NatSpec reference
anvil                       # local chain for development and end-to-end tests
script/encoding-vectors.sh ../test-vectors/encodings.json   # regenerate the encoding vectors (needs cast, jq)
script/ballot-type-vectors.sh ../test-vectors/ballot-types.json   # regenerate the ballot parameter vectors (needs cast, jq)
script/signature-vectors.sh   # regenerate ../test-vectors/signatures.json (needs forge, jq); deterministic, so git diff stays empty
# Merkle vectors (test/MerkleVectors.t.sol): regenerate with Node, see ../test-vectors/generate/merkle/README.md
```

## Layout
```
src/       contracts
src/interfaces/  public contract interfaces and shared ABI types
test/      forge tests
script/    deployment scripts, encoding-vector generator
lib/       dependencies (forge-std, openzeppelin-contracts, vendored)
```
