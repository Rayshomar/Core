# Smart Contracts

How to build and test the contracts. **Design:** [Design.md](Design.md). **Function reference:** NatSpec in the sources (`forge doc`).

> No contracts exist yet. The BBSC, SAC, PSC and DSC are described in [Design.md](Design.md). `src/interfaces/ElectionConfig.sol` holds the shared configuration types.

## Requirements
- [Foundry](https://book.getfoundry.sh/) (`forge`, `cast`, `anvil`)
- `lib/forge-std` and `lib/openzeppelin-contracts` are committed in the repository (they are not submodules), so no extra step is needed.
- OpenZeppelin Contracts **v5.7.0** (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`): only its `contracts/` sources, `LICENSE` and `README.md`, imported as `@openzeppelin/contracts/...`. To upgrade, replace those files from the new release tag and update `foundry.lock`.

## Commands
```bash
forge build                 # compile
forge test                  # run tests (add -vvv for traces)
forge fmt                   # format
forge snapshot              # gas snapshots
forge doc                   # generate reference docs from NatSpec
anvil                       # local chain for development and end-to-end tests
script/encoding-vectors.sh ../test-vectors/encodings.json   # regenerate the encoding vectors (needs cast, jq)
script/ballot-type-vectors.sh ../test-vectors/ballot-types.json   # regenerate the ballot parameter vectors (needs cast, jq)
script/signature-vectors.sh   # regenerate ../test-vectors/signatures.json (needs forge, jq); deterministic, so git diff stays empty
# Merkle vectors (test/MerkleVectors.t.sol): regenerate with Node, see ../test-vectors/generate/merkle/README.md
```

## Layout
```
src/       contracts
test/      forge tests
script/    deployment scripts, encoding-vector generator
lib/       dependencies (forge-std, openzeppelin-contracts, vendored)
```
