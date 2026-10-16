# Smart Contracts

How to build and test the contracts. **Design:** [Design.md](Design.md). **Function reference:** NatSpec in the sources (`forge doc`).

> No contracts exist yet. The BBSC, SAC, PSC and DSC are described in [Design.md](Design.md).

## Requirements
- [Foundry](https://book.getfoundry.sh/) (`forge`, `cast`, `anvil`)
- `lib/forge-std` is committed in the repository (it is not a submodule), so no extra step is needed.

## Commands
```bash
forge build                 # compile
forge test                  # run tests (add -vvv for traces)
forge fmt                   # format
forge snapshot              # gas snapshots
forge doc                   # generate reference docs from NatSpec
anvil                       # local chain for development and end-to-end tests
```

## Layout
```
src/       contracts
test/      forge tests
script/    deployment scripts
lib/       dependencies (forge-std, vendored)
```
