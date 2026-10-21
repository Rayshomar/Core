# Merkle vectors

Generates [`test-vectors/merkle.json`](../../merkle.json): eligibility leaves and trees of [eligibility §3](../../../docs/protocols/eligibility.md#3-the-eligibility-tree-state-starting) ([DF-17], [EL-10]), made with OpenZeppelin's `StandardMerkleTree` (`@openzeppelin/merkle-tree`, pinned in `package-lock.json`), so they are independent of the Rust code. `contracts/test/MerkleVectors.t.sol` checks them with Solidity `abi.encode` and `MerkleProof.verify`; `protocol/tests/merkle_vectors.rs` checks the Rust implementation against them.

Node is needed only to regenerate; CI never runs it. The output is deterministic: commit the regenerated file only when the cases change.

```bash
cd test-vectors/generate/merkle
npm ci --ignore-scripts
npm run generate        # writes ../../merkle.json
git diff --exit-code ../../merkle.json   # unchanged unless generate.mjs or the pinned versions changed
```
