// Generates test-vectors/merkle.json: eligibility leaves and trees of eligibility §3 ([DF-17], [EL-10]),
// computed with OpenZeppelin's StandardMerkleTree only, so they are independent of the Rust code.
// Usage: node generate.mjs [OUT] (default: ../../merkle.json). See README.md.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { encode } from '@metamask/abi-utils';
import { SimpleMerkleTree, StandardMerkleTree } from '@openzeppelin/merkle-tree';

const out = process.argv[2] ?? new URL('../../merkle.json', import.meta.url).pathname;
const LEAF_ENCODING = ['uint8', 'uint8', 'bytes', 'uint64'];
const VOTER = 1;
const AUTHORITY = 2;
const KIND_NAMES = { 1: 'p256', 2: 'secp256k1', 3: 'eoa' };
const U64_MAX = 2n ** 64n - 1n;

const hex = (bytes) => '0x' + Buffer.from(bytes).toString('hex');
const sha = (seed) => createHash('sha256').update(`rayshomar/vectors/merkle/${seed}`).digest();
// Deterministic filler credentials of each kind's length: P-256 x‖y 64 bytes, addresses 20 bytes.
const credential = (kind, seed) =>
  hex(kind === 1 ? Buffer.concat([sha(`${seed}/x`), sha(`${seed}/y`)]) : sha(seed).subarray(0, 20));
const value = (role, kind, seed, weight) => [role, kind, credential(kind, seed), BigInt(weight)];
const fields = ([role, kind, credential, weight]) => ({ role, kind, credential, weight });
const check = (ok, what) => {
  if (!ok) throw new Error(`generator check failed: ${what}`);
};

// --- Leaves: each role × kind with weight 0, 1 and 2^64 - 1 ([DF-17]) -----------------------------
const leaves = [];
for (const [role, roleName, kinds] of [
  [VOTER, 'voter', [1, 2, 3]],
  [AUTHORITY, 'authority', [1, 2]],
]) {
  for (const kind of kinds) {
    for (const [weight, weightName] of [[0n, '0'], [1n, '1'], [U64_MAX, 'max']]) {
      const v = value(role, kind, `leaf/${roleName}-${kind}`, weight);
      const tree = StandardMerkleTree.of([v], LEAF_ENCODING);
      leaves.push({
        name: `${roleName}_${KIND_NAMES[kind]}_weight_${weightName}`,
        ...fields(v),
        encoded: hex(encode(LEAF_ENCODING, v)),
        leaf: tree.leafHash(v),
      });
    }
  }
}

// --- Trees of each size, every proof ([EL-10]) -------------------------------------------------------
// Leaf i of a tree: every fourth an authority (weight 0, kinds 1 and 2), the others voters (kinds 1-3,
// weight 1, every fifth weight 3).
const treeValues = (name, size) =>
  Array.from({ length: size }, (_, i) =>
    i % 4 === 3
      ? value(AUTHORITY, 1 + (i % 2), `tree/${name}/${i}`, 0)
      : value(VOTER, 1 + (i % 3), `tree/${name}/${i}`, i % 5 === 4 ? 3 : 1),
  );

const trees = [];
const built = {};
const addTree = (name, values, sameLeavesAs) => {
  const tree = StandardMerkleTree.of(values, LEAF_ENCODING);
  tree.validate();
  const proofs = values.map((_, i) => tree.getProof(i));
  values.forEach((v, i) => check(StandardMerkleTree.verify(tree.root, LEAF_ENCODING, v, proofs[i]), `${name}[${i}]`));
  if (sameLeavesAs !== undefined) check(tree.root === built[sameLeavesAs].root, `${name} root`);
  built[name] = tree;
  trees.push({
    name,
    ...(sameLeavesAs === undefined ? {} : { same_leaves_as: sameLeavesAs }),
    size: values.length,
    root: tree.root,
    values: values.map(fields),
    leaves: values.map((v) => tree.leafHash(v)),
    proofs,
  });
};
for (const size of [1, 2, 3, 4, 5, 7, 8, 100]) addTree(`size_${size}`, treeValues(`size_${size}`, size));

// --- The same leaves in another input order give the same root ([EL-10]) ---------------------------
const permute = (name, order) => order.map((i) => trees.find((t) => t.name === name).values[i]).map(Object.values);
addTree('size_2_swapped', permute('size_2', [1, 0]), 'size_2');
addTree('size_5_reversed', permute('size_5', [4, 3, 2, 1, 0]), 'size_5');
addTree('size_8_shuffled', permute('size_8', [3, 7, 0, 5, 1, 6, 2, 4]), 'size_8');
addTree('size_100_reversed', permute('size_100', [...Array(100).keys()].reverse()), 'size_100');

// --- Proofs that MerkleProof.verify must reject ([EL-10]) ------------------------------------------
const t = (name) => trees.find((x) => x.name === name);
const negative = [
  { name: 'leaf_not_in_tree', root: t('size_8').root, leaf: t('size_7').leaves[0], proof: t('size_8').proofs[0] },
  { name: 'proof_of_other_leaf', root: t('size_8').root, leaf: t('size_8').leaves[1], proof: t('size_8').proofs[0] },
  { name: 'proof_of_other_tree', root: t('size_8').root, leaf: t('size_7').leaves[2], proof: t('size_7').proofs[2] },
  { name: 'truncated_proof', root: t('size_8').root, leaf: t('size_8').leaves[0], proof: t('size_8').proofs[0].slice(0, -1) },
  { name: 'extended_proof', root: t('size_8').root, leaf: t('size_8').leaves[0], proof: [...t('size_8').proofs[0], t('size_7').root] },
  { name: 'empty_proof', root: t('size_8').root, leaf: t('size_8').leaves[0], proof: [] },
  { name: 'truncated_proof_size_100', root: t('size_100').root, leaf: t('size_100').leaves[50], proof: t('size_100').proofs[50].slice(0, -1) },
  { name: 'single_leaf_tree_other_leaf', root: t('size_1').root, leaf: t('size_2').leaves[0], proof: [] },
];
for (const n of negative) check(!SimpleMerkleTree.verify(n.root, n.leaf, n.proof), n.name);

// --- The empty tree: OpenZeppelin refuses it ([EL-10]) ---------------------------------------------
let emptyError;
try {
  StandardMerkleTree.of([], LEAF_ENCODING);
} catch (e) {
  emptyError = e.message;
}
check(emptyError !== undefined, 'empty tree refused');

const vectors = {
  '//': 'Generated by test-vectors/generate/merkle/generate.mjs with @openzeppelin/merkle-tree; do not edit.',
  leaf_encoding: LEAF_ENCODING,
  leaves,
  trees,
  negative_proofs: negative,
  empty_tree: { error: emptyError },
};
// Weights are uint64, written as JSON numbers (serde_json and forge read them up to 2^64 - 1).
const json = JSON.stringify(vectors, (_, v) => (typeof v === 'bigint' ? JSON.rawJSON(v.toString()) : v), 2);
writeFileSync(out, json + '\n');
