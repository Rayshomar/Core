# Local direct EntryPoint gas

`forge test -vv`, Solidity 0.8.37 with optimizer and via IR, Osaka EVM, official EntryPoint release sources. Values measure one `handleOps` call after building and signing the UserOp. They include EntryPoint validation and execution plus the test wrapper call. They are local estimates, not bundler acceptance, L1 data fees or real chain receipts.

| EntryPoint | secp256k1 32 B | P-256 native 32 B | WebAuthn native 32 B | P-256 forced Solidity 32 B | WebAuthn forced Solidity 32 B | secp256k1 18,674 B | secp256k1 28,890 B |
|---|---:|---:|---:|---:|---:|---:|---:|
| v0.7 | 196,629 | 201,541 | 211,017 | 547,676 | 582,670 | 804,606 | 1,214,631 |
| v0.8 | 192,325 | 197,249 | 206,747 | 542,272 | 582,788 | 805,407 | 1,215,491 |
| v0.9 | 192,537 | 197,449 | 206,947 | 538,084 | 577,488 | 806,238 | 1,216,292 |

The payloads are filled with nonzero bytes to resemble high-entropy ciphertext calldata. The same tests passed under `--evm-version cancun`, where `0x100` is absent and OpenZeppelin's `P256.verify` takes its Solidity fallback. The Osaka measurements isolate the native path; the explicit forced path isolates the Solidity verifier on the same EVM. These figures do not price a production Merkle proof, board checks or bundler overhead.
