# rayshomar-cli — Design

> **Status:** 🚧 [Registration, voting, the no-chain agent and verification](README.md) · **Scope:** native command-line client and key-holder agent · **Last updated:** 2027-01-01
>
> Start with the [project overview](../docs/overview.md) and the [native CLI decision](../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout).

`rayshomar-cli` is a native binary that reuses the [WASM module crates](../wasm/Design.md) as native libraries and shares types with Core-API through the [protocol crate](../protocol/). It lets participants take part without the Interface, auditors verify an election, and developers test end to end.

## 1. Commands

🚧 [The native commands](src/main.rs) cover `keygen`, `register`, `vote`, `check-ballot` and `inspect`. Development builds also include `dkg join`, `decrypt`, `verify-tally`, `attest-tally`, `attest-result` and `verify`. The [verifier](src/agent/verifier.rs) uses the signed no-chain log and the agent's public configuration checks. It verifies the complete ceremony and reconstructs the public keys from the signed dealer broadcast. The [integration test](../tests/dkg_suite/verifier.rs) exercises both verifier signatures and a final audit through Core-API. See the [usage guide](README.md). The [board client](src/board.rs) pins the operator, verifies each page through the first advertised head and reads verdicts from signed entries. The client checks [public inputs](../src/http/ballots.rs) against the signed configuration and key publication. The remaining commands and EVM paths below are proposed.

| Proposed command | What it does |
|---|---|
| `vote --rpc … --bbsc … --choices … [--self-pay]` | The [voting flow](../wasm/Design.md#6-module-encryption), aided (bundler + API key) or self-pay (local wallet key) |
| `check-ballot --rpc … --bbsc … --payload-hash … [--receipt …]` | Look up a ballot record and its status by payload hash, through the RPC endpoint given: the voter's independent receipt check ([client obligations §5](../docs/protocols/client-obligations.md#5-receipts-and-inclusion)). With a submission receipt, it checks Core-API's signature and reports a ballot missing despite the receipt ([BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) |
| `dkg join --rpc … --bundler … --bbsc …` | [Key-holder agent](#2-key-holder-agent): check the party list, show fingerprints, approve the verifier set, take part in key generation, submitting through the bundlers given ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
| `decrypt --rpc … --bundler … --bbsc …` | Key-holder agent: check the attestations from the approved verifiers and `min_counted`, then post a partial decryption through the bundlers given |
| `verify-tally --rpc … --bbsc …` | Re-verify every ballot that can affect the counted list, rebuild the list, recompute the sanitized cipher tally from on-chain ballots and the EvK in the canonical computation ([ADR-0071](../docs/adr/0071-canonical-tally-computation.md)) after its self-test, which also reports whether the platform is listed ([ballot types §1.6](../docs/protocols/ballot-types.md#16-tally-platforms)), and compare both with the posted ones ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)) |
| `attest-tally --rpc … --bbsc …` | For approved verifiers: run `verify-tally` and, on a match, post the attestation as a transaction from the verifier's own account ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)); pin the off-chain objects fetched ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |
| `attest-result --rpc … --bbsc …` | For approved verifiers: verify every posted partial, combine *t* valid ones, decode and post `attestResult` ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)); pin the partials fetched |
| `verify --rpc … --bbsc …` | Full audit: leaf list → root, ballot proofs and flags, counted list, minimum tally width, `verify-tally`, partial proofs, combine, result. Checks the WASM digests and `backend_id` against the signed release manifest and re-verifies the DKG transcript ([BA-05](../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-24](../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest)). |
| `inspect --rpc … --bbsc …` | Print the election's on-chain state |

## 2. Key-holder agent

🚧 The [native agent](src/agent.rs) supports signed no-chain boards with the development dealer. The agent stores its round-zero state before posting. Since only Core sends later messages, a restart replays the signed rounds from that state. The finalized file binds the sealed share to the configuration, party, session and signed publication. The [board replay](src/agent/history.rs) checks the counted indices, distinct attestations and deadline before decryption.

Authorities run the agent natively under [BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent). The agent handles network I/O and local storage. The [DKG crate](../wasm/Design.md#5-module-dkg) and [decryption crate](../wasm/Design.md#7-module-decryption) provide the local interfaces.

### 2.1 DKG and local storage

1. Read parameters from the BBSC through the authority's own RPC endpoint ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). Check that the authority's SPK is in the party list; show all parties' SPK fingerprints ([data formats §3](../docs/protocols/data-formats.md#3-hashing-and-domain-separation)) for the out-of-band comparison and ask the authority to compare all 32 digits ([ADR-0072](../docs/adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)), and, for approval, the election parameters $\mathcal{P}$ decoded from the configuration (ballot type and parameters, window, re-voting policy, ballot cap, deadlines, labels) with the verifier set, *q* and `min_counted` ([BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)).
2. `dkg_init`, whose round-0 message signs `config_hash` and the approved verifier parameters, then post the message.
3. Each round: fetch the round's messages, check their on-chain hashes, advance the backend, then post the outputs. The development dealer uploads the EvK to IPFS before signing its broadcast, including in calldata and storage elections.
4. Fetch the EvK through the signed reference, finalize the backend, store `sealed_dsk`, and check the published key hashes.

`state` is serializable, so the agent can resume after a restart. Its local snapshot includes the ephemeral private key and opaque backend state and is kept in authenticated encrypted storage. The shared finalization result and decryption interface keep dealer-specific data behind the selected backend.

**Storage.** `sealed_dsk` is stored in the agent's encrypted keystore (unlocked with a passphrase; the OS keychain later, [ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)). Backup export is planned in #63. The authority should keep a **passphrase-encrypted backup** offline (`export_backup`) and is required to delete it when the attempt ends ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)). Losing both reduces the number of available key holders ([security model T8](../docs/security-model.md#4-threats-and-mitigations)). A stolen backup is protected only by its passphrase ([T20](../docs/security-model.md#4-threats-and-mitigations)).

### 2.2 Partial decryption

The agent follows the [tally and decryption-window checks](../wasm/Design.md#7-module-decryption) before submitting a partial decryption. The agent reads the state for both checks through the authority's own RPC endpoint ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). Core-API's partial is posted first; the agent waits for it ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)). The agent posts its partial with its leaf, through a bundler its operator chooses, with fallbacks, never only through Core-API's endpoint ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). See the [threshold decryption protocol](../docs/protocols/threshold-decryption.md).

## 3. End-to-end testing

✅ [Demo 1](README.md#run-demo-1) drives Core-API and the CLI against PostgreSQL through their public entry points. The [scenarios](../scripts/no-chain/election.py) check a complete no-chain election through public audit, cancellation in Starting, DKG abort and attestation timeout. The browser voter depends on the demo page (#49). Anvil coverage is planned in #57. See the [module and cross-implementation tests](../wasm/Design.md#10-testing) for crate-level coverage.

## 4. Open questions

- ❓ Packaging of the key-holder agent for desktop platforms. The agent runs all DKG rounds on its own after the round-0 approval; a fully unattended mode is deferred after v1 ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)).
