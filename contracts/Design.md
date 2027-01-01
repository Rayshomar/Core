# Smart Contracts — Design

> **Status:** 🚧 BBSC, SAC, PSC and Safe deployment module implemented locally. Hosted bundler validation is pending · **Scope:** BBSC, SAC, PSC, DSC and their use of ERC-4337 · **Last updated:** 2027-01-01
>
> Read [docs/overview.md](../docs/overview.md) first. Protocols used here: [eligibility](../docs/protocols/eligibility.md), [ballot submission](../docs/protocols/ballot-submission.md), [key generation](../docs/protocols/key-generation.md), [threshold decryption](../docs/protocols/threshold-decryption.md), [data formats](../docs/protocols/data-formats.md). The function reference lives in NatSpec (`forge doc`).

Four contracts make up Rayshomar's on-chain side. The **BBSC** is the public record of an election. The **SAC** and **PSC** let voters vote without paying fees. The **DSC** deploys everything and holds the money. The contracts are chain-agnostic EVM: they run on public L2s, L1 and permissioned chains ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). In no-chain mode none of them is deployed.

---

## 1. How the contracts fit together

```mermaid
flowchart TB
    subgraph OFF["Off chain"]
        CORE["Core-API<br/>(operator key)"]
        OWN["DSC owners<br/>(multisig signers)"]
        VOTER["Voter"]
        BUN["Bundler"]
        VER["Tally verifiers"]
    end
    SAFE["Safe multisig<br/>(treasury)"]
    DSC["DSC module<br/>deployer logic"]
    BBSC["BBSC<br/>one per attempt"]
    SAC["SAC<br/>shared smart account(s)"]
    PSC["PSC<br/>paymaster"]
    EP["EntryPoint<br/>(ERC-4337)"]

    OWN -- "govern, fund, withdraw, swap module" --> SAFE
    SAFE -- "enables" --> DSC
    CORE -- "operator: deploy, configure" --> DSC
    DSC -- "CREATE2 deploy + init" --> BBSC
    DSC -- "deploy / register election root" --> SAC
    DSC -- "deploy / set budget" --> PSC
    DSC -- "deposit + stake" --> EP
    CORE -- "operator: transitions, verification, tally, result" --> BBSC
    VOTER -- "UserOp" --> BUN --> EP
    EP -- "validateUserOp / execute" --> SAC
    EP -- "validatePaymasterUserOp / postOp" --> PSC
    SAC -- "submitBallot / authority calls" --> BBSC
    VOTER -. "self-pay: submitBallotDirect" .-> BBSC
    VER -- "attestTally / attestResult" --> BBSC
```

| Contract | Instances | Deployed by | Lifetime | Upgradeable |
|---|---|---|---|---|
| **BBSC** | One per election attempt | DSC (CREATE2) | Permanent public record | **No.** The record must be immutable. |
| **SAC** | One or more per DSC (each serves a batch of voters) | DSC | Reused across elections | No (**Proposed**: deploy a new version instead) |
| **PSC** | One per DSC, with per-election budgets inside ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)) | DSC | Reused across elections | No (**Proposed**) |
| **DSC** | One per scope: organization, election or operator ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)) | Its owners | Long-lived | The logic is a Safe module the owners can swap; the funds stay in the Safe ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)) |
| EntryPoint | One per chain (external) | Canonical deployment; on permissioned chains, the operator | — | — |

## 2. BBSC: Bulletin Board Smart Contract

> **Status:** ✅ The board records the attempt from initialization through an attested result, cancellation or failure. [Finishing conformance tests](test/BulletinBoardFinishing.t.sol)

**Role.** The authoritative, public record of one election attempt ([P2](../docs/overview.md#10-design-principles)). Everything needed to verify the election is stored here or referenced from here by hash.

### 2.1 State
| Group | Contents | Written |
|---|---|---|
| **Configuration** | The struct `ElectionConfig` in [`src/interfaces/ElectionConfig.sol`](src/interfaces/ElectionConfig.sol); its fields and their NatSpec are the reference (field types **Proposed**). The verifier set, *q* and `min_counted` in it are approved by the authorities in DKG round 0 ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)). `allowed_origins` is deferred after v1 ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md), [BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) | At deployment; never changed |
| **Eligibility** | `eligibility_root`, leaf-list BlobRef, registration-statistics BlobRef ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)), voter and authority counts | At deployment |
| **Key holders** | Ordered party list (authority leaves + Core operator), mapping each authority leaf to its party index; *t* | At deployment |
| **Keys** | BlobRefs for EK, EvK, CRS; $\mathrm{VK}_k$; DKG transcript hash | Starting |
| **DKG transcript** | Messages `(round, from, to, BlobRef)` | Starting |
| **Ballots** | Records `(leaf, BlobRef/payload hash, block, status)`, with status `pending` until Core posts one final status: `verified`, `rejected(reason)` or `skipped` ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)); per-leaf ballot indices and submission count; counters | InProgress (status also later) |
| **Tally** | Counted-ballot list (hash + BlobRef), cipher-tally BlobRef | Finishing |
| **Attestations** | Verifier attestations per `tally_hash` and per `result_hash` ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)); decryption-window flag and deadlines | Finishing |
| **Decryption** | Partials `(party, BlobRef, status)`, at most one per party; the operator's partial first | Finishing |
| **Result** | Result bytes + hash | Finishing → Finished |
| **Phase** | See §2.2 | Every transition |

The configuration group is one Solidity struct, `ElectionConfig` in `src/interfaces/`, which Rust binds with alloy's `sol!`. The encodings are pinned by the vectors in `test-vectors/encodings.json`, generated with `cast` by `script/encoding-vectors.sh` and checked by `test/EncodingVectors.t.sol` and the `protocol` crate. `configHash()` is `keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`; the ballot parameters are `abi.encode(id, params)` with a parameter struct per ballot type in `src/interfaces/BallotTypes.sol`, pinned by `test-vectors/ballot-types.json` (`script/ballot-type-vectors.sh`, `test/BallotTypeVectors.t.sol`) ([ADR-0065](../docs/adr/0065-canonical-encodings.md), [data formats §3](../docs/protocols/data-formats.md#3-hashing-and-domain-separation)).

### 2.2 Phases
The BBSC mirrors the attempt's state ([overview §8](../docs/overview.md#8-election-life-cycle)) in its own phase machine. Phases only move forward.

| BBSC phase | Core state | Entered by |
|---|---|---|
| `Locked` | Starting | Deployment |
| `Open` | InProgress | `unlock()` by the operator, once keys are published |
| `Closed` | Stopped | `stop()` (early stop) or `close()` (once `block.timestamp ≥ end`), both **operator only** ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)). Ballots after `end` are rejected even before `close()`. |
| `Tallying` | Finishing | `postTally()` by the operator, after every ballot has a verification status. Inside this phase the **decryption window** opens only after *q* verifier attestations for the posted tally, and only if the counted list has at least `min_counted` entries ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)). |
| `Finished` | Finished | `postResult()` by **anyone**, once *q* verifiers attested the same result ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)) |
| `Cancelled` | Cancelled | `cancel()` by the operator from `Locked` or `Open` only, never after voting ends ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) |
| `Failed` | Failed | `abort(reason)` by the operator from `Locked` when the DKG cannot complete ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)); `fail(reason)` by the operator from `Tallying` after the attestation deadline, or after the decryption deadline if fewer than *t* partials were posted ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)). `fail(verification_timeout)` from `Closed` when a ballot is still pending at the end of the verification window, and `fail(invalid_partials)` from `Tallying` when *t* or more partials were posted but no result has *q* attestations at the end of the result window ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) |

[ADR-0075](../docs/adr/0075-fix-finishing-wire-formats-and-empty-tally.md) applies `attestation_timeout` after the tally attestation deadline when the count is below `min_counted`, even with *q* attestations. An empty counted list enters `Tallying` through the normal `postTally` call with the canonical zero tally. The tally and partial BlobRefs and result hash commit to the shared [Finishing payloads](../docs/protocols/data-formats.md#21-finishing-payloads).

### 2.3 Functions

See [`IBulletinBoard`](src/interfaces/IBulletinBoard.sol) and its [`IFinishing` interface](src/interfaces/IFinishing.sol) for signatures, events, getters and errors.

| Function | Caller | Phase | Effect |
|---|---|---|---|
| [`initialize`](src/interfaces/IBulletinBoard.sol#L169) | DSC | — | Sets configuration, eligibility and key holders; phase `Locked`. The configuration has no setter |
| [`configHash`](src/interfaces/IBulletinBoard.sol#L180) | Anyone (view) | any | `config_hash` of the configuration, which every authority signs in DKG round 0 ([BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)) |
| `sponsorshipState` | Anyone (view) | any | Returns key publication, single-vote blocking and party contribution flags without loading payloads |
| [`postDkgMessage`](src/interfaces/IBulletinBoard.sol#L229) | Key holders (authorities via SAC with their leaf, Core via operator) | `Locked` | Appends a transcript message from the leaf's party; the leaf must be in the party list ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)) |
| [`publishKeys`](src/interfaces/IBulletinBoard.sol#L247) | Operator | `Locked` | Records key BlobRefs |
| [`abort`](src/interfaces/IBulletinBoard.sol#L266) | Operator | `Locked → Failed` | The DKG cannot complete; records the reason and blame ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) |
| [`unlock`](src/interfaces/IBulletinBoard.sol#L259) | Operator | `Locked → Open` | Requires keys published |
| [`submitBallot`](src/interfaces/IBulletinBoard.sol#L334) | Registered SAC | `Open`, inside window | Records a `pending` ballot per the re-voting policy, if the leaf is not in the party list ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)) and is below `max_ballots_per_leaf` ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)); under `single` a new ballot is accepted only if all earlier ones of the leaf were rejected ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)) |
| [`submitBallotDirect`](src/interfaces/IBulletinBoard.sol#L342) | EOA voter | `Open`, inside window | Verifies `leaf(voter, EOA, msg.sender, weight)`, then the same as above |
| [`postVerification`](src/interfaces/IBulletinBoard.sol#L353) | Operator | `Open`, `Closed` | Sets each `pending` ballot's final status: `verified`, `rejected(reason)`, or `skipped` with the index of a newer `verified` ballot of the same leaf as witness (`last_counts` only). A final status never changes ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)) |
| [`stop`](src/interfaces/IBulletinBoard.sol#L357) / [`close`](src/interfaces/IBulletinBoard.sol#L360) | Operator | `Open → Closed` | Stops accepting ballots |
| [`postTally`](src/interfaces/IFinishing.sol#L49) | Operator | `Closed → Tallying` | Requires no pending ballot and the complete counted list in ascending index order |
| [`attestTally`](src/interfaces/IFinishing.sol#L52) | Verifier of the approved set (never the operator), as `msg.sender` in a plain transaction ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) | `Tallying` | Records an attestation for the posted counted list and tally, made after re-verifying the ballots ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)); *q* distinct ones open the decryption window if the counted list has at least `min_counted` entries |
| [`postPartialDecryption`](src/interfaces/IFinishing.sol#L56) | Key holders: the operator first, then authorities via SAC with their leaf | `Tallying`, window open | Records the party's partial, at most one per party; authority partials are accepted only after the operator's ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results), [BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)) |
| [`postPartialVerification`](src/interfaces/IFinishing.sol#L59) | Operator | `Tallying` | Records Core's verification result (informational) |
| [`attestResult`](src/interfaces/IFinishing.sol#L62) | Verifier of the approved set, as `msg.sender` in a plain transaction | `Tallying` | Records that the verifier checked the partials and combined them into this result ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)) |
| [`postResult`](src/interfaces/IFinishing.sol#L65) | Anyone | `Tallying → Finished` | Requires *q* distinct result attestations for `keccak256(result)` |
| [`cancel`](src/interfaces/IBulletinBoard.sol#L273) | Operator | `Locked` or `Open` → `Cancelled` | Requires the chain timestamp to be earlier than the voting end |
| [`fail`](src/interfaces/IFinishing.sol#L69) | Operator | see §2.2 | Terminal under the conditions in §2.2 |

State-changing functions emit events carrying everything an indexer needs, including the data itself when a BlobRef uses `calldata` ([data formats §4](../docs/protocols/data-formats.md#4-large-data-and-blob-references)). Under `storage`, corresponding getters return the bytes. The DSC identity is fixed by the board's constructor and checked during initialization.

The board indexes each leaf's highest verified index and counts distinct verified leaves as batches arrive. Checking the length, strict order and each index against that lookup proves the list complete without scanning rejected or superseded ballots. The list stays inline even for off-chain tallies. Its commitment covers `abi.encode(uint64[])`.

Verification runs through the configured end time plus the verification window, including after an early stop. Tally attestations run from publication through the attestation deadline. The qualifying *q*-th vote fixes the decryption deadline once. Result votes run from that opening through the decryption deadline plus the result window. Failure requires a strictly missed deadline. Publication of an attested result has no time limit.

**Proposed:** The DKG transcript closes when the operator commits its hash with the key publication. Party indices start at 1 and the broadcast value is `0xffff`, matching the no-chain board. The EVM coordinator tracks round progress and off-chain availability.

### 2.4 Invariants
- No ballot is accepted outside `[start, end)` or outside phase `Open`.
- Configuration, eligibility and key-holder data never change after initialization.
- At most one ballot per leaf is *counted*: under `single` a further ballot is accepted only after rejections; under `last_counts` the newest verified one counts and the leaf's other ballots are *superseded*. "Counted" and "superseded" are derived from the statuses, never stored ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).
- A ballot's status changes only from `pending`, and only once.
- Authority functions accept only party-list leaves, and ballots are never accepted from them. Each party posts at most one partial, and partials are counted by party ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
- No partial decryption is accepted before *q* distinct verifiers of the approved set have attested to the posted tally hash, nor when the counted list has fewer than `min_counted` entries. No authority partial is accepted before the operator's partial.
- `postResult` requires *q* distinct result attestations for the posted result.
- No leaf submits more than `max_ballots_per_leaf` ballots.
- `fail()` after the decryption deadline is possible only if fewer than *t* partials were posted, or with reason `invalid_partials` once the result window has ended without an attested result.
- The ballot type, storage strategy and WASM digests cannot be changed by anyone, the operator included, once ballots can be cast.

## 3. SAC: Smart Account Contract

> **Status:** ✅ [SharedAccount](src/SharedAccount.sol) implements [BS-03] through [BS-06] for secp256k1, raw P-256 and WebAuthn. The [conformance tests](test/SharedAccount.t.sol) use the provisional v0.8 EntryPoint ([ADR-0074](../docs/adr/0074-select-entrypoint-v08-provisionally.md)).

**Role.** An ERC-4337 account shared by a batch of aided voters (and authorities). It authenticates each UserOp with eligibility data instead of a single owner key.

**State.** Owner (its DSC); `roots[bbsc] → eligibility_root`, copied once from the initialized BBSC by the DSC. The DSC manages the stake through the [account interface](src/interfaces/ISharedAccount.sol). The account never tops up its gas deposit during validation. A UserOp needs sponsorship or a sufficient existing deposit. Deferred after v1 ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)): an `eligible[leaf]` cache, and `origins[bbsc]`, the hashes of the election's allowed client origins, registered with the root (empty = no restriction; [BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).

**`validateUserOp`** checks, in order ([ballot submission §2.2](../docs/protocols/ballot-submission.md#22-what-each-contract-must-check)):
1. decode `signature` = `(role, kind, credential, weight, merkle_proof, sig)` and compute the leaf;
2. Merkle proof of the leaf against `roots[target BBSC]`;
3. `sig` over `userOpHash`: secp256k1 or raw P-256 (precompile when available, Solidity fallback). WebAuthn assertions need the UP and UV flags, `type` `webauthn.get` and `userOpHash` as the challenge ([EL-15], [ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)). Once `WebAuthn.tryDecodeAuth` succeeds, and before `WebAuthn.verify`, the SAC rejects a `typeIndex` or `challengeIndex` not below the `clientDataJSON` length, which OpenZeppelin v5.7.0's type check misses ([DF-21], [ADR-0072](../docs/adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)). After v1: for a WebAuthn assertion, when `origins[target BBSC]` is not empty, the hash of the `clientDataJSON` origin must be in it;
4. `callData` is `execute(BBSC, f(leaf, …))`, where `f` is `submitBallot` for voters, or an authority function for authorities, **with the same leaf** (authority functions take it as their first argument, [BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship));
5. the nonce key equals `uint192(keccak256(leaf))` (2D nonces let many voters share the account).

**`execute`** only accepts calls from the EntryPoint, to a registered BBSC, with the allowed selectors. The SAC can never send value or call anything else, so it cannot be drained ([security model T12](../docs/security-model.md#4-threats-and-mitigations)).

**P-256 deployment.** `SharedAccount` uses OpenZeppelin’s native check with automatic Solidity fallback. When the chain or bundler disallows even a probe of `0x100` during validation, deploy `SolidityP256Account` from the same source. It uses the same ABI and OpenZeppelin assertion decoder. Because `WebAuthn.verify` probes `0x100`, this variant checks the flags and client data locally before calling `P256.verifySolidity`. Both variants run the shared assertion vectors. Budget for the higher verification gas and confirm the route against the provider matrix (§7).

**ERC-7562 notes.** Validation reads only the SAC's own storage and precompiles. A shared sender submits many UserOps concurrently, and bundlers limit unstaked senders, so the DSC stakes the SAC at the EntryPoint. Voters are spread over SACs of a batch size set by benchmarks ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).

## 4. PSC: Paymaster Smart Contract

> **Status:** ✅ [Paymaster](src/Paymaster.sol) with [EntryPoint v0.8 conformance tests](test/Paymaster.t.sol). Hosted bundler admission is still unmeasured ([FEAS-05](../research/erc4337/results/SUMMARY.md)).

The DSC activates a locked board once with its approved budget and backend message count per party. The PSC caches its SAC list and fixed configuration. Core opens sponsored DKG rounds in sequence on the PSC, starting at zero. Each opening uses the frozen round duration.

- **`validatePaymasterUserOp`** ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)):
  - the sender is one of the DSC's SACs, and the target is an active BBSC with a sponsorship budget;
  - the BBSC's state allows the call (read-only storage access, which ERC-7562 STO-033 allows a staked paymaster): phase `Open` for ballots, `Locked` for DKG messages, `Tallying` with an open window for partials; under `single`, no pending or verified ballot of the leaf; an authority partial only after the operator's and only once per party;
  - per-role allowances, by the called function and the leaf in the call data: voter leaves up to `max_ballots_per_leaf` ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)); authority leaves up to the DKG backend's messages per party plus two provisional retries and one reserved partial;
  - the per-election budget is not exceeded;
  - it returns `validUntil`: the last second before the exclusive end for ballots, the current deadline for authority calls (`TIMESTAMP` is banned during validation).
- **`postOp`:** settles the validation reservation on success or revert. The PSC charges the reported cost plus a bounded settlement allowance, capped at the prefund ([ADR-0076](../docs/adr/0076-paymaster-settlement.md)).
- **Budget:** voters × `max_ballots_per_leaf` plus authorities × the authority allowance, priced at the target chain's gas.
- **Funding:** the DSC deposits to the EntryPoint on the PSC's behalf and can withdraw the remainder. The PSC keeps per-election and per-leaf accounting in its own storage, so it MUST be **staked** (ERC-7562).

## 5. DSC: Deployer Smart Contract

> **Status:** ✅ [ElectionDeployer](src/ElectionDeployer.sol) and [two-owner Safe tests](test/ElectionDeployer.t.sol). See the [deployment guide](README.md#deployment).

**Role.** Deploys and configures the other contracts and pays the PSC. The funds are held by a **Safe** multisig owned by the DSC owners, and the DSC logic is a **Safe module** that the owners can replace ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)).

| Capability | Who ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)) |
|---|---|
| Change owners / threshold, withdraw funds, approve per-election budgets, replace the module, revoke the operator | **Owners** (Safe multisig, M-of-N) |
| Deploy BBSC/SAC/PSC with CREATE2, register election roots on SACs, fund the PSC deposit within an approved budget | **Operator** (Core-API) |

- **Deterministic addresses.** CREATE2 uses the election reference for the board, a batch salt per SAC and zero for the shared PSC. The module pins the init code hashes. The caller supplies bytecode because the board creation code alone exceeds the module runtime size limit.
- **Batching.** The operator prepares the shared PSC once. The Safe approves the hash of the [complete plan](src/interfaces/IElectionDeployer.sol) and a ceiling in wei for each attempt. Starting consumes that approval, deploys and initializes the board, deploys or reuses only the predicted SACs, registers the root, activates the PSC and funds its deposit. A failed step rolls back the entire transaction.
- **Treasury.** The only module spending call is an EntryPoint deposit for the pinned PSC. The Safe manages stakes and withdrawals. Owners use Safe module management to disable the previous module and enable its replacement. Disabled modules retain Safe-only recovery for their original stakes and deposits. Revoking the operator permanently stops new deployments through that module.
- **Fee check:** at Starting, Core-API compares its fee estimate with the DSC balance and approved budget ([overview §8.3](../docs/overview.md#83-starting)).
- **Budgets first:** an election can start only after the owners have approved a budget that covers Core's fee estimate.

## 6. Deployment at Starting

```mermaid
sequenceDiagram
    participant C as Core-API (operator)
    participant D as DSC
    participant B as BBSC
    participant S as SAC
    participant P as PSC
    participant E as EntryPoint
    C->>D: deployElection(config, root, parties, budget) — one batched tx
    D->>B: CREATE2 + initialize (phase Locked)
    D->>S: register roots[BBSC] (deploy new SAC if needed)
    D->>P: activate BBSC with budget
    D->>E: depositTo(PSC)
    Note over B: DKG runs (see key generation)
    C->>B: publishKeys(...)
    C->>B: unlock() → Open
```

## 7. Deployment targets

| Target | Notes |
|---|---|
| Public L2 | Canonical EntryPoint and public bundlers available; P-256 precompile (RIP-7212) on many rollups. Every deadline must exceed the chain's forced-inclusion delay ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
| Public L1 | P-256 precompile via EIP-7951; high gas. Ballots still go in calldata ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)), so prefer the `offchain` strategy for the other large data |
| Permissioned EVM | Operator deploys the EntryPoint and runs a bundler; P-256 may need the Solidity fallback; check EVM version compatibility. Elections are labelled as giving no privacy or integrity guarantee against the chain operator ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
| No-chain | No contracts; Core-API's DB board takes the BBSC's role ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)) |

The public L2 provider and EntryPoint combinations remain unmeasured; see the [provisional FEAS-05 assessment](../docs/reviews/2026-12-12-erc4337-feasibility.md) and [deferred matrix](../research/erc4337/results/SUMMARY.md). Canonical code and hosted bundler support require live checks before deployment.

## 8. Gas and storage
- Storage strategy dominates cost ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)). For ballots, `calldata` and `offchain` emit the payload and keep its hash in the ballot record. The `storage` strategy also writes the payload to contract storage, with a cost for every 32-byte word. Off-chain references apply to other public objects under BA-11.
- Merkle verification costs about `log₂(N)` hashes. An eligibility cache, deferred after v1, would make re-votes cheaper.
- P-256 verification costs a few thousand gas with a precompile but hundreds of thousands with the Solidity fallback, and WebAuthn adds parsing on top. Fee estimation must use the target chain's real numbers.
- The [prototype's local v0.8 direct `handleOps` measurements](../research/erc4337/results/local/handleops-gas.md) were 197,249 gas for native raw P-256 and 542,272 for forced Solidity, and 805,407/1,215,491 gas for 18,674/28,890-byte nonzero payloads. These exclude provider acceptance, production verification, L1 data fees and public-chain receipts ([assessment](../docs/reviews/2026-12-12-erc4337-feasibility.md)).
- Verification flags are posted in **batches**.

### 8.1 BBSC ballot submission measurements

The [Foundry gas snapshot](.gas-snapshot) measures the first ballot for a leaf with a nonzero payload and, on the direct path, a one-sibling Merkle proof. The tests exclude setup and the transaction's intrinsic gas, EntryPoint and bundler overhead, and L1 data fees.

| Storage strategy | Entry point | 18,674 bytes (one block) | 36,864 bytes (provisional limit) |
|---|---|---:|---:|
| Calldata | `submitBallot` | 784,434 | 1,521,207 |
| Calldata | `submitBallotDirect` | 786,088 | 1,522,463 |
| Contract storage | `submitBallot` | 13,469,689 | 26,378,388 |
| Contract storage | `submitBallotDirect` | 13,472,146 | 26,381,044 |

A dense ballot at the provisional limit in contract storage exceeds Ethereum's 16,777,216 gas per-transaction limit. The `calldata` and `offchain` strategies emit the ballot bytes. Benchmark #66 will use these measurements to set storage and payload limits for target chains. [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825)

### 8.2 BBSC verification measurements

The [Foundry gas snapshot](.gas-snapshot) also measures batches of pending ballots from one leaf finalized as `verified`, including the verification index updates.

| Entries | Gas |
|---|---:|
| 1 | 124,019 |
| 100 | 1,372,860 |

### 8.3 First election deployment

The [deployment snapshots](test/DeploymentGas.t.sol) include CREATE2 of the board and one SAC, initialization, root registration, activation and funding. The Safe, module and staked PSC already exist. These fixture measurements exclude approval, transaction intrinsic gas and network data fees. Larger configurations and additional SACs need separate estimates.

| Strategy | Gas |
|---|---:|
| Calldata | 11,812,834 |
| Storage | 11,880,260 |
| Off-chain | 11,893,814 |

## 9. Repository layout and conventions
```
contracts/
  src/BulletinBoard.sol      BBSC
  src/BoardSetup.sol         shared storage and fixed setup code
  src/SharedAccount.sol      SAC and Solidity-only P-256 variant
  src/Paymaster.sol          PSC
  src/ElectionDeployer.sol   DSC Safe module
  src/interfaces/            public interfaces and shared ABI types
  test/                      forge tests (incl. the cross-implementation vectors of ../test-vectors/)
  script/                    deployment scripts; encoding-vectors.sh and ballot-type-vectors.sh generate ../test-vectors/
```
- Toolchain and dependencies ([ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)): the newest stable Solidity 0.8.x, pinned to one exact version; OpenZeppelin Contracts 5.x (`MerkleProof`, `P256`, `WebAuthn`, `Create2`); Safe for the DSC ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)). The ERC-4337 base contracts follow the EntryPoint version (§10).
- The local Safe fixture uses the pinned Safe source subset described in the [README](README.md#requirements).
- EVM target (**Proposed**): `osaka`, the Solidity 0.8.37 default. Verify support on each deployment chain (§7).
- The BBSC uses a size-optimized IR compiler profile. Its deployed runtime is 24,322 bytes, 254 bytes below the [EIP-170 limit](https://eips.ethereum.org/EIPS/eip-170). The constructor deploys [fixed setup code](src/BoardSetup.sol) to keep the board within this limit. Only `initialize` and `publishKeys` delegate to that immutable address. Both contracts inherit the same storage prefix, and all writes and events belong to the board. No separate linking or setup transaction is needed.
- Every external function, event and error carries **NatSpec** (`@notice`, `@dev`, `@param`, `@return`); `forge doc` generates the reference.

## 10. Open questions
Deferred to implementation:
- ❓ SAC batch size (benchmark).
- ❓ The EntryPoint version: [ADR-0074 proposes v0.8](../docs/adr/0074-select-entrypoint-v08-provisionally.md) from current provider documentation under [ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md); actual target-chain and hosted-bundler support remains to be measured ([assessment](../docs/reviews/2026-12-12-erc4337-feasibility.md)).
- ❓ The default deadline values ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)). Verifiers attest from their own accounts ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)).
- ❓ The `min_counted` floor and the `max_ballots_per_leaf` default ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).
- ❓ Calibrate the provisional retry and settlement allowances in #66.
- ❓ The forced-inclusion delay and timestamp drift of each supported public chain ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
- ❓ ERC-4337 compatibility, checked per target chain and bundler before v1 ([review FEAS-05](../docs/reviews/2026-10-11-security-ux-review.md#feas-05-erc-4337-validation-constraints), [provisional assessment](../docs/reviews/2026-12-12-erc4337-feasibility.md), [deferred matrix](../research/erc4337/results/SUMMARY.md)):
  - availability of the P-256 precompile, and whether bundlers allow it;
  - limits for heavily shared staked senders (the SAC);
  - staked-paymaster reads of BBSC storage during validation (STO-033, [BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship));
  - size limits for UserOps that carry a ballot in calldata ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability));
  - the gas cost of the Solidity P-256 fallback.
