# Rayshomar-Core — Overview

> **Status:** 📐 Designed (implementation starting; `src/` holds the first Core-API foundations) · **Scope:** the whole repository · **Last updated:** 2026-10-20
>
> Status legend used across all docs, describing what is merged on `main`: ✅ Implemented · 🚧 Partly implemented · 📐 Designed (or `📐 since ADR-NNNN`: built code no longer matches) · ❓ Open question. Ideas that are not yet confirmed are labelled **Proposed**.

This is the entry point to the Rayshomar-Core documentation. It explains what Rayshomar and Rayshomar-Core are, how Core works with the proprietary Interface, what the parts of this repository do, and how an election moves through its life cycle. Every abbreviation is defined in [§12 Notation and glossary](#12-notation-and-glossary).

---

## 1. What is Rayshomar

Rayshomar is an online voting system designed to be **secure, private, transparent and decentralized at the same time**. It combines five techniques:

| Technique | What it gives Rayshomar |
|---|---|
| **Blockchain smart contracts** | A public, append-only *bulletin board* holding everything about an election (configuration, keys, encrypted ballots, proofs, results), so anyone can audit it. |
| **Fully Homomorphic Encryption** (TFHE, by Zama) | Ballots are encrypted on the voter's device and **counted while still encrypted**. No one decrypts individual ballots. |
| **Zero-knowledge proofs** (TFHE ZK-PoK) | Each encrypted ballot proves it is well-formed without revealing its content. |
| **Threshold key generation and decryption** | The election key is created jointly by several key holders. At least *t* of them must cooperate to decrypt the final tally, so no single party can decrypt. |
| **Account abstraction** (ERC-4337) | Voters can vote without owning cryptocurrency. Fees are sponsored by the organizer. |

Rayshomar is split into two products:

| | **Rayshomar-Core** (this repo) | **The Interface** |
|---|---|---|
| License | Open source (planned) | Proprietary — Raygostaran Co. |
| Contents | WASM crypto modules, smart contracts, Core-API, Core DB, CLI | React web apps, .NET Main API, landing pages, support/sales agents, public docs |
| Owns | Cryptography, blockchain, the election protocol | Identity, user experience, election management UI, customer operations |

### 1.1 Goals beyond security

The [foundations paper](foundations.md#properties) lists properties that are not security properties of Core. Rayshomar-Core treats them as goals ([BA-03](adr/Base_Architecture.md#ba-03-paper-properties-and-notation)):

| Goal | Paper | How Core serves it |
|---|---|---|
| **Generality** | [Generality](foundations.md#properties) | Every standard ballot type, eventually, through an extensible registry ([BA-05](adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)); v1 leaves out elimination methods ([BA-05](adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)). |
| **Cost-effectiveness** | [Cost-Effectiveness](foundations.md#properties) | An L2 by default; ballot sizes and device costs set by benchmarks ([BA-09](adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)); a fee estimate throughout Ready ([BA-17](adr/Base_Architecture.md#ba-17-readiness-report)). |
| **Accessibility** | [Accessibility](foundations.md#properties) | Mainly the Interface's responsibility. Core contributes the aided payment mode, so voters need no cryptocurrency, passkey-backed keys, and device targets ([BA-09](adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)). |
| **Neutrality** (governance) | [Neutrality](foundations.md#properties) | Core is open source, depends on no Interface ([P5](#10-design-principles)) and treats every client alike. ❓ Who signs the release manifest, and whether one signer must be independent of the Core operator ([BA-24](adr/Base_Architecture.md#ba-24-signed-release-manifest)). |

## 2. What is Rayshomar-Core

Rayshomar-Core is the part of Rayshomar that handles **cryptography and blockchain matters**. It defines the election protocol, the data formats and the APIs that every client uses.

**Dependency rule:** *the Interface adapts to Core, never the other way around.* Core does not know about the Interface's internals. Its interfaces are designed so that any client can drive or take part in an election: the Interface, the [`rayshomar-cli`](#5-parts-of-rayshomar-core), or a third-party application.

Core **is** responsible for:
- running the election life cycle (§8) and its on-chain contracts;
- the cryptographic protocol: keys, encryption, proofs, homomorphic tally, threshold decryption;
- verifying everything that can be verified (ballot proofs, decryption proofs) and publishing the results;
- relaying and sponsoring transactions for voters who use the aided payment mode.

Core is **not** responsible for:
- identifying people (KYC, login, eligibility decisions): the Interface tells Core *which* opaque IDs are eligible;
- storing personal data: Core holds no personally identifiable information ([P1](#10-design-principles));
- user interfaces, notifications, billing or customer support.

## 3. How Core and the Interface interact

```mermaid
flowchart LR
    subgraph IF["The Interface (proprietary)"]
        WEB["Web apps"]
        MAIN["Main API"]
    end
    subgraph CORE["Rayshomar-Core"]
        API["Core-API"]
        WASM["WASM modules"]
    end
    CHAIN["Blockchain (BBSC and friends)"]

    MAIN -- "Bearer token: create election, register participants, drive transitions, read results" --> API
    API -- "serves WASM modules and election data" --> MAIN
    MAIN -- "delivers modules" --> WEB
    WEB -- "runs locally" --> WASM
    WASM -- "signed UserOp or tx (time-limited API key from Core-API)" --> CHAIN
    API -- "deploys, writes and indexes" --> CHAIN
    MAIN -. "optional: cache chain data (Redis/DB)" .-> MAIN
```

- **Management.** The Main API authenticates to Core-API with a Bearer token. Through it, the Interface creates elections, registers voters and authorities by opaque external ID, requests state transitions (start, stop, cancel; see [BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) and reads state and results.
- **Client code.** Core-API serves the WASM modules to authenticated Main APIs, which deliver them to their web apps. Each module's hash is pinned on the BBSC ([P4](#10-design-principles)) from a signed release manifest of reproducible builds ([BA-24](adr/Base_Architecture.md#ba-24-signed-release-manifest)), so an auditor can check that the code served is the code the election announced. A voter in a browser cannot see which code ran and relies on the page that loads it ([security model T21](security-model.md#4-threats-and-mitigations)).
- **Key holders.** Authorities never use the Interface's pages for their keys. They run the native **key-holder agent** (`rayshomar-cli`), register with a one-time token and read the chain through an RPC endpoint they choose ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent)). The Interface may show them status only.
- **Ballot submission.** The voter's device submits the encrypted ballot itself, either through a bundler using a time-limited API key issued by Core-API (aided mode) or from the voter's own wallet (self-pay mode). See [§7](#7-deployment-targets-and-payment-modes).
- **Data.** Most election data lives on chain. The Interface can fetch it through Core-API and cache it in Redis or its own database.
- **Interface extras** (outside Core): helping voters manage their SSK with WebAuthn passkeys or key stores, and offering extra NaaS providers alongside Core-API, which itself acts as a focused NaaS for its elections.

## 4. System context

```mermaid
flowchart TB
    V(["Voter"])
    A(["Election Authority"])
    O(["Auditor / Observer"])

    subgraph IF["The Interface"]
        WEB["Web apps"]
        MAIN["Main API"]
    end

    subgraph CORE["Rayshomar-Core"]
        WASM["WASM modules<br/>signing · encryption"]
        API["Core-API"]
        DB[("Core DB")]
        CLI["rayshomar-cli<br/>incl. key-holder agent"]
    end

    subgraph EVM["EVM chain (or no-chain board)"]
        DSC["DSC<br/>deployer + funds"]
        BBSC["BBSC<br/>bulletin board"]
        SAC["SAC<br/>smart account"]
        PSC["PSC<br/>paymaster"]
        EP["EntryPoint<br/>(ERC-4337)"]
    end
    BUN["Bundler / NaaS"]

    V --> WEB
    A -. "status only" .-> WEB
    V -. "direct participation" .-> CLI
    A -- "key-holder agent" --> CLI
    WEB --> WASM
    WEB --> MAIN
    MAIN -- "Bearer token" --> API
    API --- DB
    API -- "deploys via" --> DSC
    DSC -- "deploys / funds" --> BBSC
    DSC -- "deploys / funds" --> SAC
    DSC -- "deploys / funds" --> PSC
    API -- "writes / indexes" --> BBSC
    WASM -- "UserOp" --> BUN
    BUN --> EP
    EP --> SAC
    EP --> PSC
    SAC -- "submitBallot" --> BBSC
    CLI -- "authority UserOps (DKG, partials)" --> BUN
    CLI -- "self-pay tx / verify" --> BBSC
    O -- "reads and verifies" --> BBSC
```

In **no-chain mode**, which is for development and tests only, the EVM box is replaced by a bulletin board implemented in the Core DB, with the same logical interface and no SAC/PSC/DSC ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

## 5. Parts of Rayshomar-Core

| Part | Directory | Role | Design doc | Status |
|---|---|---|---|---|
| WASM modules | [`wasm/`](../wasm/) | Cryptography crates for the browser and native callers | [wasm/Design.md](../wasm/Design.md) | 🚧 (browser and native signing, native DKG and encryption) |
| Smart contracts | [`contracts/`](../contracts/) | On-chain bulletin board, accounts, paymaster and deployer | [contracts/Design.md](../contracts/Design.md) | 🚧 (BBSC through Finishing, SAC with raw signatures) |
| Core-API | [`src/`](../src/) | Orchestrates elections, talks to chains, verifies and tallies | [src/Design.md](../src/Design.md) | 🚧 (configuration, errors, auth and the `dev` secret backend built) |
| Core DB | [`db/`](../db/) | Election state, staging, internal job state | [db/Design.md](../db/Design.md) | 📐 |
| CLI | [`cli/`](../cli/) ([BA-25](adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout)) | Native tool for direct participation, the authorities' key-holder agent ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent)), testing, verification and attestation | [cli/Design.md](../cli/Design.md) | 🚧 (registration, voting, no-chain key holding, verification and attestation) |
| Protocol specs | [`docs/protocols/`](protocols/) | Cross-cutting protocol definitions shared by all parts | see [doc map](#13-documentation-map-and-conventions) | 🚧 (data formats §3–6 in `protocol/`) |

### 5.1 WASM modules
Rust crates compiled to WebAssembly, or used natively by the CLI, and run on the participant's device. They perform the only operations that need secrets, so secrets never leave the device.
1. **Signing.** Generates the voter's or authority's signing key pair (SSK/SPK), either locally or backed by WebAuthn, with P-256 preferred and secp256k1 supported. It exports the SPK with a proof of possession and signs UserOps. Voters who use self-pay skip this and register a wallet address instead.
2. **DKG.** Lets key holders jointly generate the election keys. Each keeps a DSK share, and the public outputs (EK, EvK, CRS) go to the BBSC. Every intermediate message goes through the BBSC. The protocol is pluggable ([BA-06](adr/Base_Architecture.md#ba-06-threshold-key-backend)); the production backend is chosen before the first production election ([BA-06](adr/Base_Architecture.md#ba-06-threshold-key-backend)).
3. **Encryption.** Encodes the voter's choices according to the ballot type, encrypts them under the EK with a ZK proof bound to the election, hashes the payload, and builds and signs the UserOp. After submission it checks that the hash recorded on chain matches.
4. **Decryption.** Lets each key holder produce a partial decryption of the encrypted tally, with a proof that it was done correctly. It refuses unless the approved verifiers have attested on chain that the tally is genuine and it counts enough ballots ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)).

Authorities run the DKG and decryption crates natively in the [key-holder agent](../cli/Design.md#2-key-holder-agent), part of `rayshomar-cli`, never in a page served by the Interface ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent)). Until a production key backend is chosen, development uses an insecure test backend ([BA-06](adr/Base_Architecture.md#ba-06-threshold-key-backend)).

### 5.2 Smart contracts
1. **BBSC — Bulletin Board Smart Contract.** One per election attempt. It holds the configuration, the eligibility root, keys and their hashes, the DKG transcript, ballots and their verification flags, the encrypted tally, partial decryptions with proofs, and the final result. It enforces the voting time window.
2. **SAC — Smart Account Contract.** An ERC-4337 account that can be shared by a batch of voters. It authenticates each UserOp with a Merkle proof of the signer's SPK and its signature, and may only call the BBSC. It is reusable across elections.
3. **PSC — Paymaster Smart Contract.** An ERC-4337 paymaster that sponsors fees only for authenticated ballot UserOps, within the election's budget.
4. **DSC — Deployer Smart Contract.** The funds sit in a Safe multisig, and the DSC logic is a replaceable Safe module. Core-API's operator key deploys the other contracts in batches and pays the PSC, but only within budgets the owners approved ([BA-14](adr/Base_Architecture.md#ba-14-deployer-contract)). Its scope is configurable: per organization, per election, or one operator-wide DSC ([BA-14](adr/Base_Architecture.md#ba-14-deployer-contract)).

### 5.3 Core-API
A Rust (axum) service with these responsibilities:
- authenticates the Main API;
- runs the election state machine and its background workers;
- deploys and manages contracts through one bulletin-board interface (EVM or DB);
- registers SPKs and builds Merkle trees;
- coordinates the DKG and holds **one** DSK share ([BA-07](adr/Base_Architecture.md#ba-07-core-api-key-share));
- verifies ballot proofs, computes the sanitized encrypted tally, verifies partial decryptions and combines them;
- serves the WASM modules.

Endpoint details are documented in Swagger (`/docs`).

### 5.4 Core DB
PostgreSQL. It stores election configuration and state, participants' opaque IDs and credentials, Merkle proofs, ballots waiting to go on chain, an index of on-chain data, the transaction outbox, and the state of background jobs. It is **never** the source of truth for anything that is on chain ([P2](#10-design-principles)).

## 6. Actors and roles

| Actor | Who | Does | Holds secrets |
|---|---|---|---|
| **Voter** | An eligible participant (opaque external ID from the Interface) | Registers a credential (SPK or wallet address), encrypts and submits a ballot, checks it on chain | SSK (or wallet key) |
| **Election Authority** | A person or organization appointed to protect the election key | Registers an SPK with a one-time token, approves the party list and verifier set, takes part in DKG and threshold decryption, all through its key-holder agent ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent)) | SSK, DSK share |
| **Core-API** | Service run by the Core operator | Orchestrates the life cycle, relays and sponsors transactions, verifies, tallies; is one of the *n* key holders | One DSK share, chain operator key |
| **The Interface** | Raygostaran's Main API and apps (or any other client) | Creates and manages elections, decides who is eligible, requests transitions | Bearer token for Core-API |
| **Core operator** | Whoever hosts Core (Raygostaran or a self-hosting organization) | Runs Core-API, DB, keys and infrastructure | Infrastructure credentials |
| **Funder** | The organization behind the election | Funds the DSC that pays for deployments and sponsored ballots | DSC multisig keys (depending on scope) |
| **Bundler / NaaS provider** | Third-party or Core-run infrastructure | Relays UserOps and RPC traffic | — |
| **Tally verifier** | Parties proposed by the Interface and approved by every authority; at least two; never Core-API ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations), [BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)) | Re-verify every ballot, recompute the cipher tally natively and attest to it on chain before decryption may start; later check the partials and attest the result ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)); pin the off-chain objects they check ([BA-11](adr/Base_Architecture.md#ba-11-data-storage-and-availability)) | Their own account key |
| **Auditor / Observer** | Anyone | Reads the BBSC and independently verifies proofs, tally and result | — |

The *n* key holders are the authorities plus Core-API. At least *t* of them (with *t ≥ 2*) must cooperate to decrypt.

## 7. Deployment targets and payment modes

### 7.1 Deployment targets

Rayshomar-Core runs on four kinds of target behind one bulletin-board abstraction ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

| Target | Typical use | Notes |
|---|---|---|
| **Public EVM L2** | Default for most elections | Cheap gas; ERC-4337 infrastructure and the P-256 precompile are widely available. The sequencer controls inclusion and timestamps within limits, so every deadline must exceed the chain's forced-inclusion delay ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). |
| **Public EVM L1** | Maximum neutrality | Very expensive for ciphertext data. Ballots still go on chain ([BA-11](adr/Base_Architecture.md#ba-11-data-storage-and-availability)); the other large data usually goes off chain. |
| **Permissioned EVM** | Government or enterprise consortium chains | The operator must provide an EntryPoint, a bundler and possibly a P-256 verifier. Elections are **labelled** as giving no privacy or integrity guarantee against the chain operator, who can censor, reorder and skew time ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). |
| **No-chain mode** | Development, tests and demonstrations only ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) | The Core DB acts as the bulletin board (a hash-chained, append-only log signed by Core). There is no public transparency guarantee and no privacy against Core. |

Ballot ciphertexts and proofs always go on chain, in calldata/events or contract storage ([BA-11](adr/Base_Architecture.md#ba-11-data-storage-and-availability)). Where the other large data is stored (the same, or off-chain DA + hash) is **configurable per election** ([BA-11](adr/Base_Architecture.md#ba-11-data-storage-and-availability)).

### 7.2 Payment modes
| | **Aided** | **Self-pay** |
|---|---|---|
| Voter needs | A signing key pair (SSK/SPK) registered with Core-API | Their own wallet on the target chain, with its address registered with Core-API |
| Who pays fees | The organizer, through DSC → PSC sponsorship | The voter |
| Submission path | UserOp → Bundler → EntryPoint → SAC → BBSC | Transaction from the voter's wallet (EOA) → BBSC |
| Authentication | SAC checks the SPK's Merkle proof and the signature | BBSC checks the Merkle proof of `msg.sender` |

Both modes produce the same kind of ballot on the BBSC. A voter picks **one** mode at registration. Full flows are in [docs/protocols/ballot-submission.md](protocols/ballot-submission.md).

## 8. Election life cycle

> **Status:** 🚧 [Demo 1](../cli/README.md#run-demo-1) covers the native no-chain path from Ready to Finished and public audit, cancellation during Starting, a missed DKG round and a missed tally attestation deadline. The aided EVM flow in §9 remains 📐.

An **election** is created once by the Interface. Each run of it is an **attempt**. Every attempt has its own BBSC, keys and ballots. `Cancelled` and `Failed` end an attempt for good, because on-chain data cannot be deleted, so the old BBSC is closed permanently. Re-running the election starts a **new attempt** in `Ready` with a fresh BBSC ([BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).

All transitions are requested by the Interface through Core-API, or by deadlines Core-API tracks. Core-API carries them out on chain ([BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)). The BBSC independently refuses ballots outside the voting window. Transition labels are short; §8.1 gives the exact conditions.

```mermaid
stateDiagram-v2
    [*] --> Ready : create
    Ready --> Starting : start
    Ready --> Cancelled : cancel
    Starting --> Ready : funds timeout
    Starting --> Cancelled : cancel
    Starting --> Failed : DKG aborted
    Starting --> InProgress : keys ready, BBSC unlocked
    InProgress --> Stopped : end time / stop
    InProgress --> Cancelled : cancel
    Stopped --> Finishing : all ballots verified
    Stopped --> Failed : verification timeout
    Finishing --> Finished : attested result posted
    Finishing --> Failed : deadline missed
    Cancelled --> Ready : new attempt
    Failed --> Ready : new attempt
    Finished --> [*]
    Cancelled --> [*]
    Failed --> [*]
```

### 8.1 States at a glance

| State | Entered when | What happens | Main actors | On-chain artifacts | Leaves to |
|---|---|---|---|---|---|
| **Ready** | Election created, or new attempt opened | Configuration is editable; participants register credentials; the DSC is deployed and funded | Interface, voters, authorities | DSC (if not already present) | Starting, Cancelled |
| **Starting** | Start requested or start time reached, with every authority registered or its exclusion confirmed ([BA-19](adr/Base_Architecture.md#ba-19-credential-life-cycle)) | Fee check; participant set frozen; Merkle tree built; registration statistics published; BBSC/SAC/PSC deployed; DKG | Core-API, key holders | BBSC (locked), SAC, PSC, DKG transcript, EK/EvK/CRS hashes | InProgress, Ready (funds timeout), Failed (DKG aborted), Cancelled |
| **InProgress** | DKG done and BBSC unlocked | Voters encrypt and submit ballots; Core verifies proofs | Voters, Core-API | Ballots + verification flags | Stopped, Cancelled |
| **Stopped** | End time reached or stop requested | No new ballots; Core finishes verifying the remaining ones within the verification window ([BA-16](adr/Base_Architecture.md#ba-16-deadline-schedule)) | Core-API | Remaining verification flags | Finishing, Failed (verification timeout, [ADR-0067](adr/0067-bulletin-board-and-life-cycle.md)) |
| **Finishing** | All ballots verified | Sanitized encrypted tally; verifiers re-verify ballots and attest; Core's partial first, then the authorities'; verifiers attest the result | Core-API, verifiers, key holders | Cipher tally, tally attestations, partial decryptions + proofs, result attestations, result | Finished, Failed |
| **Finished** | Result posted with *q* result attestations ([BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)) | Results are permanent and independently verifiable | Anyone (audit) | Final result | — |
| **Cancelled** | Cancel requested in Ready, Starting or InProgress (never after voting ends; [BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) | Attempt closed; Core discards its off-chain secrets and staged ballots | Interface, Core-API | BBSC marked cancelled | Ready (new attempt) |
| **Failed** | The DKG aborts ([BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)), or a deadline after voting is missed: a ballot still unverified at the end of the verification window, tally attestations, fewer than *t* partials, or no attested result at the end of the result window ([BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results), [BA-16](adr/Base_Architecture.md#ba-16-deadline-schedule), [ADR-0067](adr/0067-bulletin-board-and-life-cycle.md)) | Attempt closed; the reason is recorded | Core-API | BBSC marked failed | Ready (new attempt) |

### 8.2 Ready
- The Interface creates the election through Core-API with:
  - name, start time and duration (or end time);
  - ballot type and its specification (candidates, groups, limits; see [ballot types](protocols/ballot-types.md));
  - voter external IDs (with weights, if the ballot type uses them);
  - authority external IDs and the threshold *t*;
  - the proposed tally verifiers, *q* and `min_counted` (approved later by the authorities; [BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters));
  - configuration: re-voting policy, ballot cap per credential, ballot-data storage strategy, registration mode, deployment target, DSC scope, and the deadline durations after voting (defaults apply; [BA-16](adr/Base_Architecture.md#ba-16-deadline-schedule)).
- **Readiness report.** Throughout Ready, Core-API reports what would block a start (missing authorities, too few verifiers, budget below the fee estimate, deadlines below the chain's lower bound, …) and what needs attention (registration progress, fewer registered voters than `min_counted`, the permissioned-chain label). The fee estimate is available from the beginning ([BA-17](adr/Base_Architecture.md#ba-17-readiness-report)).
- **Voters and authorities register their credential:**
  - aided voters generate an SPK with the signing module and register it with a proof of possession;
  - authorities generate an SPK in their key-holder agent and register it directly with a one-time token ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent));
  - self-pay voters register their wallet address.
- Voter registration goes through the Interface, or directly from a client such as `rayshomar-cli` using a one-time registration token issued by the Interface ([BA-18](adr/Base_Architecture.md#ba-18-registration-and-eligibility)). In `token_only` elections, only tokens work. Replacing a registered credential needs a signature by the current one or a fresh token ([BA-18](adr/Base_Architecture.md#ba-18-registration-and-eligibility)).
- **Voters who have not registered when Starting begins are left out of this attempt.** Authorities are left out only after the Interface confirms it ([BA-19](adr/Base_Architecture.md#ba-19-credential-life-cycle)). Clients should register participants at invitation time and remind them before the freeze ([BA-19](adr/Base_Architecture.md#ba-19-credential-life-cycle)). When a new attempt is opened, the Interface decides whether registrations carry over ([BA-19](adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- The DSC that will fund the election must be deployed and funded during this state.

### 8.3 Starting
1. **Fee check.** Core-API estimates the whole election's fees: deployments, DKG messages, the maximum number of sponsored UserOps (voters × ballot cap, plus each authority's DKG messages and partial; [BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), [BA-13](adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)), verification statuses, tally, partial decryptions and the result. It compares the estimate with the DSC balance. If the balance falls short, Core waits for more funds until a timeout, then returns to `Ready`. ❓ The exact estimation formula is open.
2. **Freeze and commit eligibility.** The participant set is frozen. Core builds the Merkle tree of credentials, stores each participant's Merkle proof in the DB and publishes the registration statistics ([eligibility](protocols/eligibility.md), [BA-18](adr/Base_Architecture.md#ba-18-registration-and-eligibility)).
3. **Deploy.** The DSC deploys the BBSC in a *locked* phase, with the initial data, the eligibility root, the authority set, *t*, the proposed verifier set, *q*, `min_counted` and the WASM module hashes. It then deploys (or reuses existing DSC-owned) SACs and the PSC, and funds the PSC deposit.
4. **DKG.** The *n* key holders (authorities and Core-API) run the distributed key generation through the BBSC ([key generation](protocols/key-generation.md)). In round 0 each authority's agent checks the party list, shows the election parameters and the verifier set, and signs its approval of both ([BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)). The public outputs EK, EvK and CRS are published; the large ones go off chain with only their hash on the BBSC. If the DKG cannot complete, Core aborts the BBSC and the attempt becomes `Failed`; the election can then open a new attempt ([BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).
5. **Unlock.** Core-API unlocks the BBSC, and the state becomes `InProgress`.

### 8.4 InProgress
- Voters fetch the EK, the CRS and the encryption module, encrypt their ballot, and submit it through the aided or self-pay path ([ballot submission](protocols/ballot-submission.md)).
- **Verification.** Core-API verifies each ballot's ZK proof:
  - ballots that pass through Core-API are verified straight away;
  - ballots submitted directly to the chain are picked up by Core's chain indexer and verified asynchronously.
  
  The result is posted to the BBSC as a final status: *verified* or *rejected*, or, when re-voting is allowed, *skipped* for an older ballot whose newer one is already verified. A status never changes once posted ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). It covers well-formedness only. Ballot *rules* are enforced later by homomorphic sanitization ([BA-04](adr/Base_Architecture.md#ba-04-homomorphic-sanitization)).
- **Re-voting** follows the election's policy: either only one ballot is accepted, or the last valid ballot counts ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). Re-votes are public per credential, so re-voting resists coercion only weakly ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).
- **Rejected ballots don't cost the vote, up to a cap.** A voter whose ballot was rejected may submit again, up to the per-credential ballot cap ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). Under `single`, a ballot still pending or rejected after the end time cannot be retried, so voters should vote early ([BA-27](adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- **Cancel.** The Interface may cancel the election (also possible in Ready and Starting, never after voting ends). The attempt becomes `Cancelled`, its BBSC is closed for good, and Core discards its staged ballots and its DSK share.

### 8.5 Stopped
- Entered when the end time passes or the Interface requests an early stop. The BBSC rejects ballots outside the window whatever Core does.
- Core-API keeps verifying every ballot that still lacks a verification result, newest first per credential under `last_counts`, within the verification window ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). When none remain, the attempt moves to `Finishing`. If a ballot is still pending when the window ends, the attempt fails with reason `verification_timeout` ([ADR-0067](adr/0067-bulletin-board-and-life-cycle.md)).

### 8.6 Finishing
1. **Encrypted tally.** Core-API takes every counted ballot: verified, and the latest per credential when re-voting is allowed. For each one it homomorphically computes an encrypted *is-valid* bit, multiplies the ballot by it, and adds the results into the **cipher tally**. Invalid ballots therefore add zero, and nobody learns which ones they were. The cipher tally (or its hash and a pointer to it) goes on the BBSC. This computation is deterministic, so anyone with the EvK can recompute it.
2. **Tally attestations.** The verifiers approved by the authorities (at least two, never Core-API) each re-verify every ballot that can affect the count, rebuild the counted list themselves, recompute the cipher tally and attest to it on the BBSC. The decryption window opens only after *q* attestations, and only if at least `min_counted` ballots are counted. This keeps key holders from being tricked into decrypting an individual ballot ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)). An empty counted list gets a canonical zero tally so the attestation window starts. A posted count below `min_counted` keeps decryption closed and the attempt fails after that window ([ADR-0075](adr/0075-fix-finishing-wire-formats-and-empty-tally.md)).
3. **Threshold decryption.** Core-API posts its own partial decryption first. Then each authority's agent checks, through its own RPC endpoint, that the window is open for exactly this tally, produces a partial decryption with a proof of correct decryption and posts it to the BBSC ([threshold decryption](protocols/threshold-decryption.md), [BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)).
4. **Verify and combine.** The verifiers check each partial, combine *t* valid ones into the plaintext result and attest the result on the BBSC. Once *q* result attestations exist, anyone may post the result; Core-API normally does. If the election enables it, the result also states how many ballots were invalid.
5. If the tally attestations are missing at their deadline, fewer than *t* partials were posted by the decryption deadline, or no result has *q* attestations when the result window ends (`invalid_partials`), Core-API marks the attempt `Failed` ([BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results), [ADR-0067](adr/0067-bulletin-board-and-life-cycle.md)). Every step after voting has a deadline in one schedule, so the time to the result is bounded ([BA-16](adr/Base_Architecture.md#ba-16-deadline-schedule)).

### 8.7 Finished
The results are stored on the BBSC permanently. Every proof and every computation can be checked independently, for example with `rayshomar-cli verify`. Core cleans up: it destroys its DSK share (crypto-shredding) and revokes voter API keys. It exports and pins an archive of every off-chain object the BBSC references, so audits do not depend on Core staying online ([BA-11](adr/Base_Architecture.md#ba-11-data-storage-and-availability)). After the election's configured retention period, it also erases the link between external IDs and credentials; copies in DB backups disappear when those backups expire ([BA-19](adr/Base_Architecture.md#ba-19-credential-life-cycle)).

## 9. End-to-end flow (happy path, aided mode)

```mermaid
sequenceDiagram
    autonumber
    actor V as Voter (WASM)
    actor A as Authorities (key-holder agent)
    participant M as Main API
    participant C as Core-API
    participant B as BBSC
    participant N as Bundler + EntryPoint
    participant VF as Verifiers

    M->>C: create election (config, voter IDs, authority IDs, t, verifiers, q)
    V->>C: register SPK + proof of possession (via Interface)
    A->>C: register SPK + proof of possession (one-time token)
    M->>C: start
    C->>C: check authorities, fee check, freeze, build Merkle tree
    C->>B: deploy BBSC (locked), SAC, PSC via DSC
    A->>B: DKG round 0 approves parties, parameters and verifiers, then DKG rounds
    C->>B: publish EK/EvK/CRS hashes, unlock
    V->>C: request time-limited bundler API key
    V->>V: encrypt ballot + ZK proof, sign UserOp
    V->>N: send UserOp
    N->>B: SAC.execute → BBSC.submitBallot
    C->>B: post verified flag
    V->>B: check payload hash is recorded
    Note over B: end time reached → Stopped
    C->>B: post sanitized cipher tally
    VF->>B: re-verify ballots, attest tally (q attestations open the window)
    C->>B: Core-API partial decryption + proof (first)
    A->>B: partial decryptions + proofs
    VF->>B: check partials, attest result
    C->>B: post result (anyone may, once q result attestations exist)
    Note over B: Finished
```

## 10. Design principles

These are **hard requirements** ([BA-02](adr/Base_Architecture.md#ba-02-design-principles)). A design or change that breaks one needs a new ADR.

| # | Principle | Meaning |
|---|---|---|
| **P1** | **No PII in Core** | Core stores only opaque external IDs supplied by the Interface: never names, emails, phone numbers or national IDs. |
| **P2** | **The chain is the source of truth** | Whatever is on the BBSC is authoritative. The Core DB is staging, cache and internal job state, and can be rebuilt from the chain. (In no-chain mode the DB board *is* the bulletin board.) |
| **P3** | **Core can't decrypt alone** | Core-API never sees plaintext ballots and never holds enough key material to decrypt by itself. It holds at most one DSK share, and *t ≥ 2*. |
| **P4** | **Pinned WASM hashes** | The hashes of the WASM modules approved for an election are recorded on its BBSC, so participants can verify the code that handled their secrets. They come from a signed release manifest ([BA-24](adr/Base_Architecture.md#ba-24-signed-release-manifest)). |
| **P5** | **The Interface adapts to Core** | Core's APIs, formats and protocols are defined here. Clients, the Interface included, follow them. |
| **P6** | **Independently verifiable** | Every result can be re-verified by a third party using only public data and open tools. |

## 11. Security summary

Rayshomar aims for:
- **ballot privacy**: fewer than *t* key holders learn nothing about any ballot (❓ the exact bound depends on the production backend; see the security model);
- **eligibility**: only committed credentials can vote;
- **fairness**: no partial result before voting ends;
- **one counted ballot per credential**;
- **recorded-as-cast**: a voter can find their ballot's hash on chain;
- **counted-as-recorded and universal verifiability**: anyone can recompute the sanitized tally and check the decryption proofs.

The main trust assumptions:
- The chain provides ordering, availability and timestamps. On a permissioned chain that means trusting its operator, and such elections are labelled ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
- Fewer than *t* key holders collude, and not all *q* approved verifiers collude with Core.
- Core-API and the Interface are trusted for liveness, timing and the correctness of the eligibility list. They are **not** trusted for privacy against all voters or for tally correctness: authorities keep their shares in their own agents, verifiers re-check Core's work, and the tally is recomputable.
- Each voter trusts the client they vote with, normally the Interface's page, for their own ballot's privacy and cast-as-intended.

The full model, with threats, mitigations and known limits, is in [security-model.md](security-model.md).

## 12. Notation and glossary

### 12.1 Abbreviations

| Abbreviation | Meaning |
|---|---|
| **AA** | Account Abstraction. Smart-contract accounts instead of plain key-pair accounts (here via ERC-4337). |
| **ABI** | Application Binary Interface. Ethereum's standard encoding of contract calls and data (`abi.encode`). |
| **ADR** | Architecture Decision Record. A short document recording one design decision ([docs/adr/](adr/README.md)). The design phase's decisions are compacted into the base architecture; later ones are ADR files from 0064 ([BA-01](adr/Base_Architecture.md#ba-01-decision-records-and-documentation)). |
| **BA** | Base Architecture. A section BA-01 … BA-27 of [docs/adr/Base_Architecture.md](adr/Base_Architecture.md), which holds the design phase's decisions in their final form, one topic per section. |
| **BBSC** | Bulletin Board Smart Contract. The per-attempt public record of an election. |
| **CAR** | Content-addressable ARchive. IPFS's file format for a set of content-addressed objects; the format of the attempt archive ([data formats §4](protocols/data-formats.md#4-large-data-and-blob-references)). |
| **CLI** | Command-line interface; here `rayshomar-cli`. |
| **CREATE2** | EVM opcode that deploys a contract at an address computable in advance; lets Core know a BBSC's address before deploying it. |
| **CRS** | Common Reference String. Public parameters needed to create and verify TFHE ZK proofs. |
| **DA** | Data Availability (layer). Off-chain or blob storage whose content is referenced by hash on chain. |
| **DKG** | Distributed Key Generation. Key holders jointly create the election keys so that no single party ever knows the whole secret key. |
| **DSC** | Deployer Smart Contract. The multisig deployer and treasury that deploys and funds the other contracts. |
| **DSK** | Decryption Secret Key. It only ever exists as *shares*: key holder *k* holds $\mathrm{DSK}_k$. (Early notes also call this "ASK", the authority secret key; the [paper](foundations.md#notation-3) writes $sk_{A_k}$.) |
| **ECDSA** | Elliptic Curve Digital Signature Algorithm, used with both P-256 and secp256k1. |
| **EK** | Encryption Key. The election's public FHE key (a TFHE `CompactPublicKey`). Early notes and the [paper](foundations.md#notation-3) call it "PK" ($\mathbf{PK}$); these docs use EK to avoid confusion with SPK. |
| **EOA** | Externally Owned Account. A normal wallet account controlled by a private key; used in self-pay mode. |
| **EvK** | Evaluation Key. The public TFHE `ServerKey` (bootstrapping and key-switching keys) needed to compute on ciphertexts, e.g. for sanitization and the tally. Large; stored off chain with its hash on the BBSC. |
| **EVM** | Ethereum Virtual Machine. Rayshomar's contracts target any EVM chain (L1, L2 or permissioned). |
| **FHE** | Fully Homomorphic Encryption. Encryption that allows computing on encrypted data. |
| **FFT** | Fast Fourier Transform. TFHE-rs computes each PBS with floating-point FFTs; their plan and SIMD kernels affect the bytes of the result ([ADR-0071](adr/0071-canonical-tally-computation.md)). |
| **HPKE** | Hybrid Public Key Encryption (RFC 9180). Encrypts a message to a recipient's public key; used for DKG point-to-point payloads and registration tokens ([data formats §7](protocols/data-formats.md#7-encryption-to-a-party-and-sealed-secrets)). |
| **HSM / KMS** | Hardware Security Module / Key Management Service. Candidate places to keep Core's operator keys and KEK. |
| **IRV / STV** | Instant-Runoff Voting / Single Transferable Vote. Ranked methods with elimination rounds (deferred after v1, [BA-05](adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)). |
| **KEK** | Key-Encryption Key. The key that encrypts Core's stored DSK share (envelope encryption). |
| **L1 / L2** | Layer-1 chain (e.g. Ethereum mainnet) / Layer-2 rollup built on top of one. |
| **MPC** | Multi-Party Computation. Protocols where parties compute jointly without revealing their inputs; DKG and threshold decryption are MPC. |
| **NaaS** | Network as a Service. Hosted blockchain RPC and bundler access. |
| **PBS** | Programmable Bootstrapping. The TFHE operation that refreshes ciphertext noise and evaluates functions; needs the EvK. |
| **PII** | Personally Identifiable Information. |
| **PoP** | Proof of Possession. A signature proving the registrant controls the SSK behind the SPK they register. |
| **PSC** | Paymaster Smart Contract. The ERC-4337 paymaster that sponsors ballot fees. |
| **SAC** | Smart Account Contract. The ERC-4337 account that a batch of aided voters submit through. |
| **SIMD** | Single Instruction, Multiple Data. CPU vector instructions such as AVX2 and AVX-512, which TFHE-rs uses when the CPU has them. |
| **SPK** | Signing Public Key. A voter's or authority's public signing key, registered with Core and committed in the Merkle tree. |
| **SRI** | Subresource Integrity. A browser check that a loaded script or WASM file has an expected hash. |
| **SSK** | Signing Secret Key. The secret half of the signing key pair; it never leaves the participant's device or authenticator. |
| **TFHE** | Torus FHE. The FHE scheme used, through Zama's TFHE-rs library. |
| **UP / UV** | User Present / User Verified: WebAuthn flags showing that the user touched the authenticator and that it verified them (PIN or biometric). Both are required ([eligibility §1](protocols/eligibility.md#1-credentials)). |
| **UserOp** | User Operation. The ERC-4337 transaction-like object signed by an account owner and relayed by bundlers. |
| **WASM** | WebAssembly. The format the client modules are compiled to. |
| **WebAuthn / PRF** | The browser standard behind passkeys (P-256 keys held by an authenticator) / its extension that derives a secret from a passkey, proposed for unlocking stored secrets. |
| **x86-64-v2-AES** | An x86-64 CPU level, as Proxmox VE names the CPU model: x86-64-v2 (SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CX16) plus AES-NI, without AVX. The platform Core-API ships on, and today the only one on which the cipher tally is expected to be bit-identical ([ballot types §1.6](protocols/ballot-types.md#16-tally-platforms)). |
| **ZKP / ZK-PoK** | Zero-Knowledge Proof / ZK Proof of Knowledge. Here mainly TFHE's proof that a compact ciphertext list is well-formed and bound to given metadata. |

### 12.2 Standards and curves

| Name | Meaning |
|---|---|
| **ERC-4337** | Account-abstraction standard: UserOps, EntryPoint, bundlers, paymasters. |
| **ERC-7562** | Validation-phase rules for ERC-4337 (which storage accounts and paymasters may access during validation). |
| **EntryPoint** | The singleton ERC-4337 contract that validates and executes UserOps. |
| **Bundler** | An off-chain node that collects UserOps and submits them to the EntryPoint. |
| **P-256 / secp256r1** | The elliptic curve used by WebAuthn passkeys. It is verified on chain through the RIP-7212 precompile (many L2s) or EIP-7951 (Ethereum L1), with a Solidity fallback elsewhere. |
| **secp256k1** | Ethereum's native curve (`ecrecover`). |

### 12.3 Terms

| Term | Meaning |
|---|---|
| **Allowed origins** | Deferred after v1 ([ADR-0068](adr/0068-v1-scope-archive-and-retention.md)); **Proposed**, optional per election: the client origins whose WebAuthn signatures the SAC accepts. Raw-key and wallet credentials are not affected ([BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)). |
| **Archive** | An export of every off-chain object an attempt's BBSC references, made and pinned by Core-API at the attempt's end. Each object is checked against its hash on the BBSC ([BA-11](adr/Base_Architecture.md#ba-11-data-storage-and-availability)). |
| **Attempt** | One run of an election, with its own BBSC, keys and ballots. Cancelled or Failed attempts can be followed by a new one. |
| **Authority** | A key holder appointed for an election (see §6). |
| **Backend ID** | `backend_id`: which DKG backend an attempt uses (e.g. `insecure-dev/v1`). Recorded on the BBSC and checked against the release manifest ([key generation §1](protocols/key-generation.md#1-parties-and-parameters)). |
| **Ballot** | A voter's encrypted choices (a `ProvenCompactCiphertextList`) plus its ZK proof. |
| **Ballot type** | A rule set defining how choices are encoded, what makes a ballot valid and how ballots are tallied ([ballot types](protocols/ballot-types.md)). |
| **Bulletin board** | The public, append-only record of an election: the BBSC, or the DB board in no-chain mode. |
| **Cipher tally** | The encrypted sum of all sanitized counted ballots. |
| **Client obligations** | What Core requires of every client, the Interface included: hosting, validation, mapping retention, bundlers, receipts ([client obligations](protocols/client-obligations.md), [BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)). |
| **Config hash** | `config_hash`: the hash of an attempt's BBSC configuration $\mathcal{P}$, with the party list and *t*, ABI-encoded ([ADR-0065](adr/0065-canonical-encodings.md)). Each authority signs it in DKG round 0 ([BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)). |
| **Conformance suite** | Core's open test suite for clients: encoding and validation vectors, integrity checks, receipt format. Clients publish their results ([BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)). |
| **Counted list** | The ballots that count: per credential the verified ballot (`single`) or the latest verified one (`last_counts`). Core posts it with the cipher tally; verifiers rebuild it themselves ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)). |
| **Ballot cap** | `max_ballots_per_leaf`: the most ballots one credential may submit in an attempt, rejected ones included ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). |
| **Credential** | What authenticates a voter on chain: an SPK (P-256 or secp256k1) or an EOA address. |
| **Eligibility root** | The Merkle root of all credentials of an attempt, stored on the BBSC. |
| **Decryption window** | The phase in which the BBSC accepts partial decryptions: open after *q* tally attestations, if at least `min_counted` ballots are counted, until the decryption deadline. |
| **Deadline schedule** | The durations within which each step must finish: each DKG round, the verification window after the end time, then the attestation, decryption and result windows. Each has a defined outcome when missed and must exceed the chain's forced-inclusion delay ([BA-16](adr/Base_Architecture.md#ba-16-deadline-schedule)). |
| **Forced-inclusion delay** | On an L2, how long a user needs to force a transaction in through L1 when the sequencer ignores it ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). |
| **Key holder** | Any holder of a DSK share: the authorities plus Core-API. There are *n* of them. |
| **Key-holder agent** | The native program (`rayshomar-cli`) in which an authority keeps its SSK and DSK share and takes part in DKG and decryption ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent)). |
| **Leaf** | A credential's entry in the eligibility tree: the hash of role, kind, credential and weight. On chain it identifies a voter or authority pseudonymously ([eligibility §3](protocols/eligibility.md#3-the-eligibility-tree-state-starting)). |
| **Minimum counted ballots** | `min_counted`: below this many counted ballots the tally is never decrypted, so a vote always hides among others ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)). |
| **Partial decryption** | One key holder's contribution to decrypting the cipher tally, with a proof that it is correct. |
| **Party list, party index** | The ordered list of key holders on the BBSC: the authorities' leaves plus Core-API's operator. A key holder's position in it is its party index ([BA-13](adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)). |
| **Permissioned-chain label** | The mark on an election run on a permissioned chain: it gives no privacy or integrity guarantee against the chain operator ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). |
| **Readiness report** | Core-API's list, during Ready, of what would block a start and what needs the organizer's attention ([BA-17](adr/Base_Architecture.md#ba-17-readiness-report)). |
| **Safe, Safe module** | Safe is a widely used multisig smart-contract wallet. A Safe module is a contract the Safe's owners enable to act for it within limits; the DSC is one ([BA-14](adr/Base_Architecture.md#ba-14-deployer-contract)). |
| **Sanitization** | Homomorphically multiplying a ballot by its encrypted validity bit, so an invalid ballot contributes zero. |
| **Sequencer** | The node that orders an L2's transactions and sets its timestamps, within the protocol's bounds. |
| **Session ID** | `session_id`: identifies an attempt's single DKG session, `keccak256(abi.encode("rayshomar/dkg/v1", chain_id, bbsc))` ([key generation §1](protocols/key-generation.md#1-parties-and-parameters), [ADR-0069](adr/0069-typed-abi-encoding-of-tagged-hashes.md)). |
| **Skipped** | The final status of an older ballot that Core did not verify, because a newer ballot of the same leaf is already verified (`last_counts` only, [BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). |
| **Submission receipt** | Core-API's signed statement that its bundler endpoint took a given UserOp, kept by the client. A receipt for a ballot missing from the BBSC is evidence against the relay ([BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)). |
| **Superseded** | Under `last_counts`, any ballot of a leaf other than its newest verified one. Derived from the statuses, never stored ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). |
| **The Interface** | Raygostaran's proprietary products that use Core (Main API, web apps, …). |
| **Release manifest** | The maintainers' signed list of the digests of a reproducible release (WASM modules, CLI and agent binaries) and of the DKG backends approved for production ([BA-24](adr/Base_Architecture.md#ba-24-signed-release-manifest)). |
| **Registration mode** | Whether credentials may be registered through the Interface or with tokens (`interface_or_token`), or only with organizer-distributed tokens (`token_only`) ([BA-18](adr/Base_Architecture.md#ba-18-registration-and-eligibility)). |
| **Result attestation** | A verifier's on-chain statement that the partials it checked combine to a given result; *q* of them let anyone post the result ([BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)). |
| **Tally attestation** | A verifier's on-chain statement that it re-verified the ballots and that the posted counted list and cipher tally are correct; *q* of them open the decryption window. |
| **Verifier set** | The tally verifiers of an attempt: proposed by the Interface, approved by every authority in DKG round 0, never including Core-API ([BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)). |
| **Verified flag** | The BBSC record of a ballot's proof check, also called its status: `pending`, then exactly one final status, `verified`, `rejected` or `skipped` ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). |

### 12.4 Notation

Symbols follow the [foundations paper](foundations.md) wherever it defines one ([BA-03](adr/Base_Architecture.md#ba-03-paper-properties-and-notation)). The last column links to where the paper first introduces the symbol; symbols without a link are Rayshomar-Core's own.

| Symbol | Meaning | Introduced in the paper |
|---|---|---|
| $\mathcal{E}$ | An election. Each run of it is an attempt with its own BBSC (§8). | [Model and Notations](foundations.md#model-and-notations) |
| $\mathcal{P}$ | The election's parameters: the configuration recorded on the BBSC (ballot type and parameters, voting window, *t*, *q*, verifier set, `min_counted`, re-voting policy, ballot cap, deadlines, …). | [Model and Notations](foundations.md#model-and-notations) |
| $V_i$, $\mathcal{V}$, $N$ | Voter $i$; the voters, i.e. the voter credentials committed in the eligibility root; $N = \lvert\mathcal{V}\rvert$. | [Model and Notations](foundations.md#model-and-notations) |
| $C_j$, $\mathcal{C}$, $J$ | Candidate (option) $j$; the candidates; $J = \lvert\mathcal{C}\rvert$. | [Model and Notations](foundations.md#model-and-notations) |
| $A_k$, $\mathcal{A}$, $K$ | Authority $k$; the authorities; $K = \lvert\mathcal{A}\rvert$. | [Model and Notations](foundations.md#model-and-notations) |
| $\mathbf{v}_i$ | Voter $i$'s plaintext ballot $(v_{i,1}, \dots, v_{i,J})$. The ballot type encodes it as the entries $m_0 \dots m_{L-1}$ ([ballot types §1](protocols/ballot-types.md#1-the-ballot-type-framework)). | [Model and Notations](foundations.md#model-and-notations) |
| $\Omega$ | The valid ballot space: the ballots the ballot type's `Valid` accepts, given the parameters and, for some types, the voter's weight. | [Model and Notations](foundations.md#model-and-notations) |
| $w_i$ | Voter $i$'s weight, from its eligibility leaf (1 when unweighted). | — |
| $\tau_{\text{start}}$, $\tau_{\text{end}}$ | Start and end of the voting window. | [Election Initialization](foundations.md#election-initialization) (as *startTime*, *endTime*) |
| $\mathbf{BB}$ | The bulletin board: the BBSC, or the DB board in no-chain mode. | [Blockchain, Notation](foundations.md#notation) |
| $\lambda$ | Security parameter, fixed by the TFHE parameter set (`tfhe_params`). | [FHE, Notation](foundations.md#notation-1) |
| $\mathbf{c}_i$, $\pi_i$ | Voter $i$'s encrypted ballot (the payload field `ct`) and its ZK proof. When a voter submits several ballots, $\mathbf{c}_i^{(s)}$ is the $s$-th, and $\mathbf{c}_i$ alone means the counted one. | [FHE, Notation](foundations.md#notation-1), [ZKP, Notation](foundations.md#notation-2) |
| $\mathbf{c}_{\text{tally}}$ | The cipher tally: the sum of the sanitized counted ballots. | [FHE, Notation](foundations.md#notation-1) |
| $\mathbf{v}_{\text{tally}}$ | The decrypted tally, which the ballot type decodes into the result. | [FHE, Notation](foundations.md#notation-1) |
| *n* | Number of key holders: the *K* authorities plus Core-API, so $n = K + 1$. Core-API is party *n*, the last in the party list. | — |
| *t* | Decryption threshold: any *t* key holders can decrypt, fewer cannot. Always $2 \le t \le n$. | — |
| *q* | Number of verifier attestations required for the tally and for the result; $q \ge 2$ outside development ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)). | — |
| $\mathrm{DSK}_k$, $\mathrm{VK}_k$ | Key holder $k$'s share of the decryption key; its public verification data, used to check its partial decryptions. | [MPC, Notation](foundations.md#notation-3) (as $sk_{A_k}$); $vk$ in [ZKP, Notation](foundations.md#notation-2) |
| $\delta_k$, $\pi_k^{\text{dec}}$ | Key holder $k$'s partial decryption of $\mathbf{c}_{\text{tally}}$ and its proof of correct decryption. | [MPC, Notation](foundations.md#notation-3) (the proof as $\pi_k$) |
| *W* | Tally width in bits ([ballot types §1.2](protocols/ballot-types.md#12-widening-and-overflow)). | — |
| $H(\cdot)$ | keccak256, unless a document says otherwise ([data formats](protocols/data-formats.md)). | — |

Symbols are written as LaTeX math (`$…$`); Mermaid diagrams use plain text such as `c_tally` or `DSK_k`.

## 13. Documentation map and conventions

### 13.1 Where to find what

| Document | Read it to learn |
|---|---|
| [README.md](../README.md) | What the repo is, quick start, links |
| **docs/overview.md** (this file) | The big picture, the life cycle and the glossary |
| [docs/foundations.md](foundations.md) | The academic paper behind Rayshomar: the election model, the ideal properties, why each building block is needed, and where the notation comes from |
| [docs/security-model.md](security-model.md) | Trust assumptions, threats, guarantees and limits |
| [docs/adr/Base_Architecture.md](adr/Base_Architecture.md) and [docs/adr/](adr/README.md) | Why each major decision was made: the base architecture (BA-01–BA-27), then later ADRs |
| [docs/reviews/](reviews/) | Design reviews and their findings, which the decisions cite |
| [docs/protocols/ballot-types.md](protocols/ballot-types.md) | Ballot encoding, validity predicates and tally per ballot type |
| [docs/protocols/eligibility.md](protocols/eligibility.md) | Credentials, registration and the Merkle tree |
| [docs/protocols/ballot-submission.md](protocols/ballot-submission.md) | Aided and self-pay ballot paths |
| [docs/protocols/key-generation.md](protocols/key-generation.md) | DKG interface and outputs |
| [docs/protocols/threshold-decryption.md](protocols/threshold-decryption.md) | Partial decryption, proofs and combining |
| [docs/protocols/data-formats.md](protocols/data-formats.md) | Serialization, hashing and large-blob references |
| [docs/protocols/client-obligations.md](protocols/client-obligations.md) | What Core requires of the Interface and other clients |
| [wasm/Design.md](../wasm/Design.md) | Module interfaces, WASM builds and serving |
| [cli/Design.md](../cli/Design.md) | Native CLI commands, key-holder agent and end-to-end testing |
| [contracts/Design.md](../contracts/Design.md) | Each contract's role, state and access control |
| [src/Design.md](../src/Design.md) | Core-API's internal structure and relationships |
| [db/Design.md](../db/Design.md) | Every table and column, and its life cycle |
| `*/README.md` | How to build, run and test each part |

### 13.2 Conventions
- **Kinds of documentation.** *Explanation* lives in `docs/` and `*/Design.md`. *Reference* lives in the code: utoipa annotations → Swagger at `/docs`, rustdoc (which flows into the wasm-bindgen `.d.ts` files), Solidity NatSpec (→ `forge doc`), and SQL `COMMENT ON`. *How-to* lives in the `README.md` files.
- **Single source of truth.** While a part is 📐, its design doc is the spec. Once it is ✅, the doc links to the code instead of repeating signatures.
- **Status markers** (✅ 🚧 📐 ❓) on every part and section, describing what is merged on `main`, never who is working on it; **Proposed** marks ideas that are not yet confirmed ([BA-01](adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).
- **Requirement IDs.** Every testable normative statement in `docs/protocols/` and `docs/security-model.md` starts with a stable ID such as **[BS-07]**, which design docs, code and tests cite (BA-01 point 4).
- **Normative words.** MUST, SHOULD and MAY ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)) are used only in `docs/protocols/` and `docs/security-model.md`.
- **Diagrams** are Mermaid, so they render on GitLab and in editors and can be reviewed in diffs.
- **Decisions.** Each behavior cites the base-architecture section (BA-nn) or the later ADR that decided it. A change to anything either decided needs a new ADR that amends or supersedes it ([BA-01](adr/Base_Architecture.md#ba-01-decision-records-and-documentation)).
