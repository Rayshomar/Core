# ADR-0032: Key holders run a native key-holder agent

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Supersedes:** [ADR-0017](0017-key-holders-run-in-browser.md)
- **Refines:** [ADR-0030](0030-cli-registration-tokens.md) (authorities always register with a token), [ADR-0026](0026-erc4337-infrastructure.md) (who signs authority UserOps)

## Context

[ADR-0017](0017-key-holders-run-in-browser.md) put the authorities' DKG and partial decryption in the browser, inside the Interface's web page. The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found two problems with that.

- **[SEC-01](../reviews/2026-10-11-security-ux-review.md#sec-01-the-page-host-can-read-or-impersonate-the-key-holders):** the page around the WASM modules can read the unsealed DSK share, call `partial_decrypt` on any ciphertext, and, because the Interface also submits registrations, register its own keys in the authorities' place. Pinned WASM hashes do not help against the surrounding page. The Interface could decrypt individual ballots without Core, although the security model says it is not trusted for privacy.
- **[FEAS-02](../reviews/2026-10-11-security-ux-review.md#feas-02-browser-threshold-key-generation-is-very-likely-infeasible):** production threshold key generation for TFHE, such as Zama's Threshold KMS, runs as server software, and key generation is its most expensive part. A browser tab is very unlikely to cope.

Options considered: a native agent; an independent open-source web app at a content-addressed URL; a sandboxed cross-origin frame; keeping the design and documenting that the Interface is trusted for privacy.

## Decision

- Authorities run DKG and partial decryption in a **native key-holder agent**: `rayshomar-cli`, or a desktop application built from the same crates ([ADR-0015](0015-native-cli-for-direct-participation.md)). The `dkg` and `decryption` crates are used there as native libraries.
- The agent keeps the authority's SSK and DSK share in its own encrypted keystore. They never pass through the Interface or a page it serves.
- Authorities register their SPK **directly with Core-API using a one-time registration token** ([ADR-0030](0030-cli-registration-tokens.md)). Core-API does not accept authority credentials submitted with the Interface's bearer token.
- The agent reads the chain through an RPC endpoint the authority chooses ([ADR-0035](0035-no-chain-mode-for-tests-only.md)). Before DKG round 0 it checks that its own SPK is in the on-chain party list and shows the SPK fingerprints of all parties, so the authorities can compare them with each other out of band.
- The agent signs authority UserOps itself; they still travel the SAC/PSC path ([ADR-0026](0026-erc4337-infrastructure.md)), with large payloads in off-chain storage.
- The Interface may show status and reminders to authorities, nothing more.
- Tally verification stays delegated to verifiers ([ADR-0018](0018-tally-attestations-before-decryption.md), [ADR-0033](0033-attestations-re-verify-every-ballot.md), [ADR-0034](0034-authorities-approve-verifiers.md)).
- **Proposed:** an unattended mode that follows the DKG rounds on its own; WebAuthn is not required for authorities.

## Consequences

- **Positive:**
  - The Interface can no longer read or misuse authorities' shares, and substituting an authority's key becomes visible in the fingerprint check.
  - Heavy key generation runs natively, where production backends run.
  - Authorities use the same code as the integration tests.
- **Negative:**
  - Authorities must install software, and the agent must be released for common desktop platforms.
  - The fingerprint comparison is a manual procedure.
  - Voters still vote in the Interface's page, which therefore remains trusted for each voter's own ballot privacy and cast-as-intended. The security model states this (T21).
- **Follow-ups:**
  - Packaging and signed releases of the agent.
  - **Proposed:** keep WASM builds of `dkg` and `decryption` only if a use for them appears.
  - An open-source voter client as an alternative to the Interface's page.

## Related

- [Review SEC-01, FEAS-02, UX-02](../reviews/2026-10-11-security-ux-review.md), [key-generation.md](../protocols/key-generation.md), [threshold-decryption.md](../protocols/threshold-decryption.md), [wasm/Design.md](../../wasm/Design.md)
