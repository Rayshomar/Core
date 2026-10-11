# ADR-0047: Accepted v1 limitations — cross-election linkability, late rejections, DKG dropouts

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) raised three issues for which the maintainers chose to keep the design and document the limit:

- **[PRIV-03](../reviews/2026-10-11-security-ux-review.md#priv-03-reused-passkeys-link-a-voter-across-elections):** a passkey's P-256 key is the voter's SPK. If a voter reuses one passkey, the same SPK appears in every election, so anyone can link that voter's participation across elections and organizations. WebAuthn signatures on chain also carry the authenticator data and the origin. Considered: a new passkey per election; a per-election key derived from the passkey; documentation.
- **[UX-03](../reviews/2026-10-11-security-ux-review.md#ux-03-pending-verification-can-cost-the-retry):** under `single`, a ballot that skipped Core's pre-verification (self-pay, other bundlers) waits for asynchronous verification and blocks a retry. A rejection posted after the end time leaves no retry. Considered: a flag deadline with retry after it; clients checking their own proof; documentation.
- **[UX-02](../reviews/2026-10-11-security-ux-review.md#ux-02-authorities-must-stay-present-through-a-long-dkg):** the DKG needs every authority through every round, within round deadlines, and since [ADR-0038](0038-dkg-abort-ends-attempt.md) a dropout fails the whole attempt. Considered: a required unattended agent with a scheduled ceremony; requiring a robust backend; both; no change.

## Decision

The design stays as it is for v1. The documentation states:

1. **Cross-election linkability.** Reusing a credential links a voter's participation across elections. Clients may create a new passkey per election to avoid it, but nothing requires it.
2. **Late rejections under `single`.** A ballot still pending, or rejected after the end time, cannot be retried. Voters, and the self-pay clients they use, should vote well before the end. Aided ballots through Core-API's endpoint are pre-verified, so they are rejected before they reach the chain.
3. **DKG dropouts.** Every authority must take part in every DKG round within its deadline. A dropout aborts the DKG and the attempt. The agent's unattended mode stays **Proposed** ([ADR-0032](0032-native-key-holder-agent.md)), and the production backend is not required to tolerate dropouts.

## Consequences

- **Positive:** no new mechanisms in v1; the limits are visible to organizers and auditors.
- **Negative:** the three risks remain. Organizers should plan the DKG with all authorities available, and voters should vote early.

## Related

- [ADR-0010](0010-signature-schemes-p256-and-secp256k1.md), [ADR-0024](0024-ballot-rejection-and-invalid-count.md), [security model §5](../security-model.md#5-limitations-and-non-goals)
