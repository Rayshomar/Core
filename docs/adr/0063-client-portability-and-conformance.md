# ADR-0063: Client portability and conformance — passkey binding, voters' own endpoints, a conformance suite, optional allowed origins

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0055](0055-client-obligations-and-mapping-retention.md) (client obligations), [ADR-0010](0010-signature-schemes-p256-and-secp256k1.md) (WebAuthn credentials)

## Context

The [foundations paper](../foundations.md) expects one Core and many Interfaces. An eligible voter should be able to vote through Core directly or through any Interface; the Interface should let voters use their own node provider; and Interfaces "should obey some measures to be allowed". The [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md) found three gaps:

- **D6.** A WebAuthn credential is scoped to a domain. A synced passkey created on one Interface's domain works only there, and on origins that domain lists as related. Credentials cannot be replaced after Starting ([ADR-0021](0021-credential-lifecycle.md)). So a passkey voter can vote only through that Interface's page, which defeats T21's mitigation of using an independent client.
- **D10.** The client obligations ask for two bundlers, but not for letting voters supply their own endpoint.
- **D9.** There is no way to check a client against the obligations, and no way for an election to restrict which clients serve it.

## Decision

1. **Passkey binding is stated** (D6):
   - in T21, the eligibility spec, the signing module and the client obligations;
   - clients SHOULD tell voters at registration that a passkey ties them to the client's domain;
   - voters who want an independent client register a CLI key or a wallet with a registration token ([ADR-0030](0030-cli-registration-tokens.md)).

   Research item ❓: a backup credential per leaf (two credentials, one counted ballot).
2. **Voters' own endpoints** (D10). Clients SHOULD let voters set their own RPC endpoint for the inclusion check, and their own bundler where the paymaster's sponsorship allows it.
3. **Conformance suite** (D9, first part):
   - Core publishes an open conformance suite for clients: encoding and validation vectors, Subresource Integrity and manifest checks, and the receipt format ([ADR-0062](0062-signed-submission-receipts.md));
   - each client publishes its results;
   - Core does not gatekeep.
4. **Allowed origins, optional per election** (D9, second part). **Proposed** details:
   - $\mathcal{P}$ may list allowed client origins (`allowed_origins`); an empty list means no restriction;
   - the DSC registers the origins' hashes on the SAC together with the eligibility root (`origins[bbsc]`), so validation reads only the SAC's own storage (ERC-7562);
   - the SAC rejects a WebAuthn assertion whose `clientDataJSON` origin is not listed;
   - raw P-256 signatures (CLI keys) and secp256k1 or wallet credentials carry no origin and are not affected, so the CLI and self-pay stay open;
   - the list is part of $\mathcal{P}$, so every authority sees and approves it in round 0 ([ADR-0061](0061-authorities-approve-the-election-parameters.md)).

## Consequences

- **Positive:**
  - Voters and organizers know which clients a credential can use.
  - Independent clients have a public yardstick.
  - An organizer can limit passkey voting to clients it accepts, with the authorities' approval.
- **Negative:**
  - Allowed origins give the organizer power to exclude web clients, which works against neutrality.
  - It only restricts passkey voters: a web client that registers raw local keys through tokens is not stopped, so it is a policy, not a gate.
  - Parsing `clientDataJSON` on chain costs gas.
- **Follow-ups:**
  - where the conformance suite lives and what it covers first;
  - the gas cost of the origin check, measured with the [ADR-0048](0048-performance-targets-before-v1.md) benchmarks;
  - the backup-credential research.

## Related

- [client obligations](../protocols/client-obligations.md), [eligibility](../protocols/eligibility.md), [contracts/Design.md §3](../../contracts/Design.md#3-sac-smart-account-contract), [security model T21](../security-model.md#4-threats-and-mitigations)
