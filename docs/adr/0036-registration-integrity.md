# ADR-0036: Registration integrity — authenticated replacement, statistics, token-only elections

- **Status:** Accepted · Refined by [ADR-0050](0050-registration-bound-to-attempt.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0030](0030-cli-registration-tokens.md), [ADR-0020](0020-eligibility-root-publish-only.md)

## Context

The [2026-10-11 review, SEC-05](../reviews/2026-10-11-security-ux-review.md#sec-05-ballot-stuffing-through-absent-voters-and-replaced-credentials) found two ways for the registration channel, normally the Interface, to stuff ballots:

- **Absent voters.** It registers key pairs it generated for eligible voters who never register themselves. The number of leaves stays within the electorate, and those voters have nothing to look for, so publication ([ADR-0020](0020-eligibility-root-publish-only.md)) cannot detect it.
- **Replacement.** "The last registration wins", so it can replace a voter's credential just before the freeze, which locks the voter out and lets the channel vote instead.

Core could do the same directly in its database. The proof of possession shows that the registrant holds the key, not who they are.

Options considered: authenticated replacement plus transparency and a token-only mode; a registrar signature on every registration; authority sign-off on the root; documentation only.

## Decision

1. **Authenticated replacement.** Once a participant has a registered credential, Core-API accepts a replacement only with either:
   - a signature by the currently registered credential over the new registration message (**Proposed** format: domain tag `rayshomar/replace/v1`, [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation)); or
   - a fresh one-time registration token ([ADR-0030](0030-cli-registration-tokens.md)).

   The Interface's bearer token alone can register a first credential, but not replace one.
2. **Registration statistics.** At Starting, Core-API publishes with the leaf list per-attempt statistics:
   - participants listed and credentials registered, for voters and authorities;
   - registrations per channel (Interface or token);
   - replacements;
   - registrations in the last 24 hours before the freeze;
   - authorities excluded ([ADR-0039](0039-authority-exclusion-needs-confirmation.md)).

   **Proposed:** the exact format in data-formats.
3. **Token-only elections.** A new election setting `registration_mode`: `interface_or_token` (default) or `token_only`. With `token_only`, Core-API accepts registrations only with one-time tokens, which the organizer distributes through its own channel. **Proposed:** in this mode Core-API returns the tokens encrypted to an organizer-supplied public key, so the Interface relays them without being able to read them.
4. **Honest model.** The security model states that the registration channel is trusted for eligibility, and that registering credentials for absent voters cannot be detected; the statistics make bulk late registrations visible.

## Consequences

- **Positive:**
  - Silent replacement of a registered credential is no longer possible.
  - Bulk registrations shortly before the freeze are visible to auditors.
  - Organizers who do not want to trust the Interface for registration can bypass it.
- **Negative:**
  - A voter who loses their key before Starting needs a new token to re-register.
  - In `token_only` elections, distributing tokens is the organizer's work.
  - The registration channel can still register credentials for voters who never register (T6 residual).

## Related

- [eligibility.md §2](../protocols/eligibility.md#2-registration-state-ready), [security model T6, T23](../security-model.md#4-threats-and-mitigations)
