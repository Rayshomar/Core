# ADR-0059: The foundations paper, its property names and its notation

- **Status:** Accepted · Refined by [ADR-0060](0060-properties-and-limits-from-the-paper.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0002](0002-documentation-structure.md) (adds a document to the structure)

## Context

The project owner wrote an academic paper on Rayshomar. It defines an election model and a catalog of ideal properties, derives the system step by step from blockchain, FHE, ZKP and multi-party computation, and argues for the split between Core and the Interface. The paper predates much of the current design: it assumes multi-key FHE, on-chain proof verification and authorities who set the election parameters.

The [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md) compared the paper with the design. Three questions needed a decision before anything else:

- **Where the paper lives,** and how it is kept up to date without rewriting it.
- **Property names.** The security model and the paper name several of the same properties differently (review §4.3).
- **Notation.** The paper's notation is more complete than ours (overview §12.4 had seven symbols), but its indices clash with ours:
  - *i* is a voter in the paper and a key holder in our docs (DSKᵢ, dᵢ, πᵢ);
  - *k* indexes authorities in the paper and counts verifier attestations in our docs;
  - πᵢ is the ballot proof in the paper and the decryption proof in our docs;
  - our cipher tally `T` clashes with the threat IDs T1–T32.

  Options considered: adopt the paper's indices fully and rename the attestation count; adopt the paper's voter and candidate indices but give key holders a new letter; adopt only the paper's sets and objects and keep our indices.

## Decision

1. **The paper lives at [`docs/foundations.md`](../foundations.md)** as the academic complement to the overview. Its own text and references are never edited. Where the design has moved on, a callout (`> [!NOTE] Current design`) is added after the text it concerns, once the maintainers approve it ([review §6](../reviews/2026-10-12-paper-alignment-review.md#6-the-paper-in-docs-and-the-proposed-callouts)).
2. **The security model uses the paper's property names** where both describe the same property, with a *Paper* column linking each property to the paper:
   - S3 **Uniqueness** (one counted ballot per credential);
   - S4 **Ballot validity: well-formedness** and S5 **Ballot validity: rules, without disclosure**;
   - S6 **Recorded-as-cast** (integrity), whose statement now includes that a recorded ballot cannot be altered or removed;
   - S7 **Counted-as-recorded** (correctness);
   - a new property S12 **Liveness** (availability);
   - **Individual verifiability** (voter verification) as the combination of S6, S11 and the counted-list check;
   - the collusion bound becomes **Distributed trust (collusion bound)**.
3. **The design docs adopt the paper's notation, with its indices:**
   - voters $V_i$ ($i = 1 \dots N$), candidates $C_j$ ($j = 1 \dots J$) and authorities $A_k$ ($k = 1 \dots K$), as in the paper;
   - key holders are the authorities plus Core-API, so $n = K + 1$, and Core-API is party *n*. Per-party values are $\mathrm{DSK}_k$, $\mathrm{VK}_k$, the partial decryption $\delta_k$ and its proof $\pi_k^{\text{dec}}$;
   - **the number of verifier attestations, until now *k*, is *q***;
   - the ballot is $\mathbf{v}_i$, its ciphertext $\mathbf{c}_i$ and its proof $\pi_i$; with several submissions, $\mathbf{c}_i^{(s)}$ is the *s*-th;
   - the cipher tally is $\mathbf{c}_{\text{tally}}$ and its decryption $\mathbf{v}_{\text{tally}}$;
   - $\mathcal{E}$, $\mathcal{P}$, $\Omega$, $\mathbf{BB}$, $\lambda$ as in the paper, and $\tau_{\text{start}}$, $\tau_{\text{end}}$ for the voting window (the paper writes *startTime*, *endTime*; *t* is the threshold);
   - EK, EvK, CRS, DSK and VK keep their names. The paper's $\mathbf{PK}$, $sk_{A_k}$ and $vk$ map to them.

   Symbols are written as LaTeX math with standard typesetting ($\mathbf{v}_i$, not $\mathbf{v_{i}}$). Mermaid diagrams use plain text (`c_tally`, `DSK_k`). [Overview §12.4](../overview.md#124-notation) is the reference table and links each symbol to its first appearance in the paper.
4. **Accepted ADRs keep their notation.** Read *k* in ADRs 0001–0058 as *q*; DSKᵢ, VKᵢ, dᵢ and πᵢ as $\mathrm{DSK}_k$, $\mathrm{VK}_k$, $\delta_k$ and $\pi_k^{\text{dec}}$; `T` as $\mathbf{c}_{\text{tally}}$; `N_max` as $N$.

## Consequences

- **Positive:**
  - The paper and the design share one vocabulary, so the paper's reasoning can be read against the design.
  - The security properties can be checked against an explicit ideal.
  - The clash between the cipher tally and the threat IDs is gone.
- **Negative:**
  - A one-time rename across the design docs.
  - Readers of older ADRs must translate *k* to *q*.
  - Math in the docs needs a renderer with math support (GitLab, VS Code and Obsidian all have it).
- **Follow-ups:** the review's design gaps D1–D11, the paper-only properties A1–A9 and the callouts C0–C17 are open ([review §8](../reviews/2026-10-12-paper-alignment-review.md#8-resolution)).

## Related

- [foundations.md](../foundations.md), [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md), [security model §3](../security-model.md#3-security-properties), [overview §12.4](../overview.md#124-notation)
