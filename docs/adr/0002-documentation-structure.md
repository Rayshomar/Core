# ADR-0002: Documentation structure

- **Status:** Accepted · Refined by [ADR-0059](0059-foundations-paper-properties-and-notation.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

The repository had template READMEs and loose `Design.md` notes. The project needs documentation that explains the overall system, specifies cross-cutting protocols, explains each part in depth, and still avoids duplicating facts that belong in code. Options for the general document were: everything in `README.md`; `README.md` plus `ARCHITECTURE.md`; or a `docs/` hub.

## Decision

We will use:

- a **short `README.md`** that links to **`docs/overview.md`**, the general document (what Rayshomar and Core are, parts, life cycle, glossary);
- **`docs/security-model.md`** for trust assumptions, threats and limits;
- **`docs/adr/`** for decisions ([ADR-0001](0001-record-architecture-decisions.md));
- **`docs/protocols/`** for specs shared by several parts (ballot types, eligibility, ballot submission, key generation, threshold decryption, data formats);
- one **`Design.md`** per part (`src/`, `contracts/`, `wasm/`, `db/`) for explanation, plus a **`README.md`** per part for build/run/test instructions.

Reference material stays in the code: utoipa → Swagger, rustdoc → wasm-bindgen `.d.ts`, Solidity NatSpec → `forge doc`, SQL `COMMENT ON`. While a part is not implemented (📐), its design doc is the spec. Once implemented, the doc links to the code instead of repeating details. Every section carries a status marker (✅ 🚧 📐 ❓).

## Consequences

- **Positive:** each kind of question has one obvious place to look; facts are not duplicated once code exists.
- **Negative:** more files to keep in sync. `CLAUDE.md` lists which doc to update when each part changes.
- **Follow-ups:** move the copied TFHE-rs pages to `docs/reference/tfhe-rs/`.

## Related

- [Overview §13](../overview.md#13-documentation-map-and-conventions)
