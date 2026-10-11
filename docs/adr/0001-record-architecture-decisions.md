# ADR-0001: Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Rayshomar-Core will be open-sourced and audited. Many of its decisions (cryptographic approach, chain targets, governance) are being made before the code exists, and the reasons behind them get lost quickly. Reviewers and future contributors need to know *why* the system looks the way it does, not only *what* it does.

## Decision

We will record every significant architectural decision as an Architecture Decision Record (ADR) in `docs/adr/`:

- one decision per file, named `NNNN-short-title.md`, numbered sequentially;
- using the format in [0000-template.md](0000-template.md) (Context → Decision → Consequences), after Michael Nygard;
- an accepted ADR is not rewritten. To change a decision, write a new ADR that supersedes it and update the old one's status line;
- the index in [README.md](README.md) lists every ADR.

## Consequences

- **Positive:** decisions are traceable and reviewable in merge requests; newcomers and auditors can catch up quickly.
- **Negative:** a small writing overhead per decision.
- **Follow-ups:** ADR-0002 to ADR-0015 record the decisions taken during the initial design session.

## Related

- [Documentation conventions](../overview.md#132-conventions)
