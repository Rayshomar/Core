# ADR-0073: Commit conformance tests to the issue branch and keep each issue's review and fixes in its merge request

- **Status:** Accepted
- **Date:** 2026-10-22
- **Deciders:** Rayshomar-Core maintainers (owner's decision of 2026-10-22, #114)
- **Amends:** [BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation) point 4: conformance tests are no longer written in their own issue and merge request, and "the implementation's merge request" becomes the implementation tasks' commits

## Context

[BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation) point 4 has the conformance tests of security-critical requirements written in their own issue and merge request, before the implementation and by a different session, and merged first so that `main` stays green.

Since 2026-10-20 a planning issue is delivered by one branch and one merge request: at most four tasks, each one developer job committed to the issue branch, and one review of the whole issue at the end. Conformance tasks were the exception: each got its own branch, merge request, review round and merge by the owner, and the implementation tasks waited for that merge. Two more habits came from the roadmap's notes for the planner, not from a decision record:

- every security-critical issue ended with a **review task**: a developer job writing `docs/reviews/<date>-<slice>.md` on the issue branch, which counted toward the four tasks;
- each finding of that review became a **separate issue**.

On M1-4 (#23) that meant !29 for the conformance tests of #102, the review task #105 and eight issues #106–#113, which were then fixed in one commit on the issue branch anyway. The owner had already waived the separate conformance merge request twice, for #93 ([ADR-0070](0070-external-id-format-and-untagged-no-chain-signature-hash.md)) and !25 ([ADR-0072](0072-spk-fingerprint-and-webauthn-signature-rules.md)), so that new vectors landed with the code they test.

## Decision

1. **Conformance tests are a task on the issue branch.** For security-critical requirements, a `Conformance` task of the planning issue commits the tests to the issue branch before the implementation tasks, in its own developer job, so a different session from the implementation's. It has no issue, merge request or review of its own; the review of the issue's merge request covers it. The tests cite their requirement IDs, come with the minimal interface stubs they need to compile, and stay disabled (`#[ignore = "pending #<issue>"]` in Rust, `vm.skip(true)` with the same note in Solidity) until an implementation task removes the markers, so the issue branch's pipeline stays green. Later commits may only remove those markers, or add a case as point 3 allows; any other change to the conformance tests goes back to the planner.
2. **An issue's review is its security review.** No review task is planned. Once every task of an issue is closed, the reviewer reviews its merge request; for a security-critical issue, that review is the security review, against the cited requirements and the [security model](../security-model.md). The reviewer may build and run the merge request's code and write proof-of-concept tests, which are never committed. Its findings, with IDs, severities and proposed fixes, stay in the merge request: one thread per finding and a summary. No per-issue report goes to `docs/reviews/`, which keeps the design reviews and research reports of BA-01 point 1. A doc or ADR that needs a finding as its rationale links to the finding's thread.
3. **Findings are fixed in the same merge request.** A review never files issues or tasks for its findings: it requests changes, and the developer fixes every finding in that merge request. A finding that needs a new conformance case is specified by the reviewer in its thread (input, expected result, requirement ID); the developer adds the case as specified, in its own commit, and the next review round checks that it matches. A finding that needs a design decision goes to the owner; a finding about code that a later planned issue will write is noted on that issue.

## Consequences

- **Positive:**
  - One branch, one merge request, one review and one merge per issue; the implementation no longer waits for a separate merge.
  - The review sees the tests, the implementation and the fixes together, and findings are fixed where they were found.
  - All of an issue's tasks go to the work itself.
- **Negative:**
  - Conformance tests are reviewed only at the end, with the implementation. A wrong test is caught late, unless the implementing developer flags it (it sends the task back to the planner and does not edit the test).
  - A conformance case added for a finding is written by the session that fixes the code. For that case, the reviewer's specification and its check in the next round replace the separate session of point 1.
  - Review findings no longer live in the repository; their rationale is on GitLab.
  - Each security review rests on the reviewer alone, without a separate review task before it.
- **Follow-ups:** none. The pre-v1 audit (#71) reviews the whole code base rather than one issue, so it is not affected.

## Implementation impact

- **Docs and requirements:** status line of BA-01; `CLAUDE.md` (conventions); `CONTRIBUTING.md` (making changes); the [README](README.md) index. No requirement ID changes.
- **Built code affected:** none. The agent tooling outside the repository (workflow, role prompts, dispatcher) follows this ADR, and so does `.claude/agents/`: the reviewer may write files, which its settings limit to its throwaway checkout of the merge request's head, and the developer may no longer create work items.
- **Migration:** the open planning issues #24–#71 drop the separate conformance merge request and the review task from their notes for the planner; so does the [roadmap draft](../../.claude/handoff/02-roadmap-draft.md).
- **Criticality:** process only; low-risk.
- **Order:** immediately, from the next planned issue (#24).

## Related

- [BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation), [ADR-0070](0070-external-id-format-and-untagged-no-chain-signature-hash.md), [ADR-0072](0072-spk-fingerprint-and-webauthn-signature-rules.md)
- Issues #23, #102, #105, #106–#113, #114; merge requests !28, !29
