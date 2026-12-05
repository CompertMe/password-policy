# TDR-006 Violation codes and their params are public API

| Field | Value |
| --- | --- |
| ID | TDR-006 |
| Status | Accepted |
| Area | API |
| Created | 2026-12-03 |
| Related | P001 (P001-R1, P001-R25). Amended by TDR-009 (Decision: eleven codes, and the rest of the public API) |
| Approved by | CompertMe, 2026-12-03 |

## Context

A check returns each reason as a code with the numbers its message needs (P001-R1). The package ships messages in English and Arabic, and apps can override them or translate the codes with their own translator (P001-R25, S1). NIST asks verifiers to give the reason for a rejection (S2).

## Decision

The ten built-in codes and the names of their params are part of the public API under semantic versioning; the wording of the bundled messages is not (TDR-006-Q1, TDR-006-Q3).

## Why

- Apps translate the codes and build logic on them, so renaming or removing a code breaks them (TDR-006-Q1, TDR-006-Q2).
- Param names are used in message templates as `:name` placeholders, so renaming one breaks an app's overrides (S3, TDR-006-Q3).
- The bundled messages can be improved in any release (TDR-006-Q1); apps that need fixed wording can override them (P001-R25).

## Rules

- Removing or renaming a built-in code, or a param of one, takes a major version (TDR-006-Q2, TDR-006-Q3).
- A new built-in code, and a change to a bundled message, may ship in a minor version (TDR-006-Q1, TDR-006-Q3).
- Every built-in code has a message in every bundled language (P001-R25).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Return messages only, no codes | Apps couldn't translate or act on the reason (TDR-006-Q1). |

## Consequences

- Gain: apps can rely on the codes (TDR-006-Q2).
- Cost: removing or renaming a code needs a major version (TDR-006-Q2).

## Open questions

### TDR-006-Q1: Why are codes public API and messages not?

- **A.** Apps translate codes and branch on them; message wording can improve in any release **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-006-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: apps rely on codes. Cost: removing or renaming a code is a major version. Revisit: none **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-006-Q3: Two versioning points the first answers didn't cover

1. Param names (`min`, `max`, `times`) are public API too: renaming one takes a major version.
2. A new built-in code may ship in a minor version.

- **A.** Accept both **(Recommended)**
- **B.** Change some

**Recommendation:** A. Apps' message overrides use the param names; a new code doesn't break existing ones.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

## Sources

- S1: `README.md:270` (commit e443a9f): "Already using your framework's translator? Skip this class and translate `$result->codes()` yourself."
- S2: NIST SP 800-63B, https://pages.nist.gov/800-63-4/sp800-63b.html, §3.1.1.2, read 2026-12-03: "the CSP SHALL require the subscriber to select a different secret and SHALL provide the reason for rejection."
- S3: `README.md:258` (commit e443a9f): "Override or add sentences with `:name` placeholders for a violation's params"
