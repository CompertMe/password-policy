# TDR-007 Stateless rules: the breach outcome is returned, never stored

| Field | Value |
| --- | --- |
| ID | TDR-007 |
| Status | Accepted |
| Area | Architecture |
| Created | 2026-12-03 |
| Related | P001 (P001-R26, P001-R36 to P001-R39) |
| Approved by | CompertMe, 2026-12-03 |

## Context

A policy is built once and shared, and every setting returns a new policy (P001-R26, S1). The result of a full check must tell the app what the breach check found, and two checks in a row must give independent outcomes (P001-R36, P001-R39). A shared policy can serve many requests on a long-running worker such as Octane (S2).

## Decision

Rules keep no state between checks: the breach rule gets an `evaluate()` method that returns the outcome, `check()` stays a thin wrapper over it, and `PasswordPolicy::check()` calls `evaluate()` and puts the outcome in the `Result` (S2).

## Why

- A rule that stored its last outcome on a shared policy could show one request another request's outcome on a long-running worker (S2, TDR-007-Q1).

## Rules

- No rule writes to its own properties during a check (S2).
- The breach outcome reaches the app only through the `Result` (S2, P001-R36).
- The breach rule still implements `Rule`, through `check()` (S2).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Store the last outcome on the rule | One request could read another request's outcome on a shared policy (TDR-007-Q1). |

## Consequences

- Gain: safe on long-running workers (TDR-007-Q2).
- Cost: `PasswordPolicy::check()` calls `evaluate()` itself instead of treating the breach check as an ordinary rule (TDR-007-Q2).

## Open questions

### TDR-007-Q1: Why keep rules stateless?

- **A.** A shared policy serves many requests; a stored outcome could leak between them **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-007-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: safe on long-running workers. Cost: the policy calls `evaluate()` itself. Revisit: none **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

## Sources

- S1: `README.md:74` (commit e443a9f): "Build the policy once and share it. Every setting method returns a **new** policy"
- S2: "P0: core changes before the first release", review notes shared by CompertMe on 2026-12-03 (not in this repository), P0-3: "Keep the rules stateless. A policy is built once and reused, including across requests on long-running workers such as Octane, so the outcome must not be stored inside `NotBreached`."; "Add `NotBreached::evaluate(string $password): BreachCheck`"; "Keep `check()` as a thin wrapper over it, so `NotBreached` still implements `Rule`."; "In `PasswordPolicy::check()`, call `evaluate()` directly."
