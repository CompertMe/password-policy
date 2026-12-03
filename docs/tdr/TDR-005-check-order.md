# TDR-005 Check order: broken input alone, then quick rules, then slow rules

| Field | Value |
| --- | --- |
| ID | TDR-005 |
| Status | Accepted |
| Area | Architecture |
| Created | 2026-12-03 |
| Related | P001 (P001-R8, P001-R21, P001-R22, P001-R23) |
| Approved by | CompertMe, 2026-12-03 |

## Context

Broken or oversized input is reported on its own (P001-R8). The quick rules report every problem at once (P001-R23). History and the breach check cost a slow hash or a network call each (S1). The live check runs only the quick rules (P001-R22).

## Decision

A check runs in three stages and stops at the first that fails: input gates (raw byte budget, valid UTF-8, no NUL, maximum length, byte limit), reported one violation at a time; then every quick rule, all reported together; then the slow rules (S2, S3).

## Why

- A message such as "too short" means nothing for broken UTF-8 (TDR-005-Q3).
- Huge input is rejected before any scanning or normalization (S3).
- Running all quick rules together shows the user every problem at once (P001-R23, TDR-005-Q1).
- Slow rules run last so no hash or network call is spent on a password that is already rejected (TDR-005-Q1).

## Rules

- The raw byte budget is checked before any scanning or normalization (S3).
- A gate failure returns a result with that one violation and runs nothing else (S3).
- Slow rules run only when every quick rule passed (S2, P001-R21).
- Rules the app adds with `withRule()` run with the quick rules; rules added with `withSlowRule()` run with the slow rules (P001-R28).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Run every rule together | Short passwords would be sent to the breach service and hashes spent on passwords already rejected (TDR-005-Q1). |

## Consequences

- Gain: the live check, which runs only the first two stages, stays cheap (TDR-005-Q2, P001-R22).
- Cost: a user can fix every quick problem and only then learn the password is breached (TDR-005-Q2).

## Open questions

### TDR-005-Q1: Why three stages in this order?

- **A.** Broken input first and alone; quick rules together so the user sees everything; slow rules last so no hash or network call is wasted **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-005-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: cheap live check. Cost: "breached" can come after the quick fixes. Revisit: none **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-005-Q3: Is "a message such as 'too short' means nothing for broken UTF-8" one of the reasons broken input is reported alone?

- **A.** Yes **(Recommended)**
- **B.** No, leave it out

**Recommendation:** A. A length or blocklist result on bytes that aren't text would mislead the user.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

## Sources

- S1: `README.md:119` (commit e443a9f): "since each costs a slow hash"; `README.md:182`: "Only the first 5 characters of the password's SHA-1 hash are sent"
- S2: `src/PasswordPolicy.php:551-561` (commit e443a9f): "$quick = $this->checkQuick($password, $context);"; "if ($quick->failed()) { return $quick; }"; "return new Result(self::run($this->slowRules(), $password, $context));"
- S3: `src/PasswordPolicy.php:575-596` (commit e443a9f): "// Too big to even look at: rejected before any scanning or normalization."; "// Broken or oversized input is reported alone, before any other rule processes it."; "$gates = [new ValidEncoding, new NoNulCharacter, $maxLength];"; "return new Result([$violation]);"
