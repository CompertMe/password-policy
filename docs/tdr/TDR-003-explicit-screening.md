# TDR-003 Explicit screening: no check without a screen, and a required outage choice

| Field | Value |
| --- | --- |
| ID | TDR-003 |
| Status | Accepted |
| Area | Security |
| Created | 2026-12-03 |
| Related | P001 (P001-R2, P001-R12, P001-R19) |
| Approved by | CompertMe, 2026-12-03 |

## Context

NIST requires comparing a new password with a blocklist of commonly used, expected or compromised passwords (S1). The package can't ship that list for the app, and no list is bundled in the first release (S6, P001-Q2). The breach service can be down, and the app must choose beforehand what happens then (P001-R19).

## Decision

A check throws a configuration error while the policy has neither a blocklist nor a breach check, unless the app calls `withoutScreening()`; adding a breach check takes an outage choice, `OnUnavailable::Allow` or `OnUnavailable::Reject`, with no default (S2, S3, S4).

## Why

- A policy with no screen would break NIST's blocklist requirement without anyone noticing, so it fails loudly instead (S1, TDR-003-Q1).
- The outage choice is required so the app chooses knowingly between screening every password and keeping sign-up working while the service is down (TDR-003-Q1).

## Rules

- `check()` and `checkQuick()` call the readiness check before anything else (S2).
- Only `withoutScreening()` waives the screen; adding a blocklist or a breach check cancels the waiver (S2, S3).
- An empty blocklist never counts as a screen (P001-R12).
- `withBreachCheck()` keeps the outage choice as a required parameter, and `fromArray()` never builds a breach check (S3, S5).

## Alternatives considered

| Option | Why not |
| --- | --- |
| "Allow" as the default outage choice | Where the breach check is the only screen, passwords could pass with no screening and nobody would know (TDR-003-Q1, S7). |
| "Reject" as the default outage choice | Sign-up would stop every time the breach service is down (TDR-003-Q1). |

## Consequences

- Gain: an app can't forget the screening (TDR-003-Q2).
- Cost: tests that focus on other rules have to call `withoutScreening()` (TDR-003-Q2, S6).

## Open questions

### TDR-003-Q1: Why fail without a screen, and why no default outage choice?

- **A.** No screen breaks NIST silently, so fail loudly; a default "allow" hides unscreened passwords and a default "reject" stops sign-up during outages **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-003-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: screening can't be forgotten. Cost: tests call `withoutScreening()`. Revisit: none **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

## Sources

- S1: NIST SP 800-63B, https://pages.nist.gov/800-63-4/sp800-63b.html, §3.1.1.2, read 2026-12-03: "When processing a request to establish or change a password, verifiers SHALL compare the prospective secret against a blocklist that contains known commonly used, expected, or compromised passwords."
- S2: `src/PasswordPolicy.php:232-243` (commit e443a9f): "if ($this->blocklist === null && $this->breachRule === null && ! $this->screeningWaived) {"; `src/PasswordPolicy.php:570-572`: `checkQuick()` starts with "$this->assertReady();", and `check()` calls `checkQuick()` first (lines 551-554).
- S3: `src/PasswordPolicy.php:492-503` (commit e443a9f): "public function withBreachCheck( BreachChecker $checker, OnUnavailable $onUnavailable, int $minOccurrences = 1, )"; "$p->screeningWaived = false;"; `src/PasswordPolicy.php:476`, in `withBlocklist()`: "$p->screeningWaived = false;"
- S4: `src/OnUnavailable.php:14-20` (commit e443a9f): "enum OnUnavailable: string"; "case Allow = 'allow';"; "case Reject = 'reject';"
- S5: `README.md:313` (commit e443a9f): "The array holds settings only; objects such as the blocklist and the breach checker are added with the methods above."
- S6: `README.md:66` (commit e443a9f): "NIST requires comparing new passwords with a blocklist of common, expected or compromised values, and this package can't ship that list for you."; "To run without one, for example in tests that focus on other rules, say so explicitly with `withoutScreening()`."
- S7: `README.md:190` (commit e443a9f): "If the breach check is your only screen, those passwords are then not screened at all."
