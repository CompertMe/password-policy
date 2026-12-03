# TDR-001 Framework-free core, framework bridges as separate packages

| Field | Value |
| --- | --- |
| ID | TDR-001 |
| Status | Accepted |
| Area | Architecture |
| Created | 2026-12-03 |
| Related | P001 (P001-Q3) |
| Approved by | CompertMe, 2026-12-03 |

## Context

The package is offered to any PHP app and needs no framework (P001-Q1, S3). No framework integration goes inside this package, and Laravel support goes in a separate package that requires this one (P001-Q3). The breach check has to call an HTTP API (P001-R18).

## Decision

The core depends on PHP, `mbstring`, `filter`, the PSR HTTP interfaces and the Unicode normalizer polyfill only; framework integrations ship as separate packages that require it (S1, S3, P001-Q3, TDR-001-Q3).

## Why

- The package must work in any PHP app, and the breach check goes through PSR-18 and PSR-17, so any HTTP client the app already uses works (TDR-001-Q1, S2).

## Rules

- `composer.json` "require" lists no framework package (S1).
- The breach checker takes a PSR-18 client and a PSR-17 request factory; the core ships no HTTP client (S1, S2).
- Code that needs a framework lives in a bridge package, never in the core (S3, TDR-001-Q3).

## Alternatives considered

| Option | Why not |
| --- | --- |
| One package with Laravel support inside | Rejected in P001-Q3: Laravel support goes in a separate package (P001-Q3). |

## Consequences

- Gain: framework bridges build on the core without changing it (TDR-001-Q2).
- Cost: the app has to install an HTTP client and request factory itself for the breach check (TDR-001-Q2, S4).
- Cost: each bridge is one more package to maintain (TDR-001-Q2).

## Open questions

### TDR-001-Q1: Why a framework-free core?

- **A.** It must work in any PHP app; HTTP goes through PSR-18 and PSR-17 so any client works **(Recommended)**

**Recommendation:** A. It follows P001's decision and Q3.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-001-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: bridges build on the core unchanged. Cost: the app brings its own HTTP client; one more package to maintain. Revisit: none **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-001-Q3: Do all framework integrations, not only Laravel, go in their own packages?

- **A.** Yes: any framework integration ships as a separate package that requires the core **(Recommended)**
- **B.** Only Laravel; decide others when they come

**Recommendation:** A. P001 already keeps every framework integration out of this package.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

## Sources

- S1: `composer.json:7-15` (commit e443a9f): "php": "^8.2", "ext-filter", "ext-mbstring", "psr/http-client", "psr/http-factory", "psr/http-message", "symfony/polyfill-intl-normalizer"
- S2: `README.md:170-182` (commit e443a9f): "`new GuzzleHttp\Client(['timeout' => 2])`, `new GuzzleHttp\Psr7\HttpFactory()`"; "Any PSR-18 client works."
- S3: `docs/prd/P001-password-policy.md:130` (commit e443a9f): "Laravel or any other framework integration inside this package (P001-Q3)." under Not doing; P001 Decision: "needs no framework".
- S4: `composer.json:18-19` (commit e443a9f): "psr/http-client-implementation": "Needed for the Have I Been Pwned check, e.g. guzzlehttp/guzzle or symfony/http-client."; "psr/http-factory-implementation": "Needed for the Have I Been Pwned check, e.g. guzzlehttp/psr7 or nyholm/psr7."
