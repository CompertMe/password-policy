# Password Policy TDR index

## Numbering

- One technical decision per TDR. IDs are `TDR-###`; file names are `TDR-###-short-kebab-title.md`.
- Numbers are never reused or renumbered.
- To change an accepted decision, write a new TDR: it supersedes the old one ("Superseded by TDR-0xx") or amends one part of it ("Amended by TDR-0yy (<part>)"). The old file's text is never edited, apart from its Status and Related lines and approved corrections that change no meaning.

## Statuses

| Status | Meaning |
| --- | --- |
| Proposed | Written, waiting for approval. Stays here while any question is Open. |
| Accepted | No question is Open, and the person who approves technical decisions approved this written version. The code must follow it. |
| Rejected | Considered and not adopted. Kept for history. |
| Deprecated | No longer applies, and nothing replaced it. |
| Superseded | Replaced by a newer TDR, linked as "Superseded by TDR-0xx". |

## Conventions

| Convention | Value | Decided by |
| --- | --- | --- |
| Technical decisions are approved by | CompertMe (maintainer) | CompertMe, 2026-12-03 |
| Decision records are committed on | `main` directly | CompertMe, 2026-12-03, from docs/prd/README.md |
| TDR language | English | CompertMe, 2026-12-03, from docs/prd/README.md |

## Index

| ID | Title | Area | Status |
| --- | --- | --- | --- |
| [TDR-001](TDR-001-framework-free-core.md) | Framework-free core, framework bridges as separate packages | Architecture | Accepted |
| [TDR-002](TDR-002-unicode-normalization.md) | Unicode normalization: NFC, a folded form, intl or the polyfill | Text handling | Accepted |
| [TDR-003](TDR-003-explicit-screening.md) | Explicit screening and a required outage choice | Security | Accepted |
| [TDR-004](TDR-004-byte-limit.md) | Byte limit from the hash algorithm, login-input checks, NIST diagnostics | Security | Accepted |
| [TDR-005](TDR-005-check-order.md) | Check order: broken input, quick rules, slow rules | Architecture | Accepted |
| [TDR-006](TDR-006-codes-public-api.md) | Violation codes and params are public API | API | Accepted, amended by TDR-009 |
| [TDR-007](TDR-007-stateless-rules.md) | Stateless rules: the breach outcome is returned | Architecture | Accepted |
| [TDR-008](TDR-008-user-word-matching.md) | User-word matching: compare the whole password | Rules | Accepted |
| [TDR-009](TDR-009-public-api.md) | The public API frozen by 1.0.0 | API | Accepted |

## Stack at a glance

- **Architecture:** PHP core with no framework, PSR-18/PSR-17 for HTTP, bridges as separate packages (TDR-001); three-stage check order (TDR-005); stateless rules (TDR-007)
- **Text handling:** NFC for length and hashing, a folded form for comparisons, intl or `symfony/polyfill-intl-normalizer` (TDR-002)
- **Security:** no check without a screen, required outage choice (TDR-003); byte limit from the hash algorithm, login-input checks, NIST diagnostics (TDR-004)
- **API:** violation codes and param names are public API (TDR-006)
- **Rules:** user words compared with the whole password by default (TDR-008)

## Change log

| Date | Change |
| --- | --- |
| 2026-12-03 | TDR-001 to TDR-008 added and accepted, from the "Needs TDR" items of P001 |
| 2026-12-05 | TDR-009 added and accepted: the public API frozen by 1.0.0; amends TDR-006 |
