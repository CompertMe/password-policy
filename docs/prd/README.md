# Password Policy PRD index

## Product in one paragraph

`compertme/password-policy` checks a password against the rules NIST SP 800-63B rev 4 recommends and says why it was rejected, for any PHP app. AI coding tools now write sign-up forms quickly, and often repeat old password rules and leave out the checks NIST asks for; this package gives those apps tested defaults (P001).

## Numbering

- One decision per PRD; P001 covers the whole package by choice. IDs are `P###`; rules are `P###-R#`; file names are `P###-short-kebab-title.md`, or `P###-feature--decision.md` when a feature is split into several PRDs.
- Numbers are never reused or renumbered.
- To change an accepted decision, write a new PRD that supersedes it ("Superseded by P0xx"), amends named rules ("Amended by P0yy (R1, R4)"), or makes an exception to one ("Exception in P0yy-R3 (to R13)"). The old file's text is never edited, apart from its Status and Related lines, a "Needs TDR" line replaced by the TDR that settles it, and approved corrections that change no meaning.

## Statuses

| Status | Meaning |
| --- | --- |
| Proposed | Written, waiting for approval. Stays here while any question is Open. |
| Accepted | No question is Open, and the person who makes product decisions approved this written version. Engineers can build it. |
| Rejected | Considered and not adopted. Kept for history. |
| Superseded | Replaced by a newer PRD, linked as "Superseded by P0xx". |

## Conventions

| Convention | Value | Decided by |
| --- | --- | --- |
| Product decisions are made by | CompertMe (maintainer) | CompertMe, 2026-12-03 |
| Decision records are committed on | `main` directly | CompertMe, 2026-12-03 |
| PRD language | English | CompertMe, 2026-12-03 |
| Default owner of "Needs TDR" items | CompertMe | CompertMe, 2026-12-03 |

## Index

| ID | Title | Area | Status |
| --- | --- | --- | --- |
| [P001](P001-password-policy.md) | Password policy | The whole package | Accepted, amended by P002 and P003 |
| [P002](P002-repeated-and-sequential-characters.md) | Repeated and sequential characters | Blocklist and quick rules | Accepted, amended by P003 |
| [P003](P003-tatweel-and-digit-rollover.md) | Tatweel in the length, and 0 after 9 in a sequence | Length, blocklist and quick rules | Accepted |

## Glossary

| Term | Meaning |
| --- | --- |
| Quick rules | Length, blocklist, user words, the run rule when on, and the app's own quick rules; they run on every check, including the live check (P002-R13) |
| Slow rules | History, the breach check and the app's own slow rules; they run only after every quick rule passed (P001-R21) |
| Screening | Comparing a password with a blocklist or a breach service; a check refuses to run without it unless waived (P001-R2) |
| Legacy login ceilings | Looser limits for passwords set before the current limits, used only at login (P001-R32) |

## Change log

| Date | Change |
| --- | --- |
| 2026-12-03 | P001 added and accepted: one PRD for the whole package, including the P0 changes (P001-R29 to P001-R42) |
| 2026-12-03 | P001 Related line corrected, approved by CompertMe: P001-R17 and P001-R29 to P001-R42 are built (commits 0e54e79 and 431d2bb). No rule changed |
| 2026-12-05 | P002 added and accepted: the pattern blocklist and the opt-in run rule. Amends P001 (R1, R22) and replaces the answer to P001-Q5 |
| 2026-12-05 | P002 sources corrected, approved by CompertMe: S2 no longer names another project's paths, and S3 is dropped. No rule changed |
| 2026-12-05 | P002-R1 wording corrected, approved by CompertMe: it says the repeat is looked for in the folded form, as P002-R3 already did. No rule changed |
| 2026-12-26 | P003 added and accepted: tatweel doesn't count toward the minimum, and 0 follows 9 in a sequence. Amends P001 (R5) and P002 (R2) |
