# P003 Tatweel in the length, and 0 after 9 in a sequence

| Field | Value |
| --- | --- |
| ID | P003 |
| Status | Accepted |
| Area | Length, blocklist and quick rules |
| Created | 2026-12-26 |
| Related | Amends P001 (R5) and P002 (R2) |
| Approved by | CompertMe, 2026-12-26 |

## Context

The audit of 2026-12-26 found two passwords the package should refuse and doesn't (S1). `محمد` with 11 tatweels passes the 15-character minimum, though comparing removes tatweel (P001-R10) and only 4 letters are left. `123456789012345` is no sequence, because P002-R2 asks each character to be one more than the one before, and 0 is not one more than 9.

## Decision

Tatweel doesn't count toward the minimum, and 0 follows 9 in a sequence (P003-Q1, P003-Q2).

## Rules

- **P003-R1** Length is counted in characters after NFC normalization; invisible characters anywhere, spaces at either end, Arabic tatweel with any mark typed on it, and the Arabic presentation forms of a mark on its own, don't count toward the minimum (P001-R5, P003-Q1).
- **P003-R2** The pattern blocklist holds every password that is, as a whole, a run of printable ASCII characters (space to `~`) where each character is one more than the one before, or each is one less; 0 counts as one more than 9, and 9 as one less than 0 (P002-R2, P003-Q2).

## Amends

| Rule | Replaced by | Source |
| --- | --- | --- |
| P001-R5 | P003-R1 | (P003-Q1) |
| P002-R2 | P003-R2 | (P003-Q2) |
| P002-R6, the opt-in run rule | Still holds; it reads "sequential" as P003-R2 does | (P003-R2) |

## Examples

| Password | Result |
| --- | --- |
| `محمد` and 11 tatweels | `too_short` (P003-R1) |
| 15 tatweels | `too_short` (P003-R1) |
| `محمد` and 11 of U+FE70, a fatha on a space | `too_short` (P003-R1) |
| 15 Arabic letters and one tatweel | Judged on its 15 letters (P003-R1) |
| `123456789012345`, `543210987654321` | On the pattern blocklist (P003-R2) |
| `909090` | Not a sequence: the direction changes (P003-R2) |
| `Qx-7890-windmill`, run rule at 4 | `character_run` (P003-R2) |

## Not doing

- Marks on a letter still count, so vocalised Arabic isn't refused. `محمد` with 11 fathas therefore still passes the minimum.
- Keyboard rows, repeated groups and other steps (P002-Q2).

## Acceptance criteria

- [ ] `محمد` with 11 tatweels, and with 11 of tatweel's presentation forms, is `too_short` (P003-R1).
- [ ] A password of 15 Arabic letters with a tatweel inside passes the minimum (P003-R1).
- [ ] `123456789012345` and `543210987654321` are on the pattern blocklist, and `909090` is not (P003-R2).
- [ ] With the run rule at 4, a password containing `7890` or `2109` is rejected (P003-R2).

## Open questions

### P003-Q1: Does tatweel count toward the minimum?

**Answer:** No. In the release list CompertMe handed over to be built on 2026-12-26 as a must-fix (S1, C1).

### P003-Q2: Does 0 follow 9 in a sequence?

**Answer:** Yes (agent's recommendation, accepted), decided by CompertMe on 2026-12-26.

## Sources

- S1: Audit release list, 2026-12-26, items C1 and S1 (not committed here).
