# P002 Repeated and sequential characters

| Field | Value |
| --- | --- |
| ID | P002 |
| Status | Accepted |
| Area | Blocklist and quick rules |
| Created | 2026-12-05 |
| Related | Amends P001 (R1, R22). Replaces the answer to P001-Q5 (P002-Q1). Amended by P003 (R2) |
| Approved by | CompertMe, 2026-12-05; sources corrected 2026-12-05; P002-R1 wording corrected 2026-12-05 |

## Context

Apps keep a file of repeated passwords (`aaaa`) and a file of sequential passwords (`1234`) next to a common-password list (S1). Files take time to read, and a developer can forget one when setting up an app (S1). Every line in these two files follows a simple rule, so code can give the same answer (S2). P001 left this check out (P001-Q5); CompertMe asked for it as code instead of files (S1).

## Decision

The package ships a blocklist that recognizes repeated and sequential passwords without a file, and an opt-in quick rule that rejects a run of them anywhere in the password (P002-Q1).

## Rules

**The pattern blocklist**

- **P002-R1** The package offers a blocklist that holds every password whose folded form (P002-R3) is, as a whole, one character repeated, such as `aaaa`, `7777` or `ممممم`; any character counts, though one that folds to two letters, such as `æ` to `ae`, no longer forms a repeat (P002-Q1, P002-Q2, P001-R10).
- **P002-R2** The same blocklist holds every password that is, as a whole, a run of printable ASCII characters (space to `~`) where each character is one more than the one before, or each is one less, such as `abcd`, `4321` or `zyx` (P002-Q2).
- **P002-R3** It is compared like any other blocklist, so case, leet speak and the other forms in P001-R10 are folded first: `ABCD` and `@@@@` are on it (P001-R10).
- **P002-R4** The app adds it like any other list; the policy doesn't use it until the app does (P002-Q1).
- **P002-R5** That blocklist alone is not screening: a policy whose only list is the pattern blocklist, with no breach check, fails the check of P001-R2 (P002-Q4).

**The opt-in run rule**

- **P002-R6** An opt-in quick rule rejects a password that contains, anywhere, a run of at least a minimum number of characters that is repeated as P002-R1 says, or sequential as P002-R2 says (P002-Q1).
- **P002-R7** The run is looked for after folding case and digits, as P001-R10 does, so `ABCD` and `١٢٣٤` are runs (P001-R10, P002-Q2).
- **P002-R8** The minimum is 4 by default, the app can change it, and a minimum below 3 is a configuration error (P002-Q3, P002-Q7).
- **P002-R9** Its violation has a code of its own and an English and an Arabic message; the violation carries only the minimum, never any part of the password (P002-Q5, P001-R25).
- **P002-R10** The rule is turned on and off by a policy setting, which can also come from the config array (P002-Q6, P001-R27).
- **P002-R11** The README explains the pattern blocklist, that it is not screening on its own, and the opt-in rule with its default (P002-Q1, P002-Q4).

**Rules of P001 this changes**

- **P002-R12** A check returns whether the password passed and, when it didn't, each reason found as a code, with the numbers its message needs. The built-in codes are the eleven in the codes table; the app's own rules add codes of their own (P001-R1, P002-R9).
- **P002-R13** A live check while the user types runs only the quick rules: length, blocklist, user words, the run rule when it is on, and the app's own quick rules. Passing it is not final (P001-R22, P002-R6).

## Amends

| P001 | Becomes | Source |
| --- | --- | --- |
| R1 | P002-R12 | (P002-R9) |
| R22 | P002-R13 | (P002-R6) |
| Criterion "A password that fails two quick rules" | Still holds; it doesn't name a count | (P002-R12) |
| Criterion "The live check returns the length, blocklist and user-word codes" | Still holds; the run rule is off by default | (P002-R13) |

## Examples

| Password | Pattern blocklist | Run rule, minimum 4 |
| --- | --- | --- |
| `aaaaaaaa` | on the list (P002-R1) | rejected (P002-R6) |
| `ABCDEFGH` | on the list (P002-R3) | rejected (P002-R7) |
| `ممممممممم` | on the list (P002-R1) | rejected (P002-R6) |
| `Summer1234!` | not on the list (P002-R2) | rejected, `1234` (P002-R6) |
| `student2024` | not on the list (P002-R2) | accepted, longest run `stu` is 3 (P002-R6) |

## Not doing

- A repeated group, such as `abcabc` (P002-Q2).
- Steps other than one, such as `2468` or `aceg` (P002-Q2).
- Keyboard rows, such as `qwerty` or `asdf`; they belong in the app's common-password list (P002-Q2).
- A bundled common-password list: still deferred (P001-Q2).

## Acceptance criteria

- [ ] With only the pattern blocklist and screening waived, `aaaaaaaaaaaaaaa`, `ممممممممممممممم` and 15 `7`s are rejected as blocklisted (P002-R1).
- [ ] Every string of one printable ASCII character repeated 1 to 59 times, and every rising or falling run of printable ASCII of 1 to 59 characters, is on the pattern blocklist (P002-R1, P002-R2).
- [ ] `abcdefghijklmnop`, `ponmlkjihgfedcba` and `ABCDEFGHIJKLMNOP` are rejected; `abcdefghijklmnoq` and `aaaaaaaaaaaaaab` are not (P002-R2, P002-R3).
- [ ] A policy whose only list is the pattern blocklist fails with a configuration error; with a second list or a breach check, it runs (P002-R5).
- [ ] With the run rule at 4, `Summer1234!xyzq` and `xaaaay-long-pass` are rejected with the run code; `student-first-define` is not (P002-R6).
- [ ] With the run rule at 4, `My-ABCD-password` and `pass١٢٣٤word-long` are rejected (P002-R7).
- [ ] The run rule's default minimum is 4; a minimum of 3 is accepted and a minimum of 2 is a configuration error (P002-R8).
- [ ] The run code has an English and an Arabic message, and its only param is the minimum (P002-R9).
- [ ] The config array turns the run rule on with a minimum, and a wrong type fails naming the key (P002-R10).
- [ ] The README has the pattern blocklist, its screening note and the run rule (P002-R11).
- [ ] With the run rule on, the live check returns its code (P002-R13).

## TDRs

Owner of every item: CompertMe.

- TDR-006: violation codes and params are public API (in force)
- TDR-005: check order: broken input, quick rules, slow rules (in force)

## Open questions

### P002-Q1: Reject repeated or sequential characters (`aaaa`, `1234`)? Replaces P001-Q5.

- **A.** No, as P001-Q5 answered
- **B.** Only when the whole password is the pattern, as a blocklist
- **C.** B, plus an opt-in quick rule that rejects a run anywhere in the password **(Recommended)**

**Recommendation:** C. B matches the files apps keep today and NIST's whole-value comparison; matching parts rejects normal words, so it stays opt-in, as P001-Q4 did for user words.

**Answer:** C (agent's recommendation, accepted), decided by CompertMe on 2026-12-05.

### P002-Q2: Which patterns count?

- **A.** One character repeated (any character), and runs that rise or fall by one in printable ASCII; no repeated groups, other steps or keyboard rows **(Recommended)**
- **B.** A, plus repeated groups such as `abcabc`

**Recommendation:** A. It is what the files hold (S2).

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-05.

### P002-Q3: Default minimum run for the opt-in rule?

- **A.** 4 **(Recommended)**
- **B.** 3

**Recommendation:** A. At 3, `student`, `first` and `define` are rejected (`stu`, `rst`, `def`).

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-05.

### P002-Q4: Is the pattern blocklist alone enough screening for P001-R2?

- **A.** No: the check still needs another list or a breach check **(Recommended)**
- **B.** Yes, like any blocklist

**Recommendation:** A. It catches only `aaaa`-like passwords, so an app relying on it alone would look screened and not be.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-05.

### P002-Q5: Does the run rule's message show the run it found?

- **A.** No, only the minimum **(Recommended)**
- **B.** Yes, the run as well

**Recommendation:** A. A run is part of the password, and the result goes into JSON and logs.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-05.

### P002-Q6: How does the app turn the run rule on?

- **A.** A policy setting with the minimum, also in the config array **(Recommended)**
- **B.** Only by adding the rule as its own quick rule

**Recommendation:** A. Every other built-in option is a setting and a config key (P001-R27).

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-05.

### P002-Q7: What happens with a minimum that rejects almost everything?

- **A.** Below 2 is a configuration error **(Recommended)**
- **B.** Below 3 is a configuration error

**Recommendation:** A. A minimum of 1 rejects every password.

**Answer:** B (stated), decided by CompertMe on 2026-12-05.

## Sources

- S1: Request from CompertMe, 2026-12-04: "بدل ما يكون عندنا files كتيرة وناخد وقت كتير في الـ scanning أو reading بتاعة الـ files، وممكن developer ينسى files"; "فأنا عايز أعمل code يحاكي نفس الـ files ديت."
- S2: The two files CompertMe described: `repetitive_passwords.txt` (5,605 lines: each printable ASCII character repeated 1 to 59 times) and `sequential_passwords.txt` (7,693 lines: rising and falling printable ASCII runs of 1 to 59 characters). Both were regenerated by code on 2026-12-04 and matched line for line; `tests/Unit/Blocklists/PatternBlocklistTest.php` builds the same lines.
