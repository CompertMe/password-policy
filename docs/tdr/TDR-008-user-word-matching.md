# TDR-008 User-word matching: compare the whole password

| Field | Value |
| --- | --- |
| ID | TDR-008 |
| Status | Accepted |
| Area | Rules |
| Created | 2026-12-03 |
| Related | P001 (P001-Q4, P001-R14, P001-R15, P001-R16), TDR-002 |
| Approved by | CompertMe, 2026-12-03 |

## Context

NIST lists context-specific words, such as the service's name and the username, among blocklist entries, and requires the entire password to be compared, not substrings (S1). P001 compares user words with the whole password by default, with an opt-in substring mode (P001-Q4, P001-R14, P001-R15).

## Decision

By default the whole password, as a key, is compared with keys built from each user value: the value, each word of at least the minimum word length (4 by default, set by the app), the part of an email before the last @, and, for values of 2 to 4 words, every order of its words and every ordered pair (S2, S4). A key is the folded text without spaces, punctuation and keyboard symbols (S2, TDR-002).

## Why

- NIST requires comparing the entire password, not substrings (S1, TDR-008-Q1).
- Substring matching rejects good passphrases, such as any password containing "example" for a user at example.com (S3, TDR-008-Q1).

## Rules

- The default mode never matches a word inside a longer password (P001-R14).
- The substring mode rejects everything the default rejects, and more (S3, P001-R15).
- Keys are built from the folded form of TDR-002 (TDR-002, S2).
- App-wide words are prepared once, when the rule is built, not on every check (S2).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Substring matching by default | Rejected in P001-Q4 (P001-Q4). |

## Consequences

- Gain: a passphrase that contains the user's name passes (TDR-008-Q2).
- Cost: `mona2026xyz` passes in the default mode (TDR-008-Q2).

## Open questions

### TDR-008-Q1: Why compare the whole password by default?

- **A.** NIST says the entire password, not substrings; substrings reject good passphrases **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-008-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: passphrases with the user's name pass. Cost: `mona2026xyz` passes by default. Revisit: none **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

## Sources

- S1: NIST SP 800-63B, https://pages.nist.gov/800-63-4/sp800-63b.html, §3.1.1.2, read 2026-12-03: "Context-specific words, such as the name of the service, the username, and derivatives thereof"; "The entire password SHALL be subject to comparison, not substrings or words that might be contained therein."
- S2: `src/Rules/NoContextWords.php:135-147` (commit e443a9f): "Each whole value as a key"; "also gives its part before the last @"; "A value of two to four words also gives its words in any order and any two of them"; `src/Rules/NoContextWords.php:171-172`: "the keys of every order of all its words and of every ordered pair"; `src/Rules/NoContextWords.php:226-234`: "The folded text without spaces, punctuation and keyboard symbols"; `src/Rules/NoContextWords.php:51-52`: "App-wide words are folded and reordered here, once, not on every check."
- S3: `README.md:107-109` (commit e443a9f): "`example sentences make long passwords` | accepted | rejected"; "The substring mode rejects everything the default rejects, and more. It is stricter than NIST and can reject good passphrases, as the last row shows."
- S4: `src/Rules/NoContextWords.php:57` (commit e443a9f): "private readonly int $minWordLength = 4,"; `README.md:284`: "`withContextMinWordLength(int)` | 4 | Ignore user words shorter than this (whole values always count)."
