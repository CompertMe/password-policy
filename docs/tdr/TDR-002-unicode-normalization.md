# TDR-002 Unicode normalization: NFC for length and hashing, a folded form for comparisons, intl or the polyfill

| Field | Value |
| --- | --- |
| ID | TDR-002 |
| Status | Accepted |
| Area | Text handling |
| Created | 2026-12-03 |
| Related | P001 (P001-R5, P001-R10, P001-R14) |
| Approved by | CompertMe, 2026-12-03 |

## Context

NIST asks verifiers that accept Unicode to apply NFC before hashing, and to count each code point as one character (S1). Lengths are counted after NFC, and the blocklist and user words are compared in a looser form so spellings people treat as the same are caught (P001-R5, P001-R10). The package runs on any PHP server (P001).

## Decision

Lengths and the form handed to hashing use NFC; blocklist and user-word comparisons use a folded form built from NFKD, with invisible characters and marks removed, case folded and look-alike letters swapped, then NFC (S2, S3). Normalization uses intl's `Normalizer` when the extension is installed, and `symfony/polyfill-intl-normalizer` when it isn't (TDR-002-Q1).

## Why

- NIST names NFC before hashing and counts code points (S1).
- The folded form catches the spellings P001-R10 lists other than leet speak, which a separate normalizer reads (P001-R10, S3, S7).
- The polyfill is in `composer.json` "require", so the fallback is always installed and the package works on servers without intl (S4, TDR-002-Q1).
- CI passed all 8 jobs, PHP 8.2 to 8.5, with and without intl (S5, TDR-002-Q1).

## Rules

- Code calls normalization only through the package's text helper, which imports `Normalizer` (S2, TDR-002-Q3).
- Length checks and `PasswordPolicy::normalize()` use NFC; blocklist and user-word comparisons use the folded form (S2, S3, P001-R5).
- `ext-intl` stays in "suggest", never in "require" (S4, TDR-002-Q1).
- CI runs each supported PHP version, 8.2 to 8.5, with and without intl (S8).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Require `ext-intl` in `composer.json` | `composer install` would fail on servers without intl (TDR-002-Q1). |
| No normalization | Goes against NIST's recommendation to apply NFC before hashing (S1, TDR-002-Q3). |

## Consequences

- Gain: the same results on any server apart from the rare sequences below, and CI tests both setups (TDR-002-Q2, TDR-002-Q3).
- Cost: the polyfill's Unicode data is a little older, so a few rare sequences normalize differently without intl (TDR-002-Q2, S6).

## Revisit when

- A CI test shows a difference between the polyfill and intl (TDR-002-Q2).

## Open questions

### TDR-002-Q1: Why intl with the polyfill as fallback?

- **A.** Use intl when installed and the polyfill otherwise; the polyfill is in "require" so the fallback is always there; requiring `ext-intl` would make `composer install` fail on servers without it **(Recommended)**

**Recommendation:** A. CI passed with and without intl.

**Answer:** A (stated), decided by CompertMe on 2026-12-03, in a side chat of this session.

### TDR-002-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: same results everywhere, both setups in CI. Cost: older Unicode data in the polyfill. Revisit: a CI difference between the two **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-002-Q3: Three points the first answers didn't cover

1. Make "only the text helper touches `Normalizer`" a rule (the code already does this).
2. Reject "no normalization" because it goes against NIST's NFC recommendation (NIST says SHOULD).
3. Narrow the gain to "the same results on any server apart from a few rare sequences".

- **A.** Accept all three **(Recommended)**
- **B.** Change some

**Recommendation:** A. Each matches the code or the sources.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

## Sources

- S1: NIST SP 800-63B, https://pages.nist.gov/800-63-4/sp800-63b.html, §3.1.1.2, read 2026-12-03: "the verifier SHOULD apply the normalization process for stabilized strings using the Normalization Form Canonical Composition (NFC)"; "This process is applied before hashing the byte string that represents the password."; "Each Unicode code point SHALL be counted as a single character when evaluating password length."
- S2: `src/Text.php:7` (commit e443a9f): "use Normalizer as UnicodeNormalizer;"; `src/Text.php:68-70`: `nfc()` returns `self::normalize($text, UnicodeNormalizer::FORM_C)`; `src/Text.php:86-88`: `length()` returns "mb_strlen(self::nfc($text), 'UTF-8')"; `src/PasswordPolicy.php:112-114`: `normalize()` returns "Text::nfc($password)". No other file in `src/` uses intl's `Normalizer` class (the package's own `Normalizer` interface is a different thing).
- S3: `src/Text.php:160-179` (commit e443a9f): `fold()` starts with "self::normalize($text, UnicodeNormalizer::FORM_KD)" and ends with "self::normalize($text, UnicodeNormalizer::FORM_C)"; `README.md:211-217`: the folded spellings.
- S4: `composer.json:14`: "symfony/polyfill-intl-normalizer": "^1.31"; `composer.json:17`: "ext-intl": "Faster Unicode normalization; without it, symfony/polyfill-intl-normalizer does the same work in plain PHP."; `vendor/symfony/polyfill-intl-normalizer/composer.json:24`: "classmap": [ "Resources/stubs" ], so its `Normalizer` class loads only when no `Normalizer` class exists.
- S5: CI run 47108684282, https://github.com/CompertMe/password-policy/actions/runs/47108684282, 2026-12-03: 8 jobs (PHP 8.2, 8.3, 8.4, 8.5, each with and without intl), each "Tests: 623 passed (2624 assertions)".
- S6: `README.md:244` (commit e443a9f): "On a server without `intl`, the polyfill's Unicode data is a little older, and a few rare sequences (some Hangul and newer Arabic-script marks) normalize differently."
- S7: `src/Normalizers/LeetSpeak.php:9-11` (commit e443a9f): "Reads common "leet speak" swaps back as letters: "p@ssw0rd" becomes "password""
- S8: `.github/workflows/tests.yml:18-20` (commit 74f94b3): "php: ['8.2', '8.3', '8.4', '8.5']"; "intl: [true, false]"
