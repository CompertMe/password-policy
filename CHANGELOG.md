# Changelog

All notable changes to this package are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Violation codes and their params are public API (TDR-006): a change to them is a breaking change.

## [1.1.0] - 2026-12-26

Both changes refuse a few new passwords that 1.0.1 accepted ([P003](https://github.com/CompertMe/password-policy/blob/v1.1.0/docs/prd/P003-tatweel-and-digit-rollover.md)). Login checks, stored hashes and `blocklistForm()` don't change.

### Changed

- 0 follows 9 in a sequence, up and down: `PatternBlocklist` holds `123456789012345`, and `withCharacterRuns()` finds `7890` and `2109`.

### Fixed

- Arabic tatweel no longer counts toward the minimum length, nor do marks typed on it, or the Arabic presentation forms of a mark on its own (U+FE70 and the like): `محمد` with 11 tatweels is `too_short`.
- Spaces next to a mark with no letter at either end no longer count toward the minimum length.

## [1.0.1] - 2026-12-05

No code changes: the same code as 1.0.0, released from a cleaned-up commit history.

## [1.0.0] - 2026-12-05

First release. Requirements: [P001](https://github.com/CompertMe/password-policy/blob/v1.0.0/docs/prd/P001-password-policy.md) and [P002](https://github.com/CompertMe/password-policy/blob/v1.0.0/docs/prd/P002-repeated-and-sequential-characters.md); technical decisions: [TDR-001 to TDR-009](https://github.com/CompertMe/password-policy/blob/v1.0.0/docs/tdr/README.md).

### Added

- `PasswordPolicy::recommended()` with defaults from NIST SP 800-63B rev 4: a 15-character minimum, a 128-character maximum chosen by this package (NIST asks for at least 64), no composition rules; `recommendedWithMfa()` with a minimum of 8.
- Length counted in characters after NFC; invisible characters and outer spaces don't count toward the minimum; a byte limit from `withHashAlgorithm()` (bcrypt: 72 bytes) or `withMaxBytes()`.
- Broken input (invalid UTF-8, NUL, over the maximum or the byte limit) reported alone, before any other rule.
- Whole-password blocklists: `FileBlocklist`, `InMemoryBlocklist`, or your own `Blocklist`; several at once; comparisons fold case, accents, compatibility forms, Arabic and Persian letter variants and digits, invisible characters and leet speak.
- `PatternBlocklist`: every password whose folded form is one character repeated, or printable ASCII rising or falling by one, with no file to ship. It doesn't count as screening on its own.
- User words: a password that is the user's name, email or company is rejected; `withContextSubstrings()` also looks inside the password; `withContextWords()` sets words for every user.
- `withCharacterRuns()`: an opt-in rule that rejects 4 or more repeated or sequential characters in a row anywhere.
- Password history against bcrypt and Argon2 hashes, 5 by default, with `withHashedForm()` and `maxHistoryVerifications()`.
- Have I Been Pwned check over any PSR-18 client (k-anonymity, padding), with a required choice for outages and `minOccurrences`; `Result::breachCheck()` reports what it found.
- `warmUp()` and `assertReady()` to fail at boot; `normalize()` and `blocklistForm()` for the forms to hash and to store; `withHashVerifier()` for your own hasher.
- A guard that refuses to check without screening (a blocklist or a breach check), unless `withoutScreening()` says so.
- Quick and slow rules: `checkQuick()` for live feedback; history, the breach check and your slow rules run only after every quick rule passed.
- Login input checks: `acceptsLoginInput()`, and `checkLoginInput()` with legacy ceilings for passwords set under older limits.
- `diagnostics()` and an opt-in `withStrictNist()` for limits that keep some scripts below 64 characters.
- Messages in English and Arabic, with locale fallback and overrides.
- `fromArray()` for config arrays, strict about unknown keys and types.
- Your own rules with `withRule()` and `withSlowRule()`.

[1.1.0]: https://github.com/CompertMe/password-policy/releases/tag/v1.1.0
[1.0.1]: https://github.com/CompertMe/password-policy/releases/tag/v1.0.1
[1.0.0]: https://github.com/CompertMe/password-policy/releases/tag/v1.0.0
