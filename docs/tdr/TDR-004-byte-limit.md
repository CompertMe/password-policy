# TDR-004 Byte limit from the hash algorithm, the login-input checks and NIST diagnostics

| Field | Value |
| --- | --- |
| ID | TDR-004 |
| Status | Accepted |
| Area | Security |
| Created | 2026-12-03 |
| Related | P001 (P001-R6, P001-R24, P001-R29 to P001-R35) |
| Approved by | CompertMe, 2026-12-03 |

## Context

Bcrypt ignores everything after the first 72 bytes, and an Arabic letter takes 2 bytes, an emoji 4 (S1). NIST asks verifiers to verify the entire password, not truncate it, and to permit at least 64 characters (S2). The package never hashes, so it can't detect the app's algorithm (S1). Hashing stays in the app (P001, S1). The package already has a login-input check (P001-R24, S6), and P001 adds legacy login ceilings, diagnostics and a strict NIST mode (P001-R29 to P001-R35).

## Decision

The app tells the policy which algorithm it hashes with; bcrypt sets a 72-byte limit and Argon2 sets none, and a password over the limit is rejected rather than truncated (S3). The login-input checks apply the same limits at login, legacy ceilings let passwords set under older limits log in so the app can force a password change, and diagnostics report when a limit keeps some script below 64 characters (P001-R24, P001-R29, P001-R32, P001-R35).

## Why

- Rejecting at sign-up instead of truncating, with the login-input check at login, means a password that shares the first 72 bytes of the real one can't log in (S1, S2, S6, TDR-004-Q1).
- The app names the algorithm because the core doesn't hash (S1, TDR-004-Q1).
- The login-input check refuses at login what sign-up could never have accepted (TDR-004-Q1).
- Diagnostics exist because the 72-byte limit allows fewer than 64 Arabic characters (TDR-004-Q1, S4).
- Ceilings exist so that adding or lowering a limit doesn't lock out users whose passwords were set before (P001-R32, S7).

## Rules

- The byte limit is set from the algorithm name the app passes, or set and removed by the app directly (S3, P001-R6).
- Sign-up and login use the same maximum length and byte limit; the length counts characters after NFC within a raw byte budget, and the byte limit applies to the larger of the raw and NFC byte counts (P001-R24, S5).
- The yes-or-no login check never accepts input over the current limits, with or without ceilings (P001-R33).
- Ceilings below the current limits are a configuration error, and they never affect sign-up or the live check (P001-R34).
- Diagnostics never throw, read a blocklist or use the network; only the opt-in strict mode turns them into a configuration error (P001-R29, P001-R30).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Truncate passwords at the byte limit | NIST asks verifiers not to truncate (S2, TDR-004-Q1). |
| Hash inside the core | Hashing stays in the app (P001, TDR-004-Q1). |

## Consequences

- Gain: on bcrypt, with the login-input check in place, a password that shares the first 72 bytes of the real one doesn't log in (TDR-004-Q2, S6).
- Cost: on bcrypt, Arabic passwords are limited to 36 characters until the bridge pre-hashes or the app uses Argon2 (TDR-004-Q2, S4).
- Follow-up: pre-hashing before bcrypt, in the Laravel bridge. Owner: CompertMe. (TDR-004-Q2)

## Revisit when

- The Laravel bridge pre-hashes before bcrypt (TDR-004-Q2).

## Open questions

### TDR-004-Q1: Why a byte limit from the app's algorithm, plus the login checks?

- **A.** Reject rather than truncate; the app names the algorithm since the core doesn't hash; the login check refuses what sign-up never accepted; ceilings and diagnostics because 72 bytes is fewer than 64 Arabic characters **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

### TDR-004-Q2: Which consequences hold, and what would reopen it?

- **A.** Gain: no shared-prefix logins on bcrypt. Cost: 36 Arabic characters on bcrypt for now. Follow-up: pre-hashing in the bridge, CompertMe. Revisit: when the bridge pre-hashes **(Recommended)**

**Recommendation:** A.

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-03.

## Sources

- S1: `README.md:392-399` (commit e443a9f): "Bcrypt silently ignores everything after the first 72 bytes, so two passwords that start the same would unlock each other. Bytes are not characters: an Arabic letter takes 2 and an emoji 4."; "The package can't detect your algorithm by itself, since it never hashes."
- S2: NIST SP 800-63B, https://pages.nist.gov/800-63-4/sp800-63b.html, §3.1.1.2, read 2026-12-03: "Verifiers and CSPs SHOULD permit a maximum password length of at least 64 characters."; "verify the entire submitted password (e.g., not truncate it)."
- S3: `src/PasswordPolicy.php:337-349` (commit e443a9f): "PASSWORD_BCRYPT, 'bcrypt' => $this->withMaxBytes(MaxBytes::BCRYPT),"; "'argon', 'argon2i', 'argon2id' => $this->withoutMaxBytes(),"; `src/Rules/MaxBytes.php:31`: "public const BCRYPT = 72;"
- S4: "P0: core changes before the first release", review notes shared by CompertMe on 2026-12-03 (not in this repository), P0-1: "An Arabic-speaking user is therefore refused at 37 characters, which is below the NIST floor."
- S5: `src/PasswordPolicy.php:281` (commit e443a9f): "// The same size gates check() uses: raw bytes, characters, then bytes."; `src/Rules/MaxLength.php:48`: "strlen($password) > $this->max * self::RAW_BYTES_PER_CHARACTER || Text::length($password) > $this->max"; `src/Rules/MaxBytes.php:45`: "$bytes = max(strlen($password), strlen(Text::nfc($password)));"
- S6: `README.md:238` (commit e443a9f): "`acceptsLoginInput()` refuses empty input, broken UTF-8, NUL, and anything over the maximum length or the byte limit, with the same settings as sign-up."; "Without it, on bcrypt, a password that shares the first 72 bytes of the real one would log in."
- S7: "P0: core changes before the first release" (see S4), P0-2: "Stop locking out existing users when limits tighten"; "Over the current limits but within the legacy ceilings: verify it, and on success force a password change."
