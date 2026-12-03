# P001 Password policy

| Field | Value |
| --- | --- |
| ID | P001 |
| Status | Accepted |
| Area | The whole package |
| Created | 2026-12-03 |
| Related | Laravel support: a separate package (P001-Q3). P0 review notes, 2026-12-03 (S29): P001-R17 and P001-R29 to P001-R42 describe changes not built yet |
| Approved by | CompertMe, 2026-12-03 |

## Context

PHP apps that let users set a password need to decide which passwords to accept (P001-Q1). NIST SP 800-63B rev 4 asks verifiers not to demand "one uppercase, one digit, one symbol", because those rules make passwords harder to remember without making them much harder to guess (S2). It asks instead for length, a blocklist, words tied to the user, history and known breaches (S2), which involves Unicode, a breach lookup that keeps the password private, and messages in the user's language (S25). AI coding tools now write sign-up forms quickly, and often repeat the old rules and leave out the checks NIST asks for; a tested package gives those apps the right defaults ready to use (P001-Q1).

## Decision

A PHP package that answers one question about a password: is it acceptable, and if not, why (S2). It follows NIST SP 800-63B rev 4 (S26), leaves hashing, storing passwords and keeping the history list to the app (S24), and needs no framework (S2).

## Rules

**What a check returns**

- **P001-R1** A check returns whether the password passed and, when it didn't, each reason found as a code, with the numbers its message needs (S2, S9). The built-in codes are the ten in the codes table; the app's own rules add codes of their own (S9, S23).
- **P001-R2** A check refuses to run while the policy has neither a blocklist nor a breach check, unless the app has said explicitly that it runs without screening (S3).

**Length**

- **P001-R3** The minimum is 15 characters by default, and 8 when every login with the password also needs a second factor (S4, S6).
- **P001-R4** The maximum is 128 characters by default (S6). The app can change both limits (S6).
- **P001-R5** Length is counted in characters after NFC normalization; invisible characters anywhere, and spaces at either end, don't count toward the minimum (S7).
- **P001-R6** When the app tells the policy which hash algorithm it uses, and that algorithm ignores everything past a byte limit (bcrypt: 72 bytes), a password with more bytes than that is rejected (S8, S17). The app can also set the byte limit itself or remove it, and a limit it sets overrides the algorithm's (S27).
- **P001-R7** No composition rules: the package never asks for upper-case letters, digits or symbols (S2, S4).
- **P001-R29** The policy lists problems in its own settings as diagnostics, without throwing, reading a blocklist or using the network (S29, P001-Q6). It gives a warning when a byte limit is below 256 bytes, so that some script can't reach 64 characters, with how many Latin, Arabic and emoji characters fit; and an error when the maximum length is below 64 characters (S29, P001-Q6).
- **P001-R30** An opt-in strict NIST mode makes the readiness check fail on any diagnostic, with each diagnostic named in the error; it is off by default (S29, P001-Q6).
- **P001-R31** The README explains the byte-limit trade-off, its two fixes (Argon2id, or pre-hashing before bcrypt), and how to word a length hint when a byte limit is set (S29, P001-Q6).

**Broken input**

- **P001-R8** Input that is not valid UTF-8, contains the NUL character, or is over the maximum length or the byte limit is reported on its own, before any other rule looks at it (S9).

**Blocklist**

- **P001-R9** The whole password is compared with the blocklist, never a part of it (S10).
- **P001-R10** Comparisons with the blocklist and with user words ignore case, compatibility forms, accents and marks, letters people swap (Arabic ى/ي, ة/ه, tatweel; Turkish ı/i), invisible characters, Arabic-Indic and Persian digits, and common leet speak (S5, S7).
- **P001-R11** Spaces around the password are also tried without them (S11).
- **P001-R12** An empty blocklist never counts as a screen: a missing or empty list is a configuration error (S12).
- **P001-R13** The app can pass several lists at once, and a password on any of them is rejected (S11).

**Words tied to the user**

- **P001-R14** By default, a password is rejected when the whole of it, ignoring spaces and punctuation and compared as P001-R10 says, equals one of the user's values (name, email, company), one of its words of 4 characters or more, the part of an email before the @, or a value's words in another order for values of 2 to 4 words (S13, P001-Q4).
- **P001-R15** An opt-in stricter mode also rejects any password that contains one of those words anywhere (S13).
- **P001-R16** The app can set words checked for every user, such as the service's name, matched like the user's own words (S14).

**History**

- **P001-R17** A password is rejected when it matches one of the hashes the app passes for the user's current and recent passwords; by default at most 5 are checked, current first (S15, P001-Q9).
- **P001-R40** The app can tell the policy which form of the password it hashes: the NFC form, the form as typed, or unknown. Unknown is the default and tries the typed, NFC and NFD forms; the other two try one form (S29, P001-Q9).
- **P001-R41** The policy reports the most hash verifications one check can make: the history limit times the forms tried, or 0 when history is off (S29, P001-Q9).

**Breach check**

- **P001-R18** The breach check asks Have I Been Pwned with only the first 5 characters of the password's SHA-1 hash, with padding requested (S16).
- **P001-R19** When the breach service can't answer, the app must have chosen beforehand whether to reject the password with its own code or not to reject it: the breach check can't be added without that choice (S16, S28).
- **P001-R20** The app can reject only passwords seen in breaches at least a given number of times (S16, S9).
- **P001-R36** The result of a full check tells the app what the breach check found: not configured, not run (a quick rule failed, or it was a live check), clear, breached, or unavailable; clear and breached carry the number of times seen (S29, P001-Q8).
- **P001-R37** When the breach service can't answer, the reason is one of: the connection failed, the service answered with an HTTP status other than 200 (the status is kept), or the answer was empty, malformed, cut short or too large (S29, P001-Q8).
- **P001-R38** The breach outcome is for the server's logs: it stays out of the result's array and JSON output, which don't change (S29, P001-Q8).
- **P001-R39** Two checks in a row on the same policy give independent breach outcomes (S29, P001-Q8).

**Order and speed**

- **P001-R21** History, the breach check and the app's own slow rules run only after every quick rule has passed (S16, S23).
- **P001-R22** A live check while the user types runs only the quick rules: length, blocklist, user words and the app's own quick rules (S18). Passing it is not final (S18).
- **P001-R23** The quick rules report every problem at once (S9).

**Login**

- **P001-R24** A login-input check refuses empty input, broken UTF-8, NUL, and anything over the maximum length or the byte limit, with the same settings as sign-up; it doesn't check the minimum (S19).
- **P001-R32** The app can set legacy login ceilings, for passwords set under older, looser limits (S29, P001-Q7). A second login-input check then answers accepted (within the current limits), accepted over the limit (over the current limits, within the ceilings), or rejected (S29, P001-Q7). Empty input, broken UTF-8 and NUL are always rejected, and so is any input over the limits when no ceilings are set (S29, P001-Q7).
- **P001-R33** The yes-or-no login-input check of P001-R24 still says yes only for accepted, so an app that never sets ceilings sees no change (S29, P001-Q7).
- **P001-R34** Ceilings below the current limits are a configuration error, whatever order the settings were given in, and ceilings never change sign-up or live checks (S29, P001-Q7).
- **P001-R35** The README tells apps never to lower the maximum or add a byte limit without ceilings, to force a password change after a login that was accepted over the limit and verified, and to remove the ceilings once no account is over the limits (S29, P001-Q7).

**Messages**

- **P001-R25** Every built-in code has a message in English and in Arabic (S25); a regional locale falls back to its language, and the app can override a message or add one (S20).

**Configuration**

- **P001-R26** Changing a setting gives a new policy and leaves the old one as it was (S21).
- **P001-R27** Settings can come from a config array: an unknown key or a wrong type is an error that names the key, and numbers and flags may be written as text (S22).
- **P001-R28** The app can add its own rules, as quick or slow rules (S23).
- **P001-R42** The strict NIST mode, the legacy login ceilings and the hashed form can also come from the config array (S29).

## Examples

| Password | User's values | Mode | Result |
| --- | --- | --- | --- |
| `Mona Hassan` | Mona Hassan | default | rejected (P001-R14) |
| `hassan mona` | Mona Hassan | default | rejected (P001-R14) |
| `mona walks along the river` | Mona Hassan | default | accepted (P001-R14) |
| `mona walks along the river` | Mona Hassan | stricter | rejected (P001-R15) |

| Password | Hash algorithm | Bytes | Result |
| --- | --- | --- | --- |
| 40 Arabic letters | bcrypt | 80 (2 a letter) | rejected, over the 72-byte limit (P001-R6) |
| 40 Arabic letters | Argon2 | 80 | no byte limit (P001-R6) |

| Byte limit | Latin characters that fit | Arabic | Emoji | Diagnostic |
| --- | --- | --- | --- | --- |
| 72 (bcrypt) | 72 | 36 | 18 | warning (P001-R29) |
| none (Argon2) | no limit | no limit | no limit | none (P001-R29) |

| History limit | Hashed form | Most verifications in one check |
| --- | --- | --- |
| 5 (default) | unknown (default) | 15 (P001-R41) |
| 5 | NFC | 5 (P001-R41) |
| history off | any | 0 (P001-R41) |

## Not doing

- Hashing and storing passwords, and keeping the history list (S24).
- Rate limiting the login form or a live-check endpoint (S24).
- A bundled blocklist: deferred, the app brings its own for now (P001-Q2).
- Composition rules (S2).
- A rule against repeated or sequential characters (P001-Q5).
- Folding look-alike letters from other scripts, such as a Cyrillic а in "pаssword" (S7).
- Laravel or any other framework integration inside this package (P001-Q3).

## Acceptance criteria

- [ ] A password that fails two quick rules returns both codes, with the numbers their messages need; an app rule's own code appears in the result (P001-R1).
- [ ] A check on a policy with no blocklist and no breach check fails with a configuration error; with screening explicitly waived, it runs (P001-R2).
- [ ] 14 characters fail and 15 pass by default; 7 fail and 8 pass with the second-factor default (P001-R3).
- [ ] 129 characters fail and 128 pass by default; changed limits are applied (P001-R4).
- [ ] `é` typed as one code point and as `e` plus an accent counts as one character; 15 characters made of 10 letters plus 5 zero-width spaces fail the minimum (P001-R5).
- [ ] With bcrypt set, 40 Arabic letters fail with the byte-limit code; with Argon2 set, they don't; a byte limit the app sets replaces bcrypt's 72 (P001-R6).
- [ ] A 15-character all-lower-case password with no digits or symbols passes when no other rule applies (P001-R7).
- [ ] Invalid UTF-8, a NUL character, or 129 characters each return only that one code (P001-R8).
- [ ] `password` on the list rejects `password` and `PASSWORD` but not `my password is a long sentence` (P001-R9).
- [ ] `p@ssw0rd`, fullwidth `ｐａｓｓｗｏｒｄ`, `José` against `jose`, `أحمد` against `احمد`, and `١٢٣` against `123` are each matched (P001-R10).
- [ ] ` password ` is matched by `password` (P001-R11).
- [ ] An empty array, a missing file and an empty file are each a configuration error (P001-R12).
- [ ] With two lists, an entry of the second list is rejected (P001-R13).
- [ ] Each "default" row in Examples gives its stated result; for the values `Mona Hassan` and `mona.k.hassan@example.com`, `h4ssan` and `mona.k.hassan` are rejected (P001-R14, P001-R10).
- [ ] The "stricter" row in Examples gives its stated result (P001-R15).
- [ ] An app-wide word rejects the same password for any user (P001-R16).
- [ ] A password matching the 5th hash is rejected; one matching only the 6th is not, by default; with 20 hashes passed, only the first 5 are verified (P001-R17).
- [ ] With bcrypt set, the diagnostics hold exactly one warning, for the byte limit, saying 36 Arabic and 18 emoji characters fit; with Argon2 set there are none; a maximum length of 63 gives the error (P001-R29).
- [ ] Getting the diagnostics reads no blocklist file and makes no network call (P001-R29).
- [ ] Without strict NIST mode, the readiness check behaves as before; with it, a bcrypt policy fails the readiness check with a configuration error naming each diagnostic (P001-R30).
- [ ] The README has the byte-limit trade-off, both fixes and the length-hint wording (P001-R31).
- [ ] On a bcrypt policy, 80 ASCII characters are rejected by the second login-input check with no ceilings, and accepted over the limit with ceilings of 128 characters and 256 bytes (P001-R32).
- [ ] Input within the current limits is accepted, and NUL or broken UTF-8 is rejected, with and without ceilings (P001-R32).
- [ ] In the case above with ceilings, the yes-or-no login-input check still says no (P001-R33).
- [ ] A 64-character ceiling on a policy with a 128-character maximum is a configuration error, set before or after the maximum (P001-R34).
- [ ] Sign-up and live check results are the same with and without ceilings (P001-R34).
- [ ] The README has the section on changing limits on a live app, with its three steps (P001-R35).
- [ ] With "allow" and a failed connection, the check passes and the outcome is unavailable, reason connection; with "reject" and HTTP 503, the outage code appears and the outcome is unavailable, reason HTTP status, status 503; a malformed answer gives unavailable, reason invalid answer (P001-R36, P001-R37).
- [ ] A clean password gives clear with 0 times; with a minimum of 3, one seen 5 times gives breached with 5, and one seen twice gives clear with 2 (P001-R36).
- [ ] A policy without a breach check gives not configured; a quick-rule failure and a live check each give not run (P001-R36).
- [ ] The JSON of a result is the same as before (P001-R38).
- [ ] Two checks in a row on one policy return independent outcomes (P001-R39).
- [ ] An ASCII password against 5 hashes makes 5 verifications with every hashed form; an accented one makes up to 15 with unknown and 5 with NFC or typed (P001-R40).
- [ ] With NFC set, reuse is found when the stored hash was made from the NFC form and the user typed the password decomposed (P001-R40).
- [ ] The most-verifications figure is 15 by default, 5 with NFC, and 0 with history off (P001-R41).
- [ ] The config array accepts the strict NIST, legacy ceiling and hashed form keys (P001-R42).
- [ ] The request sent to Have I Been Pwned holds only the first 5 hash characters and asks for padding (P001-R18).
- [ ] With the service down, the "reject" choice returns its own code and the "allow" choice returns no breach code; a policy with a breach check but no choice can't be built (P001-R19).
- [ ] With a minimum of 3, a password seen twice passes the breach check and one seen 3 times fails it (P001-R20).
- [ ] A password that fails a quick rule never reaches history or the breach check (P001-R21).
- [ ] The live check returns the length, blocklist and user-word codes, and never calls history or the breach check (P001-R22).
- [ ] A short password that is also the user's name returns both codes (P001-R23).
- [ ] The login-input check accepts a 10-character password under a 15-character minimum and refuses each broken input listed in the rule (P001-R24).
- [ ] Every code has an English and an Arabic message; `ar_EG` gives the Arabic one; an override replaces the default (P001-R25).
- [ ] Changing a setting on a policy leaves the first policy's settings unchanged (P001-R26).
- [ ] An unknown config key and a wrong type each fail with an error naming the key; `"15"` and `"false"` are read as 15 and false (P001-R27).
- [ ] An app rule added as quick runs in the live check; one added as slow runs only in the full check (P001-R28).

## TDRs

Owner of every item: CompertMe.

- Needs TDR: whole-password comparison as the default for user words, with substrings opt-in.
- Needs TDR: Unicode normalization (NFC for length and hashing, a looser form for comparisons), and the normalizer polyfill as a hard dependency instead of the `intl` extension.
- Needs TDR: no default for the breach-outage choice.
- Needs TDR: refusing to check without screening.
- Needs TDR: the byte limit taken from the hash algorithm, and the login-input check.
- Needs TDR: the order of checks: broken input alone, then quick rules, then slow rules.
- Needs TDR: codes and messages as part of the public API.
- Needs TDR: a framework-free core, with framework bridges as separate packages.
- Needs TDR: rules stay stateless, so the breach outcome is returned with the result and never stored on the policy (S29).
- Needs TDR: pre-hashing before bcrypt, in the Laravel bridge (S29).

## Open questions

### P001-Q1: Who is the package for, and why build it now?

- **A.** Any PHP app. AI coding tools now write sign-up forms quickly, and often repeat the old rules and leave out the checks NIST asks for; a tested package gives the right defaults ready to use **(Recommended)**
- **B.** Any PHP app. NIST rev 4 changed the rules (15 characters, no composition rules), and most apps still follow the old ones
- **C.** Both reasons

**Recommendation:** A. It is the reason CompertMe gave in its own words.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

### P001-Q2: A blocklist bundled with the package?

- **A.** Deferred: not in the first release, may come later **(Recommended)**
- **B.** Out of scope: apps always bring their own

**Recommendation:** A. The README says no list is bundled "yet".

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

### P001-Q3: Where does Laravel support live?

- **A.** In this package
- **B.** In a separate package that requires this one

**Answer:** B (stated), decided by CompertMe on 2026-12-02.

### P001-Q4: Compare user words with the whole password, or with any part of it, by default?

- **A.** The whole password by default, as NIST asks; parts only in an opt-in stricter mode **(Recommended)**
- **B.** Any part by default

**Recommendation:** A. NIST compares the whole value; matching parts rejects good passphrases.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

### P001-Q5: Reject repeated or sequential characters (`aaaa`, `1234`)?

- **A.** No: NIST doesn't ask for it, and the blocklist and breach check cover the common cases **(Recommended)**
- **B.** Yes, as a built-in rule

**Recommendation:** A. Chosen in an earlier review.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

### P001-Q6: Which parts of the byte-limit change (P0-1) go in?

- **A.** Diagnostics and the README only; strict mode later **(Recommended)**
- **B.** As the P0 notes say: diagnostics, the README, and an opt-in strict NIST mode

**Recommendation:** A. Nobody has asked for strict mode yet.

**Answer:** B (stated), decided by CompertMe on 2026-12-03.

### P001-Q7: Legacy login ceilings (P0-2) in the first release?

- **A.** Deferred to 1.1: it only adds, so it breaks nothing later **(Recommended)**
- **B.** In the first release

**Recommendation:** A. The existing login-input check doesn't change either way.

**Answer:** B (stated), decided by CompertMe on 2026-12-03.

### P001-Q8: Show the breach-check outcome in the result (P0-3)?

- **A.** Yes, as the P0 notes say: five outcomes, three reasons, JSON unchanged **(Recommended)**
- **B.** Only add the reason to the exception

**Recommendation:** A. Without it, a password that wasn't screened during an outage looks the same as one that was.

**Answer:** A (agent's recommendation, accepted), decided by CompertMe on 2026-12-03.

### P001-Q9: Default number of history hashes checked (P0-4)?

- **A.** 5: the current password and the last four, as PCI DSS 4.0.1 8.3.7 asks; 15 verifications at most
- **B.** Keep 10; 30 verifications at most

**Answer:** A (stated), decided by CompertMe on 2026-12-03. The hashed-form setting comes with it, as the P0 notes describe it.

## Sources

- S1: Request from CompertMe, 2026-12-03: "أعتقد إن إحنا ممكن نعمل PRD واحد يوصف لنا الدنيا كلها."
- S2: `README.md:16-18`: "It does not demand "one uppercase, one digit, one symbol": NIST asks verifiers not to"; "The package only answers *"is this password acceptable, and if not, why?"*. Hashing, storage and history stay in your app."; `README.md:34`: "No framework required"
- S3: `README.md:66`: "Until the policy has a blocklist or a breach check, `check()` throws `InvalidConfiguration`. To run without one … say so explicitly with `withoutScreening()`."
- S4: `README.md:25`: "15 to 128 characters, no composition rules"; `README.md:68`: "NIST allows 8 characters instead of 15"
- S5: `README.md:26`: "with leet speak awareness (`p@ssw0rd` counts as `password`)"
- S6: `README.md:276-277`: "`withMinLength(int)` | 15"; "`withMaxLength(int)` | 128"
- S7: `README.md:209-219`: "Lengths are counted in characters after NFC normalization … Invisible characters … and spaces at either end don't count toward the minimum"; the list of folded spellings; "Look-alikes from other scripts … are not folded."
- S8: `README.md:392`: "Bcrypt silently ignores everything after the first 72 bytes … an Arabic letter takes 2 and an emoji 4."
- S9: `README.md:318-333`: the violation codes table; "Input that is broken, oversized or contains NUL is reported on its own, before any other rule touches it. Otherwise the quick rules report every problem at once"
- S10: `README.md:125`: "The **whole** password is compared, never a part of it"
- S11: `README.md:136-144`: "Or several at once: a password on any of them is rejected"; "Spaces around the password are also tried without"
- S12: `README.md:149`: "An empty list never counts as a screen. A missing or empty file throws `InvalidConfiguration`"
- S13: `README.md:98-109`: "words under 4 characters are dropped … the **whole** password is compared with each whole value and each word, ignoring case, spaces and punctuation"; the table of default and substring results
- S14: `README.md:111-115`: "**Words for every user** … are set once on the policy"; "They are matched like user words"
- S15: `README.md:119`: "only the first 10 are checked (current first, then the most recent)"
- S16: `README.md:182-194`: "Only the first 5 characters of the password's SHA-1 hash are sent, with padding requested"; "your choice decides, and you must make it"; "`minOccurrences: 3`"; "History and the breach check are **slow rules**: they run only after every quick rule has passed."; `README.md:330`: "`breached` | Found in known breaches at least `minOccurrences` times"
- S17: `README.md:394-399`: "`withHashAlgorithm(PASSWORD_DEFAULT)`; // bcrypt: 72-byte limit"; "`PASSWORD_ARGON2ID`); // Argon2: no limit needed"
- S18: `README.md:202-205`: "Runs only the quick rules: length, blocklist, user words and your own `withRule()` rules."; "Passing `checkQuick()` is not final."
- S19: `README.md:238`: "`acceptsLoginInput()` refuses empty input, broken UTF-8, NUL, and anything over the maximum length or the byte limit, with the same settings as sign-up. It doesn't check the minimum"
- S20: `README.md:246-268`: messages in English and Arabic; "Regional locales fall back to their language"; overrides and added codes
- S21: `README.md:74`: "Every setting method returns a **new** policy"
- S22: `README.md:313-316`: "numbers may be written as `"15"` and flags as `"true"`, `"false"`"; "An unknown key or a wrong type throws `InvalidConfiguration` naming the key"
- S23: `README.md:345-363`: "Implement `Rule` and return `null` when the password is fine, or a `Violation`"; "`new Violation('company_name')`"; "cheap: runs in check() and checkQuick()"; "costly: runs in check() only, after the quick rules pass"
- S24: `README.md:383-387`: "Hashing and storing passwords, and keeping the history list."; "Rate limiting the login form and any live-check endpoint."
- S25: `README.md:29-32`: "without the password ever leaving your server"; "Unicode-aware"; "Messages in English and Arabic"; `lang/en.php` and `lang/ar.php` each hold a sentence for all ten codes in the codes table, plus a `'*'` fallback.
- S26: `README.md:5`: "A framework-agnostic password policy for PHP, following NIST SP 800-63B rev 4."
- S27: `README.md:279`: "`withMaxBytes(int)` / `withoutMaxBytes()` | none | Sets the byte limit yourself."; `README.md:301`: "a number overrides hash_algorithm's limit; null leaves it"
- S28: `README.md:287`: "`withBreachCheck(BreachChecker, OnUnavailable, int = 1)`": the outage choice is a required argument, with no default.
- S29: "P0: core changes before the first release", review notes shared by CompertMe on 2026-12-03 (not in this repository). P0-1: "`byte_limit_below_nist_maximum` | Warning | `maxBytes !== null && maxBytes < 64 * 4`"; "`max_length_below_nist` | Error | `maxLength < 64`"; "`diagnostics()` never reads blocklist files or touches the network"; "assertReady() and warmUp() throw InvalidConfiguration on any NIST diagnostic"; "Keep it off by default"; the README fixes "Argon2id" and "Pre-hashing before bcrypt. The Laravel bridge will provide this". P0-2: the `Accepted`, `Rejected` and `AcceptedOverLimit` outcomes and their rules; "`acceptsLoginInput()` returns `true` only for `Accepted`"; "Legacy ceilings never affect `check()` or `checkQuick()`"; the three README steps. P0-3: the `Transport`, `HttpStatus` and `InvalidResponse` reasons; the `NotConfigured`, `NotRun`, `Clear`, `Breached` and `Unavailable` outcomes; "Keep the rules stateless"; "Keep the outcome out of `toArray()` and the JSON output". P0-4: "`Nfc`", "`Typed`", "`Unknown` … (today's behavior)"; "The core default stays `Unknown`"; "Lower `NotRecentlyUsed::DEFAULT_LIMIT` from 10 to 5"; "history limit × forms tried (1 or 3); 0 when history is off". Config keys: `strict_nist`, `legacy_login_max_length`, `legacy_login_max_bytes`, `hashed_form`.
