<div align="center">

# Password Policy

*A framework-agnostic password policy for PHP, following NIST SP 800-63B rev 4.*

[![Tests](https://img.shields.io/github/actions/workflow/status/CompertMe/password-policy/tests.yml?branch=main&style=flat-square&label=tests)](https://github.com/CompertMe/password-policy/actions/workflows/tests.yml)
[![Packagist version](https://img.shields.io/packagist/v/compertme/password-policy?style=flat-square&logo=packagist&logoColor=white)](https://packagist.org/packages/compertme/password-policy)
[![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-777BB4?style=flat-square&logo=php&logoColor=white)](composer.json)
[![NIST SP 800-63B rev 4](https://img.shields.io/badge/NIST-SP%20800--63B%20rev%204-0B3D91?style=flat-square)](https://pages.nist.gov/800-63-4/sp800-63b.html)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow?style=flat-square)](LICENSE)

[Features](#features) • [Requirements](#requirements) • [Setup](#setup) • [Which check to use](#which-check-to-use) • [Testing](#testing) • [Reference](#reference)

</div>

Checks a password against the rules NIST recommends today: **length**, a **blocklist**, **known breaches** and **words tied to the user**, plus **password history**, which PCI DSS asks for. It does not demand "one uppercase, one digit, one symbol": NIST asks verifiers not to, because those rules make passwords harder to remember without making them much harder to guess.

The package only answers *"is this password acceptable, and if not, why?"*. Hashing, storage and history stay in your app.

## Features

- **NIST defaults**: a 15-character minimum, a 128-character maximum (NIST asks you to allow at least 64), no composition rules, and a guard that refuses to run without the blocklist screening NIST requires.
- **Whole-password blocklist** from a file, an array or your own storage, with leet speak awareness (`p@ssw0rd` counts as `password`).
- **Repeated and sequential passwords** (`aaaa`, `1234`) caught by `PatternBlocklist` with no file to ship, plus an opt-in rule for runs inside a password.
- **User-specific words**: rejects a password that *is* the user's name, email or company, with an opt-in stricter mode that looks inside the password.
- **Password history** checked against your stored hashes, bcrypt or Argon2.
- **Have I Been Pwned** check over any PSR-18 client, without the password ever leaving your server.
- **Quick and slow rules**: a too-short password never reaches the network, and `checkQuick()` gives feedback while the user types.
- **Unicode-aware**: lengths in characters after NFC as NIST asks, look-alike spellings caught in comparisons, and a byte limit for bcrypt.
- **Messages in English and Arabic**, easy to override or extend.
- **Immutable and strict**: every setting returns a new policy, and a typo in a config array throws instead of being ignored.
- **No framework required**: plain PHP 8.2+.

What the user sees for the password `mona`, from a user named Mona Hassan:

> The password must be at least 15 characters long. Spaces at the start or end don't count.
>
> The password is too close to your name, email or other personal details, or to a name tied to this service.

## Requirements

- PHP 8.2 or later, with `mbstring` and `filter`
- `intl` is optional: Unicode normalization uses it when it is installed, and [symfony/polyfill-intl-normalizer](https://github.com/symfony/polyfill-intl-normalizer) otherwise
- For the breach check only: a PSR-18 HTTP client and a PSR-17 factory, such as Guzzle

CI runs PHP 8.2 to 8.5, each with and without `intl`, plus the lowest dependencies on PHP 8.2.

Using Laravel? Install the [Laravel bridge](https://github.com/CompertMe/laravel-password-policy) (`compertme/laravel-password-policy`) instead: it sets all of this up from your config.

## Setup

> [!NOTE]
> The policy only judges a new password. It never hashes or stores anything: that stays in your app, and the steps below show where.

### 1. Install the package

```bash
composer require compertme/password-policy
```

### 2. Choose your screening

NIST requires comparing new passwords with a list of common, expected or compromised values, and this package can't ship that list for you. Pick one of these, or both:

**The breach check** needs no file. Install an HTTP client, then build the checker:

```bash
composer require guzzlehttp/guzzle
```

```php
use CompertMe\PasswordPolicy\BreachCheckers\HaveIBeenPwned;

$hibp = new HaveIBeenPwned(
    new GuzzleHttp\Client(['timeout' => 2]),   // a password form shouldn't hang on a slow API
    new GuzzleHttp\Psr7\HttpFactory(),
);
```

**A blocklist file**: a UTF-8 text file with one password per line, which you bring yourself; see [Blocklists](#blocklists) for what to put in it.

```php
use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;

$blocklist = new FileBlocklist('/path/to/blocklist.txt');
```

> [!IMPORTANT]
> Until the policy has a blocklist or a breach check, `check()`, `checkQuick()`, `assertReady()` and `warmUp()` throw `InvalidConfiguration`. `PatternBlocklist` on its own doesn't count. In tests that focus on other rules, see [Testing](#testing).

### 3. Build the policy once

```php
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;

$policy = PasswordPolicy::recommended()
    ->withBlocklist($blocklist)                          // skip if you use the breach check alone
    ->withBreachCheck($hibp, OnUnavailable::Reject)      // skip if you use a list alone
    ->withHashAlgorithm(PASSWORD_DEFAULT);               // the algorithm you give password_hash()

$policy->warmUp();   // at boot: loads the lists and throws now rather than on the first password
```

- **`OnUnavailable`** says what happens when Have I Been Pwned can't answer. `Reject` refuses the password with its own code, so you can say "try again in a moment"; `Allow` lets the other rules decide. You must choose; see [Breach check](#breach-check-have-i-been-pwned).
- **`withHashAlgorithm()`** sets the byte limit your hash needs: bcrypt, PHP's `PASSWORD_DEFAULT`, ignores everything after 72 bytes, so two passwords that start the same would unlock each other. See [Bcrypt and NIST's 64 characters](#bcrypt-and-nists-64-characters).
- **With a second factor (MFA)** on every login with this password, NIST allows 8 characters instead of 15: start from `PasswordPolicy::recommendedWithMfa()`.

Build the policy once and share it. Every setting method returns a **new** policy, so `$admins = $policy->withMinLength(20)` leaves `$policy` at 15.

### 4. Check a new password

At sign-up, password reset and password change, with the words and hashes you know about the user:

```php
use CompertMe\PasswordPolicy\Messages;
use CompertMe\PasswordPolicy\UserContext;

// $password is the string the user typed; make sure it is a string before this.
$context = new UserContext(
    words: [$user->name, $user->email],
    hashes: [$user->password_hash, ...$recentHashes],   // current hash first; [] at sign-up
);

$result = $policy->check($password, $context);

if ($result->failed()) {
    return Messages::for('en')->all($result);   // or $result->codes(), for your own translator
}
```

At sign-up there is no user yet: take the words from the form, and pass no hashes. With no history to keep, leave `hashes` out. Both are explained in [User words](#user-words) and [Password history](#password-history).

### 5. Hash the NFC form

NIST asks you to hash the NFC form, so that every spelling of the same password is hashed from the same text:

```php
$hash = password_hash(PasswordPolicy::normalize($password), PASSWORD_DEFAULT);
```

Then tell the policy, so the history check tries one form instead of three: `$policy = $policy->withHashedForm(HashedForm::Nfc)`. If your users' hashes were made from the password as typed, keep doing that everywhere and use `HashedForm::Typed`. Normalize everywhere or nowhere: see [Unicode and hashing](#unicode-and-hashing).

### 6. Guard the login form

Login never runs the policy, so check the input there too, with the same policy:

```php
if (! $policy->acceptsLoginInput($password)) {
    return false;
}
$ok = password_verify(PasswordPolicy::normalize($password), $hash);
```

It refuses what sign-up could never have accepted. Without it, on bcrypt, a password that shares the first 72 bytes of the real one would log in. Before you lower the maximum or add a byte limit on a live app, read [Changing limits on a live app](#changing-limits-on-a-live-app).

### 7. Check while the user types

Skip this if your form gives no live feedback.

```php
$policy->checkQuick($password, $context);
```

It runs only the quick rules: length, blocklist, user words, the run rule when `withCharacterRuns()` is on, and your own `withRule()` rules. It skips history, the breach check and `withSlowRule()` rules.

> [!IMPORTANT]
> Passing `checkQuick()` is not final. Call `check()` when the form is submitted, and rate-limit the endpoint per user and per IP.

## Which check to use

| Situation | Call |
| --- | --- |
| Sign-up, reset or change, when the form is submitted | `check($password, $context)` |
| Feedback while the user types | `checkQuick($password, $context)` |
| Login | `acceptsLoginInput($password)` |
| Login after you tightened the limits | `checkLoginInput($password)` with `withLegacyLoginLimits()` |
| App boot | `warmUp()` |
| A health check or a log at boot | `diagnostics()` |

History and the breach check are **slow rules**: they run only after every quick rule has passed, so a too-short password never reaches the network.

## Testing

**Skip the screening guard** in tests that focus on other rules:

```php
$policy = PasswordPolicy::recommended()->withoutScreening();
```

`withoutScreening()` turns nothing off: it only lets the policy run without a list or a breach check. A later `withBlocklist()` or `withBreachCheck()` cancels it.

**Fake the breach check** with your own `BreachChecker`, so your tests never call Have I Been Pwned:

```php
use CompertMe\PasswordPolicy\BreachChecker;

$clear = new class implements BreachChecker {
    public function timesBreached(string $password): int { return 0; }
};

$policy = PasswordPolicy::recommended()->withBreachCheck($clear, OnUnavailable::Reject);
```

To test an outage, throw `BreachCheckUnavailable` from it instead; see [Extending](#extending).

**Use long test passwords.** A password of 15 or more characters that isn't a sequence, such as `correct-horse-battery-staple`, passes the defaults.

To run this package's own tests from a checkout: `composer install`, then `composer test`. The Composer package doesn't include them.

## Reference

### Settings

| Method | Default | What it does |
| --- | --- | --- |
| `withMinLength(int)` | 15 | Fewest characters. NIST: 15 when the password is the only factor, 8 with MFA. |
| `withMaxLength(int)` | 128 | Most characters, to stop huge input. NIST asks you to allow at least 64. |
| `withHashAlgorithm(?string)` | none | Sets the byte limit your hash algorithm needs. `null` means PHP's `PASSWORD_DEFAULT`, which is bcrypt: 72 bytes. |
| `withMaxBytes(int)` / `withoutMaxBytes()` | none | Sets the byte limit yourself. |
| `withLeetSpeak(?array $map)` / `withoutLeetSpeak()` | on | Also read `p@ssw0rd` as `password` for the blocklist and user words. Your own map, such as `['%' => 'y']`, **replaces** the built-in swaps (`@ 4 3 1 ! 0 $ 5 7 +`), so include those you still want. |
| `withHistory()` / `withoutHistory()` | on | Reject passwords matching the hashes in `UserContext`. |
| `withHistoryLimit(int)` | 5 | Check at most this many hashes. |
| `withHashedForm(HashedForm)` | `Unknown` | Which form you hash (`Nfc`, `Typed`), so history tries one form instead of three. |
| `withLegacyLoginLimits(int, ?int)` / `withoutLegacyLoginLimits()` | none | Old limits for `checkLoginInput()`. See [Changing limits on a live app](#changing-limits-on-a-live-app). |
| `withContextWords(iterable)` | none | Words checked for every user, such as your service's name. |
| `withContextMinWordLength(int)` | 4 | Ignore user words shorter than this (whole values always count). |
| `withContextSubstrings()` / `withoutContextSubstrings()` | off | Also reject a user word found *inside* the password. |
| `withCharacterRuns(int = 4)` / `withoutCharacterRuns()` | off | Also reject 4 or more repeated or sequential characters in a row anywhere (`aaaa`, `1234`). At least 3. See [Blocklists](#blocklists). |
| `withBlocklist(Blocklist, Blocklist ...)` / `withoutBlocklist()` | none | See [Blocklists](#blocklists). |
| `withBreachCheck(BreachChecker, OnUnavailable, int = 1)` / `withoutBreachCheck()` | none | See [Breach check](#breach-check-have-i-been-pwned). |
| `withoutScreening()` | off | Allow checking with no blocklist and no breach check. Not NIST; meant for tests. |
| `withStrictNist()` / `withoutStrictNist()` | off | Throw while `diagnostics()` finds anything. See [Bcrypt and NIST's 64 characters](#bcrypt-and-nists-64-characters). |
| `withHashVerifier(HashVerifier)` | `password_verify()` | Use your framework's hasher for history. |
| `withRule(Rule)` / `withSlowRule(Rule)` | none | Add your own rule. See [Extending](#extending). |

Read the limits back with `minLength()`, `maxLength()` and `maxBytes()`, the worst-case history cost with `maxHistoryVerifications()`, and the settings that fall short of NIST with `diagnostics()`. `assertReady()` checks the configuration cheaply (every check calls it); `warmUp()` does that and also loads every local blocklist (it makes no breach-check request), so call it once at boot.

A length under 1, a minimum above the maximum, or a minimum above the byte limit throws `InvalidConfiguration`.

### From a config array

```php
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;

$policy = PasswordPolicy::fromArray([
    'min_length' => 15,
    'max_length' => 128,
    'hash_algorithm' => 'bcrypt',      // or 'argon2id'; sets max_bytes for you. Leave it out for no limit
    'max_bytes' => null,               // a number overrides hash_algorithm's limit; null leaves it
    'leet_speak' => true,
    'history' => true,
    'history_limit' => 5,
    'hashed_form' => 'nfc',            // or 'typed', 'unknown' (the default)
    'context_words' => ['Acme Widgets'],
    'context_min_word_length' => 4,
    'context_substrings' => false,
    'character_runs' => null,          // a number turns on withCharacterRuns() with that minimum; null leaves it off
    'strict_nist' => false,
    'legacy_login_max_length' => null, // a number sets legacy login ceilings; null leaves none
    'legacy_login_max_bytes' => null,  // needs legacy_login_max_length
])
    ->withBlocklist($blocklist)
    ->withBreachCheck($hibp, OnUnavailable::from($onUnavailable));  // 'allow' or 'reject', from your own config
```

Every key is optional and keeps its `recommended()` value when missing. Since environment variables arrive as strings, numbers may be written as `"15"` and flags as `"true"`, `"false"`, `"1"` or `"0"` in any case, or as the integers `1` and `0`; surrounding spaces are ignored, and leading zeros (`"015"`) are refused rather than guessed at. The array holds settings only; objects such as the blocklist and the breach checker are added with the methods above.

- **`hash_algorithm` set to `null`** means PHP's default, bcrypt, with its 72-byte limit, unlike the other keys, where `null` leaves the setting off.
- **`context_words`** must be a list of strings: a `null` entry throws, although `withContextWords()` and `UserContext` skip nulls.
- **`OnUnavailable::from()`** takes `'allow'` or `'reject'` in lower case only; anything else, `'Reject'` included, throws PHP's `ValueError`.

> [!NOTE]
> An unknown key or a wrong type throws `InvalidConfiguration` naming the key, so a typo such as `min_lenght` never goes unnoticed.

### Violation codes

| Code | When | Params |
| --- | --- | --- |
| `invalid_encoding` | Not valid UTF-8 (reported alone) | none |
| `nul_character` | Contains the NUL character (reported alone) | none |
| `too_long` | More characters than the maximum, or more than 16 bytes per allowed character (reported alone) | `max` |
| `too_many_bytes` | More bytes than the byte limit, as typed or after NFC (reported alone) | `max` |
| `too_short` | Fewer visible characters than the minimum (outer spaces, invisible and control characters, tatweel, and marks with no letter don't count) | `min` |
| `blocklisted` | On the blocklist | none |
| `context_word` | Built from the user's words or the app-wide words | none |
| `character_run` | Contains `min` or more repeated or sequential characters in a row, with `withCharacterRuns()` | `min` |
| `recently_used` | Matches a hash in `UserContext` | none |
| `breached` | Found in known breaches at least `minOccurrences` times | `times` |
| `breach_check_unavailable` | Breach API down or its answer unreadable, with `OnUnavailable::Reject` | none |

Input that is broken, oversized or contains NUL is reported on its own, before any other rule touches it. Otherwise the quick rules report every problem at once, so the user sees "too short" and "too close to your name" together. The codes and their params are public API: a change to them is a breaking change.

```php
$result->passed();               // bool
$result->failed();               // bool
$result->codes();                // ['too_short', 'context_word']
$result->has('context_word');    // true
$result->violations();           // Violation objects, with code and params
$result->toArray();              // the array json_encode() gives below
json_encode($result);            // {"passed":false,"violations":[{"code":"too_short","params":{"min":15}},{"code":"context_word","params":{}}]}
```

### User words

Pass the user's details in `UserContext` (step 4) to reject passwords built from them. Each value is split into words on anything that isn't a letter or a digit, and words under 4 characters are dropped: `Mona Hassan` and `mona@example.com` give `mona`, `hassan` and `example`. By default, as NIST asks, the **whole** password is compared with each whole value and each word, ignoring case, spaces and punctuation:

| Password | Default | With `withContextSubstrings()` |
| --- | --- | --- |
| `Mona Hassan`, `mona.hassan`, `h4ssan` | rejected | rejected |
| `mona.k.hassan`, the part of `mona.k.hassan@example.com` before the @ | rejected | rejected |
| `hassan mona`, `hassanmona`: a value's words in another order (values of 2 to 4 words) | rejected | rejected |
| `mona2026xyz` | accepted | rejected |
| `mona walks along the river` | accepted | rejected |
| `example sentences make long passwords` | accepted | rejected |

The table shows the user-word rule alone; a short password such as `mona2026xyz` is of course also `too_short` at the default 15 characters. The substring mode rejects everything the default rejects, and more. It is stricter than NIST and can reject good passphrases, as the last row shows.

**Words for every user**, such as your service's name, product names or the company running it, are set once on the policy instead of in every `UserContext`:

```php
$policy = $policy->withContextWords(['Acme Widgets', 'acme.example']);
```

They are matched like user words: `Acme Widgets` and `acme-widgets` are rejected by default, `acmewidgets2026` only with `withContextSubstrings()`. Prefer names to generic words such as `password` or `portal`, which in substring mode would reject good passphrases. OWASP ASVS 5.0 (6.1.2) asks you to document this list.

Words and hashes are both optional, and nulls or empty strings are skipped. Anything other than text, `Stringable` or null throws `InvalidConfiguration`. Words that aren't valid UTF-8 (a Latin-1 database column, say) are read as Windows-1252, and each word value is cut at 1,024 bytes so a huge profile field can't slow checks down.

### Password history

**Hashes** in `UserContext` are compared with `password_verify()`, or with your own `withHashVerifier()`. Spaces around a hash are trimmed (a `CHAR` column pads them) and blank ones skipped. Of the rest, only the first 5 are checked (current first, then the most recent: the current password and the last four, as PCI DSS 4.0.1 requirement 8.3.7 asks), since each costs a slow hash; change it with `withHistoryLimit()`. With the built-in verifier, only bcrypt (`$2y$`, and the `$2a$` and `$2b$` that Node libraries make) and Argon2 hashes can match; any other hash, such as an old `crypt()` DES hash that ignores everything after 8 characters, never does.

Only null and blank hashes are skipped. Anything else takes one of the `withHistoryLimit()` slots, so pass real hashes and don't pad the list with placeholders.

By default a password with accents costs up to three slow hashes per kept hash (as typed, NFC and NFD), since the policy can't know which form you hashed. Tell it, and it tries one:

```php
use CompertMe\PasswordPolicy\HashedForm;

$policy = $policy->withHashedForm(HashedForm::Nfc);  // you hash PasswordPolicy::normalize($password), as recommended
$policy->maxHistoryVerifications();                  // 5, instead of 15 with HashedForm::Unknown
```

Use `HashedForm::Typed` if you hash the input as typed. The setting covers every hash you pass, old ones included: if your history holds hashes made both ways (you started normalizing recently, say), keep `HashedForm::Unknown` until the older ones have aged out, or a reuse can be missed. `maxHistoryVerifications()` gives the most slow hashes one `check()` can make (0 with history off). That cost makes any endpoint that calls `check()` a cheap way to burn your CPU, so rate-limit it per user and per IP, and call `check()` only after the request's cheap validation has passed.

### Blocklists

The **whole** password is compared, never a part of it: `password` is rejected, while `my password is a long sentence` is not.

```php
use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;

// One password per line
$policy = $policy->withBlocklist(new FileBlocklist('/path/to/blocklist.txt'));

// Or from an array
$policy = $policy->withBlocklist(new InMemoryBlocklist(['acmewidgets2026', 'welcome to acme']));

// Or several at once: a password on any of them is rejected
$policy = $policy->withBlocklist(
    new FileBlocklist('/path/to/breached.txt'),
    new InMemoryBlocklist(['acmewidgets2026', 'welcome to acme']),
);
```

Each `withBlocklist()` call replaces the lists set before, so pass them all in one call. Spaces around the password are also tried without, so ` password ` is caught by `password`; hashing still sees every space, and the minimum length doesn't count them.

**The file** is UTF-8 with one password per line; `\n`, `\r\n` and `\r` endings and a BOM are accepted, UTF-16 is refused, lines that aren't valid UTF-8 are read as Windows-1252, and spaces inside a line are kept. `FileBlocklist` reads it once per object, on the first lookup or `count()`, and keeps every entry (duplicates after folding count once). Expect tens of milliseconds and about 10 MB for a 100,000-line list of Latin text, and more for other scripts (measured with the `intl` extension on PHP 8.5); load it once per process where you can.

> [!IMPORTANT]
> An empty list never counts as a screen. A missing or empty file throws `InvalidConfiguration` as soon as the `FileBlocklist` is built, a file of only blank lines on its first use, and `new InMemoryBlocklist([])` straight away. The guard checks that a list is set, not what it holds: a list of one useless entry, or your own `Blocklist` that never matches, passes it.

> [!NOTE]
> No list is bundled yet. Bring your own, and check its licence. Most public lists hold few passwords of 15 characters or more, so add the long, predictable ones your users might try, whole: `111111111111111`, `qwertyqwertyqwerty`, `passwordpassword`. The [breach check](#breach-check-have-i-been-pwned) catches many of them too, when they appear in its data.

**Repeated and sequential passwords** need no file. `PatternBlocklist` holds every password whose folded form is, as a whole, one character repeated (`aaaa`, `7777`, `ممممم`) or printable ASCII rising or falling by one (`abcd`, `4321`, `zyx`), where 0 also follows 9 (`123456789012345`), and is compared like any other list, so `ABCD` and `@@@@` are caught too. A letter that folds to two different letters, such as `æ` to `ae`, no longer forms a repeat (`ßßßß` still does, as `ssssssss`); `withCharacterRuns()` reads the password as typed too and catches it:

```php
use CompertMe\PasswordPolicy\Blocklists\PatternBlocklist;

$policy = $policy->withBlocklist(
    new PatternBlocklist(),
    new FileBlocklist('/path/to/common-passwords.txt'),
);
```

It compares the whole password, so `aaaa123` is not on it. It doesn't count as screening on its own: with no other list and no breach check, `check()` still throws `InvalidConfiguration`.

**Runs inside a password** are allowed by default, as NIST asks. `withCharacterRuns()` also rejects a password that contains 4 or more repeated or sequential characters in a row anywhere (`Summer1234!`), with the code `character_run`. Pass a different minimum, 3 at the lowest; at 3, everyday words such as `student` (`stu`) and `first` (`rst`) are rejected. Case and Arabic-Indic digits are folded first, so `ABCD` and `١٢٣٤` count, and 0 follows 9, so `7890` does too. Keyboard rows such as `qwerty`, repeated groups such as `abcabc`, and other steps such as `2468` are not looked for (at a minimum of 3, `abcabc` is still caught for its `abc`); keep keyboard rows in your common-password list.

With `recommendedWithMfa()` (8 characters), season-and-year passwords become possible. If you want to refuse them, generate the entries yourself:

```php
$entries = [];
foreach (range(date('Y') - 5, date('Y') + 1) as $year) {
    foreach (['spring', 'summer', 'autumn', 'fall', 'winter'] as $season) {
        array_push($entries, $season.$year, $year.$season, $season.substr((string) $year, 2));
    }
}
$policy = $policy->withBlocklist($blocklist, new InMemoryBlocklist($entries));   // $blocklist: your main list
```

Whole-password matching catches `Summer2026` but not `Summer2026!`; the breach check covers the common variants it has seen.

### Breach check (Have I Been Pwned)

Built as in [step 2](#2-choose-your-screening), with any PSR-18 client:

```php
$policy = $policy->withBreachCheck($hibp, OnUnavailable::Reject);
```

Only the first 5 characters of the password's SHA-1 hash are sent ([k-anonymity](https://haveibeenpwned.com/API/v3#PwnedPasswords)), so the password never leaves your server; the service still sees that 5-character prefix. Padding is requested, so the response size doesn't hint at the answer either. The policy gives the checker the NFC form, whichever form you hash. A third argument to `HaveIBeenPwned` points it at a mirror; it must use `https` and have no query or fragment, or it throws `InvalidConfiguration`.

> [!TIP]
> Set a short timeout on your HTTP client. PSR-18 has no timeout setting of its own, and a password form shouldn't hang on a slow API.

**When the API can't answer** (down, timed out, or sending anything that isn't a valid range response, such as a proxy error page or a cut-off answer), your choice decides, and you must make it:

- `OnUnavailable::Reject` refuses the password with its own code, so you can say "try again in a moment".
- `OnUnavailable::Allow` means the breach check doesn't reject it; your other rules still run. If the breach check is your only screen, those passwords are then not screened at all.

To reject only passwords seen several times, pass `minOccurrences: 3`.

**What the check found** is on the result, for your logs, so an outage with `Allow` doesn't go unnoticed:

```php
use CompertMe\PasswordPolicy\BreachCheckStatus;

$breach = $result->breachCheck();
$breach->status;      // BreachCheckStatus::Clear, Breached, Unavailable, NotRun or NotConfigured
$breach->times;       // the count, for Clear and Breached (Clear can be above 0, under minOccurrences)
$breach->reason;      // for Unavailable: UnavailableReason::Transport, HttpStatus or InvalidResponse
$breach->httpStatus;  // for HttpStatus, e.g. 503

if ($breach->status === BreachCheckStatus::Unavailable) {
    $logger->warning('Breach check unavailable', [
        'status' => $breach->status->value,
        'reason' => $breach->reason->value,
        'http_status' => $breach->httpStatus,
    ]);
}
```

`NotRun` means a breach check is set but a quick rule failed first, or it was `checkQuick()`. The outcome stays out of `toArray()` and the JSON, which don't change. `Transport` covers DNS, TLS and timeouts: on a certificate error, check the server's CA bundle before assuming the API is down. The same `reason` and `httpStatus` are on `BreachCheckUnavailable`, if you call a checker yourself. Don't log that exception's previous exception message as it is: HTTP clients often put the request URL in it, and the URL holds the first 5 characters of the password's SHA-1 hash.

### Unicode and hashing

Lengths are counted in characters after NFC normalization, as NIST asks, so `é` counts as one character whether it was typed as one code point or as `e` plus an accent. Invisible characters (zero-width spaces, direction marks), control characters, Arabic tatweel (`ـ`), marks with no letter to sit on, and spaces at either end don't count toward the minimum, so padding a short password with them doesn't make it long enough. A mark typed on a letter does count, so that vocalised Arabic isn't refused.

The blocklist and user words are compared in a looser form, so the spellings people treat as the same are caught:

- case and compatibility forms: `PASSWORD`, fullwidth `ｐａｓｓｗｏｒｄ`, `ﬁ`, `Straße`/`strasse`
- accents and marks: `José`/`jose`, Arabic with or without tashkeel, `أحمد`/`احمد`
- letters people swap: Arabic `ى`/`ي`, `ة`/`ه`, tatweel; Turkish `ı`/`i`
- invisible characters: a zero-width space or a right-to-left mark pasted inside
- digits: Arabic-Indic `١٢٣` and Persian `۱۲۳` as `123`

Look-alikes from other scripts (a Cyrillic `а` in `pаssword`) are not folded.

Hash the NFC form (`PasswordPolicy::normalize()`, [step 5](#5-hash-the-nfc-form)) and verify it at login ([step 6](#6-guard-the-login-form)), with the same policy settings in both places. `acceptsLoginInput()` refuses empty input, broken UTF-8, NUL, and anything over the maximum length or the byte limit, with the same settings as sign-up. It doesn't check the minimum, so users whose password predates a longer minimum can still log in.

> [!CAUTION]
> Normalize everywhere or nowhere. Hashing the normalized form but verifying the raw one, or the other way round, locks out users whose passwords contain accents. With `HashedForm::Unknown` (the default), the history check tries the typed, NFC and NFD forms, so it finds a reuse whether the hashed password was fully composed or fully decomposed. A password typed half one way and half the other, and hashed raw, can be missed.

> [!NOTE]
> On a server without `intl`, the polyfill's Unicode data can be older, and a few rare sequences, such as some newer Arabic-script marks, normalize differently. Use the same setup on every server that hashes or verifies, and prefer `intl`.

### Changing limits on a live app

Lowering the maximum length, or adding a byte limit (say, by setting `withHashAlgorithm('bcrypt')` on an app that already has users), makes `acceptsLoginInput()` refuse passwords that were set under the old limits, and those users can't log in. Set legacy ceilings, the old limits, and use `checkLoginInput()` at login instead:

```php
use CompertMe\PasswordPolicy\LoginInput;

$policy = $policy->withHashAlgorithm('bcrypt')->withLegacyLoginLimits(128);  // characters; bytes optional

$input = $policy->checkLoginInput($password);
if ($input === LoginInput::Rejected) {
    return false;
}
// Verify the way this hash was made: if old hashes came from the raw input, don't normalize for them.
// $user->hashed_nfc stands for however your app records that.
$ok = password_verify($user->hashed_nfc ? PasswordPolicy::normalize($password) : $password, $hash);
if ($ok && $input === LoginInput::AcceptedOverLimit) {
    // send the user to choose a new password before anything else
}
```

1. Never lower `max_length` or add a byte limit without setting legacy ceilings.
2. When a login gives `AcceptedOverLimit` and the password verifies, force a password change. On bcrypt such an account keeps its old weakness until then: any input that shares its first 72 bytes verifies.
3. Once no account is left over the limits, remove the ceilings with `withoutLegacyLoginLimits()`.

`checkLoginInput()` judges the input, not the account: a user whose old password was over the limit can still log in by typing only its first 72 bytes, which gives `Accepted` and skips the forced change. If you can tell which accounts predate the change (a flag, or the hash's date), force the change by account instead, and use `AcceptedOverLimit` as a second signal.

`checkLoginInput()` gives `Rejected` for empty input, broken UTF-8, NUL and anything over the ceilings, and for anything over the current limits when no ceilings are set. A second argument sets a byte ceiling (`withLegacyLoginLimits(128, 256)`); without it there is none, and a byte ceiling needs a byte limit on the policy. Ceilings below the current limits are a configuration error, whatever order you set them in: `checkLoginInput()`, `assertReady()` and every check throw `InvalidConfiguration`. Valid ceilings never change the results of `check()`, `checkQuick()` or `acceptsLoginInput()`, which still says yes only within the current limits.

### Bcrypt and NIST's 64 characters

Bcrypt silently ignores everything after the first 72 bytes, so two passwords that start the same would unlock each other. Bytes are not characters: an Arabic letter takes 2 and an emoji 4. Tell the policy how you hash, with the same value you give `password_hash()`:

```php
$policy = $policy->withHashAlgorithm(PASSWORD_DEFAULT);   // bcrypt: 72-byte limit
$policy = $policy->withHashAlgorithm(PASSWORD_ARGON2ID);  // Argon2: no limit needed
```

The package can't detect your algorithm by itself, since it never hashes. Names work too, which suits config files: `'bcrypt'`, `'argon2i'`, `'argon2id'`, and Laravel's `'argon'`; anything else throws `InvalidConfiguration`. The names stay safe on a PHP built without Argon2, where the `PASSWORD_ARGON2*` constants don't exist; they set only the byte limit, and hashing with Argon2 still needs a PHP that has it.

NIST asks verifiers to allow passwords of at least 64 characters. Bcrypt's 72-byte limit holds 72 ASCII letters, but only 36 Arabic letters, 24 Chinese or Japanese characters, or 18 emoji, so on bcrypt some users can't reach 64. Two ways out:

- **Hash with Argon2id** (`PASSWORD_ARGON2ID`), which has no byte limit. Prefer this one.
- **Pre-hash before bcrypt**, so bcrypt always sees a short, fixed-size string. Neither this package nor the Laravel bridge hashes, so this is your app's job. Pre-hash in all three places: when you hash, when you verify at login, and in the history check, which otherwise compares the raw password with your pre-hashed hashes and misses every reuse. Use a keyed hash (HMAC with a secret pepper kept outside the database) and base64 its raw output, so bcrypt never sees a NUL byte:

  ```php
  use CompertMe\PasswordPolicy\HashedForm;
  use CompertMe\PasswordPolicy\HashVerifier;
  use CompertMe\PasswordPolicy\PasswordPolicy;

  final class PrehashedBcrypt implements HashVerifier
  {
      public function __construct(#[\SensitiveParameter] private readonly string $pepper) {}

      public function prehash(#[\SensitiveParameter] string $password): string
      {
          return base64_encode(hash_hmac('sha384', $password, $this->pepper, true));
      }

      public function verify(#[\SensitiveParameter] string $password, string $hash): bool
      {
          return password_verify($this->prehash($password), $hash);
      }
  }

  $bcrypt = new PrehashedBcrypt($pepper);   // $pepper: your secret, kept outside the database

  // Sign-up or change
  $hash = password_hash($bcrypt->prehash(PasswordPolicy::normalize($password)), PASSWORD_BCRYPT);

  // Login
  $ok = $bcrypt->verify(PasswordPolicy::normalize($password), $hash);

  $policy = $policy
      ->withHashVerifier($bcrypt)                 // history checks pre-hash too
      ->withHashedForm(HashedForm::Nfc)           // one pre-hashed verification per hash, not three
      ->withHashAlgorithm('bcrypt')->withoutMaxBytes();  // bcrypt no longer sees the password itself
  ```

  Call `withoutMaxBytes()` after `withHashAlgorithm('bcrypt')`, because setting the algorithm brings the 72-byte limit back. In `fromArray()`, leave `hash_algorithm` out, since `'max_bytes' => null` keeps the algorithm's limit. Losing the pepper locks every user out, so back it up like a key.

`diagnostics()` lists the settings that fall short, without throwing, so you can log them or show them in a health check:

```php
foreach ($policy->diagnostics() as $diagnostic) {
    $diagnostic->code;      // 'byte_limit_below_nist_maximum'
    $diagnostic->severity;  // Severity::Warning
    $diagnostic->params;    // ['max_bytes' => 72, 'latin_characters' => 72, 'arabic_characters' => 36, 'emoji_characters' => 18]
    $diagnostic->message;   // an English sentence for your logs
}
```

| Code | Severity | When | Params |
| --- | --- | --- | --- |
| `byte_limit_below_nist_maximum` | Warning | A byte limit under 256, the room 64 four-byte characters need | `max_bytes`, `latin_characters`, `arabic_characters`, `emoji_characters` |
| `max_length_below_nist` | Error | A maximum under 64 characters | `max_length` |

The three `*_characters` params count characters of one UTF-8 width: 1 byte for `latin_characters` (ASCII), 2 for `arabic_characters`, and 4 for `emoji_characters` (an emoji of one code point). An accented letter such as `é` takes 2 bytes, and a flag emoji takes 8. Each count is also capped at `maxLength()`, so with bcrypt and a maximum of 32 all three are at most 32.

To refuse such settings outright, turn on strict mode: `assertReady()`, `warmUp()`, `check()` and `checkQuick()` then throw `InvalidConfiguration` naming each diagnostic. It covers these two diagnostics only, not the minimum length. It is off by default, since bcrypt is PHP's `PASSWORD_DEFAULT`.

```php
$policy = $policy->withStrictNist();
```

When a byte limit is set, `maxLength()` alone overstates what fits. Build the length hint from both limits: for characters of one width, the most that fit is `min(maxLength(), intdiv(maxBytes(), width))`. With bcrypt and the default maximum, that gives "up to 72 English letters or 36 Arabic letters". A limit of 256 bytes or more clears the byte-limit warning but still caps 4-byte characters at `intdiv(maxBytes(), 4)`, so use the same formula there.

If the policy has no blocklist and no breach check, strict mode adds its diagnostics to that error instead of hiding them.

### Messages

```php
use CompertMe\PasswordPolicy\Messages;

Messages::for('en')->all($result);
// ["The password must be at least 15 characters long. Spaces at the start or end don't count."]

Messages::for('ar')->all($result);
// ['يجب ألا يقل عدد أحرف كلمة المرور عن 15. لا تُحتسب المسافات في أولها أو آخرها.']
```

Regional locales fall back to their language (`ar_EG` uses `ar`); a language with no built-in sentences throws `InvalidConfiguration`, and `Messages::available()` lists the ones there are. `message($violation)` gives the sentence for one violation. Override or add sentences with `:name` placeholders for a violation's params:

```php
Messages::for('en')->withOverrides([
    'too_short'    => 'Use :min characters or more.',
    'company_name' => 'Leave the company name out.',
]);
```

For another language, use `Messages::from([...])` with a `'*'` entry, used for any code without its own sentence.

> [!TIP]
> Already using your framework's translator? Skip this class and translate `$result->codes()` yourself.

### Extending

Implement `Rule` and return `null` when the password is fine, or a `Violation`. The rule also gets the `UserContext`:

```php
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;

final class NoCompanyName implements Rule
{
    public function check(#[\SensitiveParameter] string $password, UserContext $context): ?Violation
    {
        return str_contains(mb_strtolower($password), 'acme')
            ? new Violation('company_name')
            : null;
    }
}

$policy = $policy->withRule(new NoCompanyName());      // cheap: runs in check() and checkQuick()
$policy = $policy->withSlowRule(new YourDatabaseRule()); // a Rule of yours that is costly: runs in check() only, after the quick rules pass
```

`#[\SensitiveParameter]` keeps the password out of stack traces; every built-in rule uses it. Keep your quick rules cheap: they run on every call.

**Your own breach checker** implements `BreachChecker` and receives the NFC form. To let `OnUnavailable` decide, it must throw `BreachCheckUnavailable` when it can't answer: `new BreachCheckUnavailable($message, UnavailableReason::Transport)`, with an HTTP status as the third argument for `UnavailableReason::HttpStatus`. Any other exception escapes `check()`. You can also implement `HashVerifier`, as in [Bcrypt and NIST's 64 characters](#bcrypt-and-nists-64-characters).

**Your own blocklist** (a database table, for example) receives each candidate already folded, as described in [Unicode and hashing](#unicode-and-hashing): as typed, read as leet speak, and both again without surrounding spaces, each distinct form once, stopping at the first hit. Store your entries folded the same way and compare them exactly:

```php
// When importing entries: strip the line ending, and skip lines that are empty after that
$entry = PasswordPolicy::blocklistForm(rtrim($line, "\r\n"));
```

### What stays in your app

- **Hashing and storing** passwords, and keeping the history list.
- **Checking input at login**, which never runs the policy (see [step 6](#6-guard-the-login-form)).
- **Rate limiting** the login form, the password forms, and any live-check endpoint.
- **Keeping arguments out of error logs**: `#[\SensitiveParameter]` hides the password in exception traces, but PHP's own fatal-error backtraces (out of memory, say) can still print a few bytes of a function argument. Keep `zend.exception_ignore_args = On` in production, as `php.ini-production` does.

## Security

Report a vulnerability as described in [SECURITY.md](SECURITY.md). Changes between versions are in the [CHANGELOG](CHANGELOG.md).

## Built by CompertMe

<a href="https://compertme.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/compertme-logo-dark.svg">
    <img alt="CompertMe" src=".github/assets/compertme-logo-light.svg" width="220">
  </picture>
</a>

Built and maintained by [CompertMe](https://compertme.com).
