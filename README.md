<div align="center">

# Password Policy

*A framework-agnostic password policy for PHP, following NIST SP 800-63B rev 4.*

[![Packagist version](https://img.shields.io/packagist/v/compertme/password-policy?style=flat-square&logo=packagist&logoColor=white)](https://packagist.org/packages/compertme/password-policy)
[![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-777BB4?style=flat-square&logo=php&logoColor=white)](composer.json)
[![NIST SP 800-63B rev 4](https://img.shields.io/badge/NIST-SP%20800--63B%20rev%204-0B3D91?style=flat-square)](https://pages.nist.gov/800-63-4/sp800-63b.html)
[![Tested with Pest](https://img.shields.io/badge/tested%20with-Pest-F472B6?style=flat-square)](https://pestphp.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow?style=flat-square)](LICENSE)

[Features](#features) • [Installation](#installation) • [Usage](#usage) • [Settings](#settings) • [Violation codes](#violation-codes) • [Extending](#extending)

</div>

Checks a password against the rules NIST recommends today: **length**, a **blocklist**, **words tied to the user**, **password history** and **known breaches**. It does not demand "one uppercase, one digit, one symbol": NIST asks verifiers not to, because those rules make passwords harder to remember without making them much harder to guess.

The package only answers *"is this password acceptable, and if not, why?"*. Hashing, storage and history stay in your app.

## Features

- **NIST defaults**: 15 to 128 characters, no composition rules, and a guard that refuses to run without the blocklist screening NIST requires.
- **Whole-password blocklist** from a file, an array or your own storage, with leet speak awareness (`p@ssw0rd` counts as `password`).
- **Repeated and sequential passwords** (`aaaa`, `1234`) caught by `PatternBlocklist` with no file to ship, plus an opt-in rule for runs inside a password.
- **User-specific words**: rejects a password that *is* the user's name, email or company, with an opt-in stricter mode that looks inside the password.
- **Password history** checked against your stored hashes, bcrypt or Argon2.
- **Have I Been Pwned** check over any PSR-18 client, without the password ever leaving your server.
- **Quick and slow rules**: a too-short password never reaches the network, and `checkQuick()` gives feedback while the user types.
- **Unicode-aware**: lengths in characters after NFC as NIST asks, look-alike spellings caught in comparisons, and a byte limit for bcrypt.
- **Messages in English and Arabic**, easy to override or extend.
- **Immutable and strict**: every setting returns a new policy, and a typo in a config array throws instead of being ignored.
- **No framework required**: plain PHP 8.2+. For Laravel, use the [Laravel bridge](https://github.com/CompertMe/laravel-password-policy) (`compertme/laravel-password-policy`).

## Installation

```bash
composer require compertme/password-policy
```

Requires PHP 8.2 or newer with `mbstring` and `filter`. Unicode normalization uses the `intl` extension when it is installed, and [symfony/polyfill-intl-normalizer](https://github.com/symfony/polyfill-intl-normalizer) otherwise, so it works everywhere.

## Usage

### Quick start

```php
use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\PasswordPolicy;

$policy = PasswordPolicy::recommended()
    ->withBlocklist(new FileBlocklist('/path/to/blocklist.txt'))
    ->withHashAlgorithm(PASSWORD_DEFAULT);   // the algorithm you hash with

$policy->warmUp();   // at boot: loads the lists and throws now rather than on the first password

$result = $policy->check($password);

if ($result->failed()) {
    $result->codes(); // ['too_short']
}
```

> [!IMPORTANT]
> NIST requires comparing new passwords with a blocklist of common, expected or compromised values, and this package can't ship that list for you. Until the policy has a [blocklist](#blocklists) or a [breach check](#breach-check-have-i-been-pwned), `check()` throws `InvalidConfiguration`. To run without one, for example in tests that focus on other rules, say so explicitly with `withoutScreening()`.

If every login with this password also needs a second factor (MFA), NIST allows 8 characters instead of 15:

```php
$policy = PasswordPolicy::recommendedWithMfa();   // minimum 8
```

Build the policy once and share it. Every setting method returns a **new** policy:

```php
$users  = PasswordPolicy::recommended()->withBlocklist($blocklist);
$admins = $users->withMinLength(20);   // $users still asks for 15

$users->minLength();                   // 15, e.g. for an "at least 15 characters" hint
```

### Words and hashes from the user

Pass a `UserContext` to reject passwords built from the user's own details, and to reject their current or recent passwords:

```php
use CompertMe\PasswordPolicy\UserContext;

$context = new UserContext(
    words: [$user->name, $user->email, 'Acme Widgets'],
    hashes: [$user->password_hash, ...$recentHashes], // current hash first
);

$policy->check($password, $context);
```

**Words.** Each value is split into words on anything that isn't a letter or a digit, and words under 4 characters are dropped: `Mona Hassan` and `mona@example.com` give `mona`, `hassan` and `example`. By default, as NIST asks, the **whole** password is compared with each whole value and each word, ignoring case, spaces and punctuation:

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
$policy = $policy->withContextWords([config('app.name'), 'Acme Widgets']);
```

They are matched like user words: `Acme Widgets` and `acme-widgets` are rejected by default, `acmewidgets2026` only with `withContextSubstrings()`. Prefer names to generic words such as `password` or `portal`, which in substring mode would reject good passphrases. OWASP ASVS 5.0 (6.1.2) asks you to document this list.

**Hashes** are compared with `password_verify()`. Spaces around a hash are trimmed (a `CHAR` column pads them) and blank ones skipped. Of the rest, only the first 5 are checked (current first, then the most recent: the current password and the last four, as PCI DSS 4.0.1 requirement 8.3.7 asks), since each costs a slow hash; change it with `withHistoryLimit()`. Only bcrypt (`$2y$`, and the `$2a$` and `$2b$` that Node libraries make) and Argon2 hashes can match; any other hash, such as an old `crypt()` DES hash that ignores everything after 8 characters, never does.

By default a password with accents costs up to three slow hashes per kept hash (as typed, NFC and NFD), since the policy can't know which form you hashed. Tell it, and it tries one:

```php
use CompertMe\PasswordPolicy\HashedForm;

$policy = $policy->withHashedForm(HashedForm::Nfc);  // you hash PasswordPolicy::normalize($password), as recommended
$policy->maxHistoryVerifications();                  // 5, instead of 15 with HashedForm::Unknown
```

Use `HashedForm::Typed` if you hash the input as typed. The setting covers every hash you pass, old ones included: if your history holds hashes made both ways (you started normalizing recently, say), keep `HashedForm::Unknown` until the older ones have aged out, or a reuse can be missed. `maxHistoryVerifications()` gives the most slow hashes one `check()` can make (0 with history off). That cost makes any endpoint that calls `check()` a cheap way to burn your CPU, so rate-limit it per user and per IP, and call `check()` only after the request's cheap validation has passed.

Both are optional, and nulls or empty strings are skipped. Anything other than text, `Stringable` or null throws `InvalidConfiguration`. Words that aren't valid UTF-8 (a Latin-1 database column, say) are read as Windows-1252, and each word value is cut at 1,024 bytes so a huge profile field can't slow checks down.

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

**Repeated and sequential passwords** need no file. `PatternBlocklist` holds every password whose folded form is, as a whole, one character repeated (`aaaa`, `7777`, `ممممم`) or printable ASCII rising or falling by one (`abcd`, `4321`, `zyx`), and is compared like any other list, so `ABCD` and `@@@@` are caught too. A letter that folds to two, such as `æ` to `ae`, no longer forms a repeat; `withCharacterRuns()` reads the password as typed too and catches it:

```php
use CompertMe\PasswordPolicy\Blocklists\PatternBlocklist;

$policy = $policy->withBlocklist(
    new PatternBlocklist(),
    new FileBlocklist('/path/to/common-passwords.txt'),
);
```

It compares the whole password, so `aaaa123` is not on it. It doesn't count as screening on its own: with no other list and no breach check, `check()` still throws `InvalidConfiguration`.

**Runs inside a password** are allowed by default, as NIST asks. `withCharacterRuns()` also rejects a password that contains 4 or more repeated or sequential characters in a row anywhere (`Summer1234!`), with the code `character_run`. Pass a different minimum, 3 at the lowest; at 3, everyday words such as `student` (`stu`) and `first` (`rst`) are rejected. Case and Arabic-Indic digits are folded first, so `ABCD` and `١٢٣٤` count. Keyboard rows such as `qwerty`, repeated groups such as `abcabc`, and other steps such as `2468` are not looked for; keep keyboard rows in your common-password list.

`FileBlocklist` reads the file once per object, on the first lookup or `count()`, and keeps every entry (duplicates after folding count once). Expect tens of milliseconds and about 9 MB for a 100,000-line list of Latin text, and more for other scripts, with the `intl` extension; load it once per process where you can.

> [!IMPORTANT]
> An empty list never counts as a screen. A missing or empty file throws `InvalidConfiguration` as soon as the `FileBlocklist` is built, a file of only blank lines on its first use, and `new InMemoryBlocklist([])` straight away.

> [!NOTE]
> No list is bundled yet. Bring your own, and check its licence. Most public lists hold few passwords of 15 characters or more, so add the long, predictable ones your users might try, whole: `111111111111111`, `qwertyqwertyqwerty`, `passwordpassword`. The [breach check](#breach-check-have-i-been-pwned) catches most of them too.

With `recommendedWithMfa()` (8 characters), season-and-year passwords become possible. If you want to refuse them, generate the entries yourself:

```php
$entries = [];
foreach (range(date('Y') - 5, date('Y') + 1) as $year) {
    foreach (['spring', 'summer', 'autumn', 'fall', 'winter'] as $season) {
        array_push($entries, $season.$year, $year.$season, $season.substr($year, 2));
    }
}
$policy = $policy->withBlocklist($breached, new InMemoryBlocklist($entries));
```

Whole-password matching catches `Summer2026` but not `Summer2026!`; the breach check covers the common variants.

### Breach check (Have I Been Pwned)

It needs a PSR-18 HTTP client and a PSR-17 factory. The example uses Guzzle:

```bash
composer require guzzlehttp/guzzle
```

```php
use CompertMe\PasswordPolicy\BreachCheckers\HaveIBeenPwned;
use CompertMe\PasswordPolicy\OnUnavailable;

$hibp = new HaveIBeenPwned(
    new GuzzleHttp\Client(['timeout' => 2]),
    new GuzzleHttp\Psr7\HttpFactory(),
);

$policy = $policy->withBreachCheck($hibp, OnUnavailable::Reject);
```

Only the first 5 characters of the password's SHA-1 hash are sent ([k-anonymity](https://haveibeenpwned.com/API/v3#PwnedPasswords)), so the password never leaves your server; the service still sees that 5-character prefix. Padding is requested, so the response size doesn't hint at the answer either. The NFC form is looked up, the one you hash. Any PSR-18 client works.

> [!TIP]
> Set a short timeout on your HTTP client. PSR-18 has no timeout setting of its own, and a password form shouldn't hang on a slow API.

**When the API can't answer** (down, timed out, or sending anything that isn't a real range response, such as a proxy error page), your choice decides, and you must make it:

- `OnUnavailable::Reject` refuses the password with its own code, so you can say "try again in a moment".
- `OnUnavailable::Allow` means the breach check doesn't reject it; your other rules still run. If the breach check is your only screen, those passwords are then not screened at all.

From a config value: `OnUnavailable::from('reject')` (PHP throws `ValueError` for anything other than `'allow'` or `'reject'`). To reject only passwords seen several times, pass `minOccurrences: 3`.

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

`NotRun` means a quick rule failed first, or it was `checkQuick()`. The outcome stays out of `toArray()` and the JSON, which don't change. `Transport` covers DNS, TLS and timeouts: a certificate error usually means the server's CA bundle is out of date, not that the API is down. The same `reason` and `httpStatus` are on `BreachCheckUnavailable`, if you call a checker yourself. Don't log that exception's previous exception message as it is: HTTP clients often put the request URL in it, and the URL holds the first 5 characters of the password's SHA-1 hash.

History and the breach check are **slow rules**: they run only after every quick rule has passed.

### Checking while the user types

```php
$policy->checkQuick($password, $context);
```

Runs only the quick rules: length, blocklist, user words, the run rule when `withCharacterRuns()` is on, and your own `withRule()` rules. It skips history, the breach check and `withSlowRule()` rules.

> [!IMPORTANT]
> Passing `checkQuick()` is not final. Call `check()` when the form is submitted. And keep your own quick rules cheap: they run on every call.

### Unicode and hashing

Lengths are counted in characters after NFC normalization, as NIST asks, so `é` counts as one character whether it was typed as one code point or as `e` plus an accent. Invisible characters (zero-width spaces, direction marks) and spaces at either end don't count toward the minimum, so padding never makes a short password long enough.

The blocklist and user words are compared in a looser form, so the spellings people treat as the same are caught:

- case and compatibility forms: `PASSWORD`, fullwidth `ｐａｓｓｗｏｒｄ`, `ﬁ`, `Straße`/`strasse`
- accents and marks: `José`/`jose`, Arabic with or without tashkeel, `أحمد`/`احمد`
- letters people swap: Arabic `ى`/`ي`, `ة`/`ه`, tatweel; Turkish `ı`/`i`
- invisible characters: a zero-width space or a right-to-left mark pasted inside
- digits: Arabic-Indic `١٢٣` and Persian `۱۲۳` as `123`

Look-alikes from other scripts (a Cyrillic `а` in `pаssword`) are not folded.

NIST also asks you to hash the NFC form, so that every spelling of the same password is hashed from the same text. Use the same policy settings at sign-up and at login, and check the input at login too, since login never runs the policy:

```php
// Sign-up or password change
$result = $policy->check($password, $context);
if ($result->failed()) {
    return $result->codes();
}
$hash = password_hash(PasswordPolicy::normalize($password), PASSWORD_DEFAULT);

// Login: refuse what sign-up could never have accepted, then verify
if (! $policy->acceptsLoginInput($password)) {
    return false;
}
$ok = password_verify(PasswordPolicy::normalize($password), $hash);
```

`acceptsLoginInput()` refuses empty input, broken UTF-8, NUL, and anything over the maximum length or the byte limit, with the same settings as sign-up. It doesn't check the minimum, so users whose password predates a longer minimum can still log in. Without it, on bcrypt, a password that shares the first 72 bytes of the real one would log in.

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

> [!CAUTION]
> Normalize everywhere or nowhere. Hashing the normalized form but verifying the raw one, or the other way round, locks out users whose passwords contain accents. With `HashedForm::Unknown` (the default), the history check tries the typed, NFC and NFD forms, so it finds a reuse whether the hashed password was fully composed or fully decomposed. A password typed half one way and half the other, and hashed raw, can be missed.

> [!NOTE]
> On a server without `intl`, the polyfill's Unicode data is a little older, and a few rare sequences (some Hangul and newer Arabic-script marks) normalize differently. Use the same setup on every server that hashes or verifies, and prefer `intl`.

### Bcrypt and NIST's 64 characters

NIST asks verifiers to allow passwords of at least 64 characters. Bcrypt's 72-byte limit holds 72 ASCII letters, but only 36 Arabic letters, 24 Chinese or Japanese characters, or 18 emoji, so on bcrypt some users can't reach 64. Two ways out:

- **Hash with Argon2id** (`PASSWORD_ARGON2ID`), which has no byte limit. Prefer this one.
- **Pre-hash before bcrypt**, so bcrypt always sees a short, fixed-size string. Neither this package nor the Laravel bridge hashes, so this is your app's job. Pre-hash in all three places: when you hash, when you verify at login, and in the history check, which otherwise compares the raw password with your pre-hashed hashes and misses every reuse. Use a keyed hash (HMAC with a secret pepper kept outside the database) and base64 its raw output, so bcrypt never sees a NUL byte:

  ```php
  use CompertMe\PasswordPolicy\HashVerifier;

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

  $bcrypt = new PrehashedBcrypt($pepper);
  $hash = password_hash($bcrypt->prehash(PasswordPolicy::normalize($password)), PASSWORD_BCRYPT);

  $policy = $policy
      ->withHashVerifier($bcrypt)                 // history checks pre-hash too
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

To refuse such settings outright, turn on strict mode: `assertReady()`, `warmUp()`, `check()` and `checkQuick()` then throw `InvalidConfiguration` naming each diagnostic. It is off by default, since bcrypt is PHP's `PASSWORD_DEFAULT`.

```php
$policy = $policy->withStrictNist();
```

When a byte limit is set, `maxLength()` alone overstates what fits. Build the length hint from both limits: for characters of one width, the most that fit is `min(maxLength(), intdiv(maxBytes(), width))`. With bcrypt and the default maximum, that gives "up to 72 English letters or 36 Arabic letters". A limit of 256 bytes or more gives no diagnostic but still caps 4-byte characters at `intdiv(maxBytes(), 4)`, so use the same formula there.

If the policy has no blocklist and no breach check, strict mode adds its diagnostics to that error instead of hiding them.

### Messages in English and Arabic

```php
use CompertMe\PasswordPolicy\Messages;

Messages::for('en')->all($result);
// ["The password must be at least 15 characters long. Spaces at the start or end don't count."]

Messages::for('ar')->all($result);
// ['يجب ألا يقل عدد أحرف كلمة المرور عن 15. لا تُحتسب المسافات في أولها أو آخرها.']
```

Regional locales fall back to their language (`ar_EG` uses `ar`). Override or add sentences with `:name` placeholders for a violation's params:

```php
Messages::for('en')->withOverrides([
    'too_short'    => 'Use :min characters or more.',
    'company_name' => 'Leave the company name out.',
]);
```

For another language, use `Messages::from([...])` with a `'*'` entry, used for any code without its own sentence.

> [!TIP]
> Already using your framework's translator? Skip this class and translate `$result->codes()` yourself.

## Settings

| Method | Default | What it does |
| --- | --- | --- |
| `withMinLength(int)` | 15 | Fewest characters. NIST: 15 when the password is the only factor, 8 with MFA. |
| `withMaxLength(int)` | 128 | Most characters, to stop huge input. NIST asks you to allow at least 64. |
| `withHashAlgorithm(?string)` | none | Sets the byte limit your hash algorithm needs. See the warning below. |
| `withMaxBytes(int)` / `withoutMaxBytes()` | none | Sets the byte limit yourself. |
| `withLeetSpeak(?array $map)` / `withoutLeetSpeak()` | on | Also read `p@ssw0rd` as `password` for the blocklist and user words. Pass `['%' => 'y', …]` to use your own swaps. |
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

Read the limits back with `minLength()`, `maxLength()` and `maxBytes()`, the worst-case history cost with `maxHistoryVerifications()`, and the settings that fall short of NIST with `diagnostics()`. `assertReady()` checks the configuration cheaply (every check calls it); `warmUp()` does that and also loads every blocklist, so call it once at boot.

### From a config array

```php
$policy = PasswordPolicy::fromArray([
    'min_length' => 15,
    'max_length' => 128,
    'hash_algorithm' => 'bcrypt',      // or 'argon2id'; sets max_bytes for you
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
    ->withBreachCheck($hibp, OnUnavailable::from($config['on_unavailable']));
```

Every key is optional and keeps its `recommended()` value when missing. Since environment variables arrive as strings, numbers may be written as `"15"` and flags as `"true"`, `"false"`, `"1"` or `"0"` in any case, or as the integers `1` and `0`; surrounding spaces are ignored, and leading zeros (`"015"`) are refused rather than guessed at. The array holds settings only; objects such as the blocklist and the breach checker are added with the methods above.

> [!NOTE]
> An unknown key or a wrong type throws `InvalidConfiguration` naming the key, so a typo such as `min_lenght` never goes unnoticed.

## Violation codes

| Code | When | Params |
| --- | --- | --- |
| `invalid_encoding` | Not valid UTF-8 (reported alone) | none |
| `nul_character` | Contains the NUL character (reported alone) | none |
| `too_long` | More characters than the maximum, or far more bytes than that many characters could take (reported alone) | `max` |
| `too_many_bytes` | More bytes than the byte limit, as typed or after NFC (reported alone) | `max` |
| `too_short` | Fewer visible characters than the minimum (outer spaces and invisible characters don't count) | `min` |
| `blocklisted` | On the blocklist | none |
| `context_word` | Built from the user's words or the app-wide words | none |
| `character_run` | Contains `min` or more repeated or sequential characters in a row, with `withCharacterRuns()` | `min` |
| `recently_used` | Matches a hash in `UserContext` | none |
| `breached` | Found in known breaches at least `minOccurrences` times | `times` |
| `breach_check_unavailable` | Breach API down or its answer unreadable, with `OnUnavailable::Reject` | none |

Input that is broken, oversized or contains NUL is reported on its own, before any other rule touches it. Otherwise the quick rules report every problem at once, so the user sees "too short" and "too close to your name" together.

```php
$result->passed();               // bool
$result->codes();                // ['too_short', 'context_word']
$result->has('context_word');    // true
$result->violations();           // Violation objects, with params
json_encode($result);            // {"passed":false,"violations":[{"code":"too_short","params":{"min":15}}]}
```

## Extending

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
$policy = $policy->withSlowRule(new YourDatabaseRule()); // costly: runs in check() only, after the quick rules pass
```

`#[\SensitiveParameter]` keeps the password out of stack traces; every built-in rule uses it. You can also implement `BreachChecker` or `HashVerifier`.

**Your own blocklist** (a database table, for example) receives each candidate already folded, as described in [Unicode and hashing](#unicode-and-hashing): as typed, read as leet speak, and both again without surrounding spaces, each distinct form once, stopping at the first hit. Store your entries folded the same way and compare them exactly:

```php
// When importing entries
$entry = PasswordPolicy::blocklistForm($line);
```

### Testing

Policies throw without a blocklist or breach check. In tests that focus on other rules, opt out explicitly:

```php
$policy = PasswordPolicy::recommended()->withoutScreening();
```

## What stays in your app

- **Hashing and storing** passwords, and keeping the history list.
- **Checking input at login**, which never runs the policy (see [Unicode and hashing](#unicode-and-hashing)).
- **Rate limiting** the login form and any live-check endpoint.
- **Keeping arguments out of error logs**: `#[\SensitiveParameter]` hides the password in exception traces, but PHP's own fatal-error backtraces (out of memory, say) can still print a few bytes of a function argument. Keep `zend.exception_ignore_args = On` in production, as `php.ini-production` does.
- **Passing real hashes**: only null and blank hashes are skipped. Anything else takes one of the `withHistoryLimit()` slots, so don't pad the list with placeholders.

> [!WARNING]
> Bcrypt silently ignores everything after the first 72 bytes, so two passwords that start the same would unlock each other. Bytes are not characters: an Arabic letter takes 2 and an emoji 4. Tell the policy how you hash, with the same value you give `password_hash()`:
>
> ```php
> $policy = $policy->withHashAlgorithm(PASSWORD_DEFAULT);   // bcrypt: 72-byte limit
> $policy = $policy->withHashAlgorithm(PASSWORD_ARGON2ID);  // Argon2: no limit needed
> ```
>
> The 72-byte limit keeps some users under NIST's 64 characters; see [Bcrypt and NIST's 64 characters](#bcrypt-and-nists-64-characters).
>
> The package can't detect your algorithm by itself, since it never hashes. Names (`'bcrypt'`, `'argon2id'`, and Laravel's `'argon'`) work too, which suits config files, and stay safe on a PHP built without Argon2, where the `PASSWORD_ARGON2*` constants don't exist.

## Built by CompertMe

<a href="https://compertme.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/compertme-logo-dark.svg">
    <img alt="CompertMe" src=".github/assets/compertme-logo-light.svg" width="220">
  </picture>
</a>

Built and maintained by [CompertMe](https://compertme.com).
