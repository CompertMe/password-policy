<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use CompertMe\PasswordPolicy\Blocklists\AnyBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\HashVerifiers\NativeHashVerifier;
use CompertMe\PasswordPolicy\Normalizers\LeetSpeak;
use CompertMe\PasswordPolicy\Rules\MaxBytes;
use CompertMe\PasswordPolicy\Rules\MaxLength;
use CompertMe\PasswordPolicy\Rules\MinLength;
use CompertMe\PasswordPolicy\Blocklists\PatternBlocklist;
use CompertMe\PasswordPolicy\Rules\NoCharacterRuns;
use CompertMe\PasswordPolicy\Rules\NoContextWords;
use CompertMe\PasswordPolicy\Rules\NoNulCharacter;
use CompertMe\PasswordPolicy\Rules\NotBlocklisted;
use CompertMe\PasswordPolicy\Rules\NotBreached;
use CompertMe\PasswordPolicy\Rules\NotRecentlyUsed;
use CompertMe\PasswordPolicy\Rules\ValidEncoding;
use SensitiveParameter;

/**
 * The whole password policy in one place.
 *
 * Start from recommended() or fromArray(), add a blocklist and/or a breach
 * check, then call check() for each password. Every with…() returns a new
 * policy and leaves the original untouched, so one policy can be shared.
 *
 * NIST requires screening new passwords against a blocklist, so check()
 * throws until the policy has a blocklist or a breach check, or the caller
 * opts out with withoutScreening(). Call assertReady() at boot to find out early.
 *
 * Input that is too big, not valid UTF-8, contains NUL, or is over the
 * character or byte limit is rejected first and alone. Then the quick rules
 * run. The slow ones (password history, the breach check, withSlowRule()
 * rules) run only when every quick rule passed.
 */
final class PasswordPolicy
{
    /** NIST SP 800-63B: verifiers SHOULD permit at least 64 characters. */
    private const NIST_MAX_LENGTH_FLOOR = 64;

    /** The most bytes one UTF-8 character takes. */
    private const MAX_UTF8_BYTES = 4;

    private int $minLength = 15;

    private int $maxLength = 128;

    private ?int $maxBytes = null;

    /** @var array<string, string>|null Character => letter; null when leet speak is off */
    private ?array $leetMap = LeetSpeak::DEFAULT_MAP;

    private bool $history = true;

    private int $historyLimit = NotRecentlyUsed::DEFAULT_LIMIT;

    private HashedForm $hashedForm = HashedForm::Unknown;

    /** Legacy login ceilings (withLegacyLoginLimits()); null length means none set. */
    private ?int $legacyMaxLength = null;

    private ?int $legacyMaxBytes = null;

    private int $contextMinWordLength = 4;

    private bool $contextSubstrings = false;

    /** @var list<string|null> */
    private array $contextWords = [];

    /** The context rule, built on first use and kept; every with…() copy starts without one. */
    private ?NoContextWords $contextRule = null;

    private ?Blocklist $blocklist = null;

    /** The opt-in run rule (withCharacterRuns()); null when off. */
    private ?NoCharacterRuns $runRule = null;

    private ?NotBreached $breachRule = null;

    private bool $screeningWaived = false;

    /** When true, assertReady() throws on any diagnostic. */
    private bool $strictNist = false;

    private HashVerifier $hashVerifier;

    /** @var list<Rule> */
    private array $quickRules = [];

    /** @var list<Rule> */
    private array $slowRules = [];

    /** Private so every policy starts from recommended() or fromArray(). */
    private function __construct()
    {
        $this->hashVerifier = new NativeHashVerifier;
    }

    /**
     * The settings NIST SP 800-63B rev 4 recommends: 15 to 128 characters.
     *
     * NIST also requires a blocklist, which this package can't ship for you:
     * add one with withBlocklist() and/or withBreachCheck() before checking.
     */
    public static function recommended(): self
    {
        return new self;
    }

    /**
     * Same as recommended(), with the 8-character minimum NIST allows when
     * the password is always used with a second factor (MFA). Use it only
     * if every login with this password also needs that second factor.
     */
    public static function recommendedWithMfa(): self
    {
        return (new self)->withMinLength(8);
    }

    /**
     * The NFC form of a password, which NIST asks apps to hash: "é" typed as
     * one character or as "e" plus an accent then gives the same hash. Works
     * with or without the intl extension (a polyfill covers it).
     *
     * Use it for every hash and every login, or for none: mixing them locks
     * users out.
     */
    public static function normalize(#[SensitiveParameter] string $password): string
    {
        return Text::nfc($password);
    }

    /**
     * Build a policy from a plain array of settings, e.g. a config file.
     * Missing keys keep their recommended() value; unknown keys and wrong
     * types throw. Objects (blocklist, breach check) are added afterwards.
     *
     * Keys: min_length, max_length, hash_algorithm ('bcrypt', 'argon2id'…),
     * max_bytes (a number overrides hash_algorithm's limit; null leaves it), leet_speak,
     * history, history_limit, hashed_form ('nfc', 'typed', 'unknown'), context_words
     * (a list), context_min_word_length, context_substrings, strict_nist,
     * legacy_login_max_length, legacy_login_max_bytes (null: none),
     * character_runs (a minimum of 3 or more turns withCharacterRuns() on; null: off).
     *
     * @param  array<string, mixed>  $config
     *
     * @throws InvalidConfiguration
     */
    public static function fromArray(array $config): self
    {
        $allowed = [
            'min_length', 'max_length', 'hash_algorithm', 'max_bytes', 'leet_speak', 'history', 'history_limit',
            'hashed_form', 'context_words', 'context_min_word_length', 'context_substrings', 'strict_nist',
            'legacy_login_max_length', 'legacy_login_max_bytes', 'character_runs',
        ];
        self::rejectUnknownKeys($config, $allowed);

        $policy = self::recommended();

        if (array_key_exists('min_length', $config)) {
            $policy = $policy->withMinLength(self::intFrom($config, 'min_length'));
        }
        if (array_key_exists('max_length', $config)) {
            $policy = $policy->withMaxLength(self::intFrom($config, 'max_length'));
        }
        // The algorithm first, so an explicit max_bytes in the same array wins.
        if (array_key_exists('hash_algorithm', $config)) {
            $algorithm = $config['hash_algorithm'];

            if ($algorithm !== null && ! is_string($algorithm)) {
                throw new InvalidConfiguration('hash_algorithm must be a string such as \'bcrypt\', '.get_debug_type($algorithm).' given.');
            }

            $policy = $policy->withHashAlgorithm($algorithm);
        }
        // null means "not set", so it never cancels the limit hash_algorithm gave.
        if (array_key_exists('max_bytes', $config) && $config['max_bytes'] !== null) {
            $policy = $policy->withMaxBytes(self::intFrom($config, 'max_bytes'));
        }
        if (array_key_exists('leet_speak', $config)) {
            $policy = self::boolFrom($config, 'leet_speak') ? $policy->withLeetSpeak() : $policy->withoutLeetSpeak();
        }
        if (array_key_exists('history', $config)) {
            $policy = self::boolFrom($config, 'history') ? $policy->withHistory() : $policy->withoutHistory();
        }
        if (array_key_exists('history_limit', $config)) {
            $policy = $policy->withHistoryLimit(self::intFrom($config, 'history_limit'));
        }
        if (array_key_exists('hashed_form', $config)) {
            $policy = $policy->withHashedForm(self::hashedFormFrom($config));
        }
        if (array_key_exists('context_words', $config)) {
            $words = $config['context_words'];

            if (! is_array($words) || ! array_is_list($words)) {
                $shown = is_array($words) ? 'an array with keys' : get_debug_type($words);

                throw new InvalidConfiguration("context_words must be a list of words, like ['Acme'], {$shown} given.");
            }

            foreach ($words as $index => $word) {
                if (! is_string($word)) {
                    throw new InvalidConfiguration("context_words[{$index}] must be a string, ".get_debug_type($word).' given.');
                }
            }
            $policy = $policy->withContextWords($words);
        }
        if (array_key_exists('context_min_word_length', $config)) {
            $policy = $policy->withContextMinWordLength(self::intFrom($config, 'context_min_word_length'));
        }
        if (array_key_exists('context_substrings', $config)) {
            $policy = self::boolFrom($config, 'context_substrings')
                ? $policy->withContextSubstrings()
                : $policy->withoutContextSubstrings();
        }
        // null means "not set": the run rule stays off.
        if (array_key_exists('character_runs', $config) && $config['character_runs'] !== null) {
            $policy = $policy->withCharacterRuns(self::intFrom($config, 'character_runs'));
        }
        if (array_key_exists('strict_nist', $config)) {
            $policy = self::boolFrom($config, 'strict_nist') ? $policy->withStrictNist() : $policy->withoutStrictNist();
        }
        // null means "not set", as for max_bytes; a byte ceiling needs a length ceiling.
        $legacyLength = ($config['legacy_login_max_length'] ?? null) !== null;
        $legacyBytes = ($config['legacy_login_max_bytes'] ?? null) !== null;

        if ($legacyBytes && ! $legacyLength) {
            throw new InvalidConfiguration('legacy_login_max_bytes needs legacy_login_max_length as well.');
        }
        if ($legacyLength) {
            $policy = $policy->withLegacyLoginLimits(
                self::intFrom($config, 'legacy_login_max_length'),
                $legacyBytes ? self::intFrom($config, 'legacy_login_max_bytes') : null,
            );
        }

        $policy->assertConsistent();

        return $policy;
    }

    // ------------------------------------------------------------------
    // Reading
    // ------------------------------------------------------------------

    /** Fewest characters allowed, e.g. for a "at least 15 characters" hint. */
    public function minLength(): int
    {
        return $this->minLength;
    }

    /**
     * Most characters allowed, e.g. for a "at most 128 characters" hint. Not
     * for an HTML maxlength attribute as is: browsers count UTF-16 units, so
     * one emoji uses two.
     */
    public function maxLength(): int
    {
        return $this->maxLength;
    }

    /** The byte limit, or null when there is none (the default). */
    public function maxBytes(): ?int
    {
        return $this->maxBytes;
    }

    /**
     * Settings that keep some or every user below what NIST SP 800-63B asks
     * verifiers to allow. Never throws, never reads a blocklist and never
     * uses the network, so it is safe to call anywhere (a health check, a
     * console command). withStrictNist() turns any of these into an error.
     *
     * - byte_limit_below_nist_maximum (Warning): a byte limit under 256, so
     *   some script can't reach 64 characters. bcrypt's 72 bytes hold 72
     *   ASCII letters but only 36 Arabic letters or 18 emoji. The params
     *   latin_characters, arabic_characters and emoji_characters count
     *   characters of 1, 2 and 4 UTF-8 bytes (an accented Latin letter such
     *   as "é" takes 2, a flag emoji 8), capped at maxLength().
     * - max_length_below_nist (Error): a maximum under 64 characters.
     *
     * @return list<Diagnostic>
     */
    public function diagnostics(): array
    {
        $found = [];

        if ($this->maxBytes !== null && $this->maxBytes < self::NIST_MAX_LENGTH_FLOOR * self::MAX_UTF8_BYTES) {
            // What fits under both limits, for characters of one UTF-8 width:
            // 1 byte (ASCII), 2 (Arabic), 4 (an emoji of one code point).
            $latin = $this->charactersThatFit(1);
            $arabic = $this->charactersThatFit(2);
            $emoji = $this->charactersThatFit(self::MAX_UTF8_BYTES);

            $found[] = new Diagnostic(
                Diagnostic::BYTE_LIMIT_BELOW_NIST_MAXIMUM,
                Severity::Warning,
                "The byte limit of {$this->maxBytes} bytes lets some passwords hold fewer than the "
                .self::NIST_MAX_LENGTH_FLOOR.' characters NIST SP 800-63B asks verifiers to allow: '
                ."{$latin} ASCII letters fit, but only {$arabic} Arabic letters or {$emoji} emoji. "
                .'Hash with Argon2id, or pre-hash before bcrypt and remove the byte limit with withoutMaxBytes().',
                [
                    'max_bytes' => $this->maxBytes,
                    'latin_characters' => $latin,
                    'arabic_characters' => $arabic,
                    'emoji_characters' => $emoji,
                ],
            );
        }

        if ($this->maxLength < self::NIST_MAX_LENGTH_FLOOR) {
            $found[] = new Diagnostic(
                Diagnostic::MAX_LENGTH_BELOW_NIST,
                Severity::Error,
                "The maximum length of {$this->maxLength} characters is below the ".self::NIST_MAX_LENGTH_FLOOR
                .' NIST SP 800-63B asks verifiers to allow.',
                ['max_length' => $this->maxLength],
            );
        }

        return $found;
    }

    /** How many characters of one UTF-8 width fit under both maxLength and maxBytes. */
    private function charactersThatFit(int $bytesPerCharacter): int
    {
        $byBytes = $this->maxBytes === null ? $this->maxLength : intdiv($this->maxBytes, $bytesPerCharacter);

        return min($this->maxLength, $byBytes);
    }

    /**
     * Throws InvalidConfiguration unless the policy can check passwords:
     * limits that some password can meet, and a blocklist or breach check
     * (or an explicit withoutScreening()), and, with withStrictNist(), no
     * diagnostics. Call it at boot to fail early; check() and checkQuick()
     * call it too.
     */
    public function assertReady(): void
    {
        $this->assertConsistent();

        $diagnostics = $this->strictNist ? $this->diagnostics() : [];
        $strictProblems = $diagnostics === [] ? '' : 'The password policy falls short of NIST SP 800-63B, '
            .'and withStrictNist() is on: '
            .implode(' ', array_map(fn (Diagnostic $d) => "[{$d->code}] {$d->message}", $diagnostics));

        // The pattern blocklist catches only "aaaa"-like passwords, so it doesn't count as a screen.
        $screens = array_filter($this->blocklists(), fn (Blocklist $list) => ! $list instanceof PatternBlocklist);

        if ($screens === [] && $this->breachRule === null && ! $this->screeningWaived) {
            throw new InvalidConfiguration(rtrim(
                'The password policy has no blocklist and no breach check, which NIST SP 800-63B requires. '
                .'Add one with withBlocklist() or withBreachCheck() (PatternBlocklist alone doesn\'t count), '
                .'or call withoutScreening() to accept the risk '
                .'(for example in tests). '.$strictProblems
            ));
        }

        if ($strictProblems !== '') {
            throw new InvalidConfiguration($strictProblems);
        }
    }

    /**
     * Like assertReady(), and also loads every blocklist now, so a file that
     * has only blank lines, or was deleted since, fails at boot instead of on
     * a user's first password. Asks each list once for an empty string, which
     * is never an entry; a database-backed list gets that one extra query.
     * With several lists, each one is asked, even if an earlier one answers yes.
     *
     * @throws InvalidConfiguration
     */
    public function warmUp(): void
    {
        $this->assertReady();

        foreach ($this->blocklists() as $list) {
            $list->contains('');
        }
    }

    /**
     * For the login form, which never runs check(): false for input that
     * sign-up could never have accepted, so it is refused before
     * password_verify() sees it. Without this, a password with the same first
     * 72 bytes as the real one logs in on bcrypt, and a NUL cuts it short.
     *
     * Checks only the input's shape (not empty, valid UTF-8, no NUL, the
     * maximum length and the byte limit); it says nothing about the password
     * being right. The minimum length is not checked, so users whose password
     * predates a longer minimum can still log in.
     */
    public function acceptsLoginInput(#[SensitiveParameter] string $password): bool
    {
        // Current limits only: the legacy ceilings never widen this check.
        return ! (new MaxLength($this->maxLength))->exceedsRawBudget($password)
            && self::wellFormed($password)
            && self::fits($password, $this->maxLength, $this->maxBytes);
    }

    /**
     * Like acceptsLoginInput(), with a third answer for passwords set under
     * older, looser limits: AcceptedOverLimit when the input is over the
     * current limits but within withLegacyLoginLimits(). Verify such input,
     * and when it verifies, make the user choose a new password.
     *
     * Empty input, broken UTF-8 and a NUL are always Rejected, and so is any
     * input over the current limits when no legacy limits are set.
     *
     * @throws InvalidConfiguration When the legacy limits are below the current ones
     */
    public function checkLoginInput(#[SensitiveParameter] string $password): LoginInput
    {
        $this->assertConsistent();

        // Too big for even the widest limit: refused before any scanning.
        if ((new MaxLength(max($this->maxLength, $this->legacyMaxLength ?? 0)))->exceedsRawBudget($password)
            || ! self::wellFormed($password)) {
            return LoginInput::Rejected;
        }

        if (self::fits($password, $this->maxLength, $this->maxBytes)) {
            return LoginInput::Accepted;
        }

        return $this->legacyMaxLength !== null && self::fits($password, $this->legacyMaxLength, $this->legacyMaxBytes)
            ? LoginInput::AcceptedOverLimit
            : LoginInput::Rejected;
    }

    /** Not empty, valid UTF-8, no NUL. */
    private static function wellFormed(#[SensitiveParameter] string $password): bool
    {
        return $password !== '' && mb_check_encoding($password, 'UTF-8') && ! str_contains($password, "\0");
    }

    /** The same size gates check() uses: raw bytes, characters, then bytes. */
    private static function fits(#[SensitiveParameter] string $password, int $maxLength, ?int $maxBytes): bool
    {
        if ((new MaxLength($maxLength))->check($password, new UserContext) !== null) {
            return false;
        }

        return $maxBytes === null || (new MaxBytes($maxBytes))->check($password, new UserContext) === null;
    }

    // ------------------------------------------------------------------
    // Builder
    // ------------------------------------------------------------------

    /** Fewest characters allowed (NIST: 15 alone, 8 with MFA). */
    public function withMinLength(int $characters): self
    {
        self::assertAtLeastOne('min_length', $characters);

        return $this->with(fn (self $p) => $p->minLength = $characters);
    }

    /** Most characters allowed; a guard against huge input, keep it at 64 or more. */
    public function withMaxLength(int $characters): self
    {
        self::assertAtLeastOne('max_length', $characters);

        return $this->with(fn (self $p) => $p->maxLength = $characters);
    }

    /**
     * Reject passwords longer than this many bytes. Prefer withHashAlgorithm(),
     * which picks the right limit for you.
     */
    public function withMaxBytes(int $bytes): self
    {
        self::assertAtLeastOne('max_bytes', $bytes);

        return $this->with(fn (self $p) => $p->maxBytes = $bytes);
    }

    /** No byte limit, only the character limit (the default). */
    public function withoutMaxBytes(): self
    {
        return $this->with(fn (self $p) => $p->maxBytes = null);
    }

    /**
     * Tell the policy how the app hashes passwords, and it sets the byte limit
     * that algorithm needs: 72 bytes for bcrypt, none for Argon2.
     *
     * Takes the same value the app gives password_hash() (PASSWORD_DEFAULT,
     * PASSWORD_BCRYPT, PASSWORD_ARGON2ID…), or a name: 'bcrypt', 'argon2i',
     * 'argon2id'. PASSWORD_DEFAULT and null mean bcrypt in every PHP so far.
     *
     * @throws InvalidConfiguration For an algorithm the package doesn't know
     */
    public function withHashAlgorithm(?string $algorithm): self
    {
        return match (strtolower(trim($algorithm ?? PASSWORD_DEFAULT))) {
            PASSWORD_BCRYPT, 'bcrypt' => $this->withMaxBytes(MaxBytes::BCRYPT),
            // 'argon' is Laravel's name for Argon2i.
            'argon', 'argon2i', 'argon2id' => $this->withoutMaxBytes(),
            default => throw new InvalidConfiguration(
                "Unknown hash algorithm '{$algorithm}'. Use PASSWORD_BCRYPT, PASSWORD_ARGON2I, PASSWORD_ARGON2ID, "
                ."or the names 'bcrypt', 'argon', 'argon2i', 'argon2id'."
            ),
        };
    }

    /**
     * Also check the leet reading ("p@ssw0rd" as "password") against the
     * blocklist and user words. Pass your own map (character => the letter it
     * stands for) to replace the built-in map. Keys are compared with
     * the folded password, so "X" and "x", or "％" and "%", are the same key.
     *
     * @param  array<string, string>|null  $map
     *
     * @throws InvalidConfiguration When a key or value is empty, invisible, or not valid UTF-8
     */
    public function withLeetSpeak(?array $map = null): self
    {
        $folded = [];

        // PHP turns digit keys such as '4' into ints, so a key is read as text.
        foreach ($map ?? LeetSpeak::DEFAULT_MAP as $from => $to) {
            $key = Text::fold((string) $from);
            $valid = is_string($to) && mb_check_encoding((string) $from, 'UTF-8') && mb_check_encoding($to, 'UTF-8');

            if (! $valid || $key === '' || Text::fold($to) === '') {
                throw new InvalidConfiguration(sprintf(
                    "The leet speak map must turn visible characters into visible characters; check the entry for '%s' (%s given).",
                    mb_check_encoding((string) $from, 'UTF-8') ? (string) $from : bin2hex((string) $from),
                    get_debug_type($to),
                ));
            }

            $folded[$key] = Text::fold($to);
        }

        return $this->with(fn (self $p) => $p->leetMap = $folded);
    }

    /**
     * The form every blocklist receives (see Blocklist): Unicode-folded and
     * lower-cased. Store the entries of your own blocklist, such as a database
     * table, in this form and compare them exactly.
     */
    public static function blocklistForm(#[SensitiveParameter] string $entry): string
    {
        return Text::fold($entry);
    }

    /** Check the password only as typed (folded). */
    public function withoutLeetSpeak(): self
    {
        return $this->with(fn (self $p) => $p->leetMap = null);
    }

    /** Reject a password matching any hash passed in UserContext. */
    public function withHistory(): self
    {
        return $this->with(fn (self $p) => $p->history = true);
    }

    /** Ignore the hashes in UserContext, even when the app passes them. */
    public function withoutHistory(): self
    {
        return $this->with(fn (self $p) => $p->history = false);
    }

    /**
     * Check at most this many hashes from UserContext (current first, then the
     * most recent); the rest are ignored. Each one is a slow hash. Default 5.
     */
    public function withHistoryLimit(int $hashes): self
    {
        self::assertAtLeastOne('history_limit', $hashes);

        return $this->with(fn (self $p) => $p->historyLimit = $hashes);
    }

    /**
     * Tell the history check which form of the password the app hashes, so it
     * tries that one form instead of three. Default HashedForm::Unknown.
     */
    public function withHashedForm(HashedForm $form): self
    {
        return $this->with(fn (self $p) => $p->hashedForm = $form);
    }

    /**
     * The most slow hash verifications one check() can make: the history
     * limit times the forms tried (3 for HashedForm::Unknown, else 1), or 0
     * with history off. 15 by default.
     */
    public function maxHistoryVerifications(): int
    {
        if (! $this->history) {
            return 0;
        }

        $forms = $this->hashedForm === HashedForm::Unknown ? 3 : 1;

        // A limit this big never binds in practice; don't let it overflow to a float.
        return $this->historyLimit > intdiv(PHP_INT_MAX, $forms) ? PHP_INT_MAX : $this->historyLimit * $forms;
    }

    /**
     * Words checked for every user, on top of each UserContext: the service's
     * name, product names, the company running it. Replaces earlier ones.
     * Matched like user words: the whole password by default.
     *
     * @param  iterable<string|\Stringable|null>  $words
     *
     * @throws InvalidConfiguration When a word is not text
     */
    public function withContextWords(iterable $words): self
    {
        try {
            $list = (new UserContext(words: $words))->words;
        } catch (InvalidConfiguration $e) {
            throw new InvalidConfiguration(
                str_replace('UserContext words', 'Context words', $e->getMessage()),
                previous: $e,
            );
        }

        return $this->with(fn (self $p) => $p->contextWords = $list);
    }

    /** User words shorter than this are ignored, so "a" or "com" never count alone. */
    public function withContextMinWordLength(int $characters): self
    {
        self::assertAtLeastOne('context_min_word_length', $characters);

        return $this->with(fn (self $p) => $p->contextMinWordLength = $characters);
    }

    /** Stricter than NIST: also reject a password that contains a user word anywhere. */
    public function withContextSubstrings(): self
    {
        return $this->with(fn (self $p) => $p->contextSubstrings = true);
    }

    /** Reject only passwords equal to a user word or value, as NIST asks (the default). */
    public function withoutContextSubstrings(): self
    {
        return $this->with(fn (self $p) => $p->contextSubstrings = false);
    }

    /**
     * Stricter than NIST: also reject a password that contains $min or more
     * characters in a row that repeat ("aaaa") or rise or fall by one ("1234").
     * At least 3; 4 by default, since at 3 words like "student" fail.
     *
     * @throws InvalidConfiguration When $min is below 3
     */
    public function withCharacterRuns(int $min = NoCharacterRuns::DEFAULT_MIN): self
    {
        $rule = new NoCharacterRuns($min);

        return $this->with(fn (self $p) => $p->runRule = $rule);
    }

    /** Don't look for runs inside the password (the default). */
    public function withoutCharacterRuns(): self
    {
        return $this->with(fn (self $p) => $p->runRule = null);
    }

    /**
     * Reject passwords on any of these lists (compared whole, never as a
     * part). Replaces the lists set before, so pass them all in one call:
     * withBlocklist($breached, $appWords). Cancels withoutScreening().
     */
    public function withBlocklist(Blocklist $blocklist, Blocklist ...$more): self
    {
        $all = $more === [] ? $blocklist : new AnyBlocklist($blocklist, ...$more);

        return $this->with(function (self $p) use ($all) {
            $p->blocklist = $all;
            $p->screeningWaived = false;
        });
    }

    /** Drop the blocklist. Without a breach check either, check() throws again. */
    public function withoutBlocklist(): self
    {
        return $this->with(fn (self $p) => $p->blocklist = null);
    }

    /**
     * Ask a breach source (usually HaveIBeenPwned) about each password that
     * passed the quick rules. The outage choice is required: with Allow and
     * no blocklist, passwords go unscreened while the source is down.
     * Cancels withoutScreening().
     */
    public function withBreachCheck(
        BreachChecker $checker,
        OnUnavailable $onUnavailable,
        int $minOccurrences = 1,
    ): self {
        self::assertAtLeastOne('min_occurrences', $minOccurrences);
        $rule = new NotBreached($checker, $onUnavailable, $minOccurrences);

        return $this->with(function (self $p) use ($rule) {
            $p->breachRule = $rule;
            $p->screeningWaived = false;
        });
    }

    /** Drop the breach check. Without a blocklist either, check() throws again. */
    public function withoutBreachCheck(): self
    {
        return $this->with(fn (self $p) => $p->breachRule = null);
    }

    /**
     * Allow checking even when no blocklist and no breach check are set. This
     * does not meet NIST SP 800-63B; meant for tests that focus on other
     * rules, or apps that screen passwords somewhere else. It turns nothing
     * off: a blocklist or breach check set before or after still runs.
     */
    public function withoutScreening(): self
    {
        return $this->with(fn (self $p) => $p->screeningWaived = true);
    }

    /**
     * Make assertReady(), warmUp(), check() and checkQuick() throw
     * InvalidConfiguration while diagnostics() finds anything, warnings
     * included. Off by default: bcrypt is PHP's PASSWORD_DEFAULT, and its
     * 72-byte limit is a warning.
     */
    public function withStrictNist(): self
    {
        return $this->with(fn (self $p) => $p->strictNist = true);
    }

    /** Turn strict NIST mode off again (the default): diagnostics() still reports. */
    public function withoutStrictNist(): self
    {
        return $this->with(fn (self $p) => $p->strictNist = false);
    }

    /**
     * Ceilings for passwords set under older, looser limits, for
     * checkLoginInput() only: input over the current limits but within these
     * is AcceptedOverLimit. A null $maxBytes means no byte ceiling. Only ever
     * raise them: ceilings below the current limits throw when the policy is
     * used. They never change check(), checkQuick() or acceptsLoginInput().
     */
    public function withLegacyLoginLimits(int $maxLength, ?int $maxBytes = null): self
    {
        self::assertAtLeastOne('legacy_login_max_length', $maxLength);

        if ($maxBytes !== null) {
            self::assertAtLeastOne('legacy_login_max_bytes', $maxBytes);
        }

        return $this->with(function (self $p) use ($maxLength, $maxBytes) {
            $p->legacyMaxLength = $maxLength;
            $p->legacyMaxBytes = $maxBytes;
        });
    }

    /** Remove the legacy login ceilings (the default), once no account is over the current limits. */
    public function withoutLegacyLoginLimits(): self
    {
        return $this->with(function (self $p) {
            $p->legacyMaxLength = null;
            $p->legacyMaxBytes = null;
        });
    }

    /** Use the app's own hasher for history checks instead of password_verify(). */
    public function withHashVerifier(HashVerifier $verifier): self
    {
        return $this->with(fn (self $p) => $p->hashVerifier = $verifier);
    }

    /** Add a cheap app-specific rule. It runs with the quick rules, in check() and checkQuick(). */
    public function withRule(Rule $rule): self
    {
        return $this->with(fn (self $p) => $p->quickRules[] = $rule);
    }

    /** Add a costly app-specific rule (database, network). It runs only in check(), after the quick rules pass. */
    public function withSlowRule(Rule $rule): self
    {
        return $this->with(fn (self $p) => $p->slowRules[] = $rule);
    }

    // ------------------------------------------------------------------
    // Checking
    // ------------------------------------------------------------------

    /**
     * Checks one password: every quick rule first, then the slow ones only if
     * all quick rules passed. Returns every violation found.
     *
     * @throws InvalidConfiguration When the policy is not ready (see assertReady())
     */
    public function check(#[SensitiveParameter] string $password, ?UserContext $context = null): Result
    {
        $context ??= new UserContext;
        $quick = $this->checkQuick($password, $context);

        if ($quick->failed()) {
            return $quick;
        }

        // History (a slow hash each), the breach check (a network call), then the app's slow rules.
        $violations = $this->history
            ? self::run([new NotRecentlyUsed($this->hashVerifier, $this->historyLimit, $this->hashedForm)], $password, $context)
            : [];
        $breach = $quick->breachCheck();

        if ($this->breachRule !== null) {
            $breach = $this->breachRule->evaluate($password);
            $violation = $this->breachRule->violationFor($breach);

            if ($violation !== null) {
                $violations[] = $violation;
            }
        }

        return new Result([...$violations, ...self::run($this->slowRules, $password, $context)], $breach);
    }

    /**
     * Runs only the quick rules, for feedback while the user types. Skips
     * history, the breach check and withSlowRule() rules, so passing here is
     * not final: run check() when the form is submitted.
     *
     * @throws InvalidConfiguration When the policy is not ready (see assertReady())
     */
    public function checkQuick(#[SensitiveParameter] string $password, ?UserContext $context = null): Result
    {
        $this->assertReady();
        $context ??= new UserContext;
        $maxLength = new MaxLength($this->maxLength);
        $breach = new BreachCheck(
            $this->breachRule === null ? BreachCheckStatus::NotConfigured : BreachCheckStatus::NotRun
        );

        // Too big to even look at: rejected before any scanning or normalization.
        if ($maxLength->exceedsRawBudget($password)) {
            return new Result([new Violation(MaxLength::CODE, ['max' => $this->maxLength])], $breach);
        }

        // Broken or oversized input is reported alone, before any other rule processes it.
        $gates = [new ValidEncoding, new NoNulCharacter, $maxLength];

        if ($this->maxBytes !== null) {
            $gates[] = new MaxBytes($this->maxBytes);
        }

        foreach ($gates as $gate) {
            $violation = $gate->check($password, $context);

            if ($violation !== null) {
                return new Result([$violation], $breach);
            }
        }

        return new Result(self::run($this->quickRules(), $password, $context), $breach);
    }

    /**
     * Builds the cheap rules: length, blocklist, user words, then the app's own quick rules.
     *
     * @return list<Rule>
     */
    private function quickRules(): array
    {
        $normalizers = $this->leetMap !== null ? [new LeetSpeak($this->leetMap)] : [];

        $rules = [new MinLength($this->minLength)];

        if ($this->blocklist !== null) {
            $rules[] = new NotBlocklisted($this->blocklist, ...$normalizers);
        }

        // Built once per policy: it holds the app-wide words already folded and reordered.
        $rules[] = $this->contextRule ??= new NoContextWords(
            $this->contextMinWordLength,
            $this->contextSubstrings,
            $this->contextWords,
            ...$normalizers,
        );

        if ($this->runRule !== null) {
            $rules[] = $this->runRule;
        }

        return [...$rules, ...$this->quickRules];
    }

    /**
     * The blocklists set, one by one.
     *
     * @return list<Blocklist>
     */
    private function blocklists(): array
    {
        return $this->blocklist === null ? [] : self::leaves($this->blocklist);
    }

    /**
     * A list's own lists, all the way down: AnyBlocklist can hold another.
     *
     * @return list<Blocklist>
     */
    private static function leaves(Blocklist $list): array
    {
        return $list instanceof AnyBlocklist ? array_merge(...array_map(self::leaves(...), $list->lists())) : [$list];
    }

    /**
     * Runs every rule and collects what each one rejected.
     *
     * @param  list<Rule>  $rules
     * @return list<Violation>
     */
    private static function run(array $rules, #[SensitiveParameter] string $password, UserContext $context): array
    {
        $violations = [];

        foreach ($rules as $rule) {
            $violation = $rule->check($password, $context);

            if ($violation !== null) {
                $violations[] = $violation;
            }
        }

        return $violations;
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Copy this policy, change the copy, return it. The original never changes.
     * The copy builds its own context rule, since its settings may differ.
     */
    private function with(callable $change): self
    {
        $copy = clone $this;
        $copy->contextRule = null;
        $change($copy);

        return $copy;
    }

    /**
     * Throws when no password could pass the length limits; checked late so
     * builder order doesn't matter. Every character takes at least one byte,
     * so max_bytes below min_length rejects everything.
     */
    private function assertConsistent(): void
    {
        if ($this->minLength > $this->maxLength) {
            throw new InvalidConfiguration(
                "min_length ({$this->minLength}) cannot be greater than max_length ({$this->maxLength})."
            );
        }

        if ($this->maxBytes !== null && $this->minLength > $this->maxBytes) {
            throw new InvalidConfiguration(
                "min_length ({$this->minLength}) cannot be greater than max_bytes ({$this->maxBytes})."
            );
        }

        if ($this->legacyMaxLength === null) {
            return;
        }

        // Ceilings only ever widen login: below a current limit they would hide it.
        if ($this->legacyMaxLength < $this->maxLength) {
            throw new InvalidConfiguration(
                "legacy_login_max_length ({$this->legacyMaxLength}) cannot be less than max_length ({$this->maxLength})."
            );
        }

        if ($this->legacyMaxBytes !== null && $this->maxBytes === null) {
            throw new InvalidConfiguration(
                "legacy_login_max_bytes ({$this->legacyMaxBytes}) cannot be set when the policy has no byte limit."
            );
        }

        if ($this->legacyMaxBytes !== null && $this->legacyMaxBytes < $this->maxBytes) {
            throw new InvalidConfiguration(
                "legacy_login_max_bytes ({$this->legacyMaxBytes}) cannot be less than max_bytes ({$this->maxBytes})."
            );
        }
    }

    /**
     * Throws on any key not in $allowed, naming it and listing the allowed ones.
     *
     * @param  array<string, mixed>  $config
     * @param  list<string>  $allowed
     */
    private static function rejectUnknownKeys(array $config, array $allowed): void
    {
        $unknown = array_diff(array_keys($config), $allowed);

        if ($unknown !== []) {
            throw new InvalidConfiguration(sprintf(
                'Unknown password policy setting(s): %s. Allowed: %s.',
                implode(', ', $unknown),
                implode(', ', $allowed),
            ));
        }
    }

    /**
     * Accepts an int, or a string of digits such as "15" (surrounding spaces
     * ignored), since env variables arrive as strings. Leading zeros ("015")
     * and numbers too big for PHP throw instead of being guessed at.
     *
     * @param  array<string, mixed>  $config
     */
    private static function intFrom(array $config, string $key): int
    {
        $value = $config[$key];

        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && preg_match('/^\d+$/', trim($value)) === 1) {
            $int = filter_var(trim($value), FILTER_VALIDATE_INT);

            if ($int !== false) {
                return $int;
            }
        }

        $shown = is_string($value) ? "'{$value}'" : get_debug_type($value);

        if (is_string($value) && preg_match('/^[1-9]\d*$/', trim($value)) === 1) {
            throw new InvalidConfiguration("{$key} is too big, {$shown} given.");
        }

        throw new InvalidConfiguration(
            "{$key} must be a whole number written like 15 (no sign, no leading zeros), {$shown} given."
        );
    }

    /**
     * Accepts true or false, or the strings "true", "false", "1" and "0"
     * (surrounding spaces ignored) as env variables arrive. Anything else,
     * such as "yes", throws.
     *
     * @param  array<string, mixed>  $config
     */
    private static function boolFrom(array $config, string $key): bool
    {
        $value = $config[$key];

        if (is_bool($value)) {
            return $value;
        }

        // JSON, YAML and (int) env() casts give 1 and 0.
        if ($value === 1 || $value === 0) {
            return $value === 1;
        }

        $shown = is_string($value) ? "'{$value}'" : get_debug_type($value);

        return match (is_string($value) ? strtolower(trim($value)) : null) {
            'true', '1' => true,
            'false', '0' => false,
            default => throw new InvalidConfiguration(
                "{$key} must be true or false (or 'true', 'false', '1', '0', 1, 0), {$shown} given."
            ),
        };
    }

    /**
     * Accepts a HashedForm, or its value as a string ('nfc', 'typed',
     * 'unknown'; case and surrounding spaces ignored).
     *
     * @param  array<string, mixed>  $config
     */
    private static function hashedFormFrom(array $config): HashedForm
    {
        $value = $config['hashed_form'];

        if ($value instanceof HashedForm) {
            return $value;
        }

        $form = is_string($value) ? HashedForm::tryFrom(strtolower(trim($value))) : null;

        if ($form === null) {
            $shown = is_string($value) ? "'{$value}'" : get_debug_type($value);

            throw new InvalidConfiguration("hashed_form must be 'nfc', 'typed' or 'unknown', {$shown} given.");
        }

        return $form;
    }

    /** Throws when a count or length setting is 0 or negative. */
    private static function assertAtLeastOne(string $setting, int $value): void
    {
        if ($value < 1) {
            throw new InvalidConfiguration("{$setting} must be at least 1, {$value} given.");
        }
    }
}
