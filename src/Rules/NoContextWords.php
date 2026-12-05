<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Normalizer;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Text;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Variants;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must not be built from what the app knows: the user's name,
 * email and company (UserContext::$words), and words that apply to every
 * user, such as the service's name ($appWords).
 *
 * Each value is split into words on anything that is not a letter or a
 * digit, and words shorter than $minWordLength are dropped, so "com" or "a"
 * never count. "Mona Hassan" and "mona@example.com" give "mona", "hassan"
 * and "example".
 *
 * Two modes:
 *
 * - Whole password (default, as NIST SP 800-63B rev 4 asks): rejected when
 *   the entire password, ignoring case, spaces and punctuation, equals one
 *   value, one word, or the part of an email before the @. "Mona Hassan",
 *   "mona.hassan", "h4ssan" and, for mona.k.hassan@example.com,
 *   "mona.k.hassan" are rejected; "mona walks along the river" is not.
 * - Substrings (opt-in, stricter than NIST): everything the default rejects,
 *   plus any password that contains a word anywhere. Also rejects "mona2026xyz", but may reject
 *   good passphrases: an email at example.com blocks every password with
 *   "example" in it.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class NoContextWords implements Rule
{
    public const CODE = 'context_word';

    private readonly Variants $variants;

    /** @var array<string, true> Keys of the app-wide values, built once */
    private readonly array $appValues;

    /** @var array<string, true> The app-wide words, built once */
    private readonly array $appWordSet;

    /**
     * Throws when $minWordLength is below 1. App-wide words are folded and
     * reordered here, once, not on every check.
     *
     * @param  iterable<string|\Stringable|null>  $appWords  Words checked for every user: the service's name, product names…
     */
    public function __construct(
        private readonly int $minWordLength = 4,
        private readonly bool $substrings = false,
        iterable $appWords = [],
        Normalizer ...$normalizers,
    ) {
        if ($minWordLength < 1) {
            throw new InvalidConfiguration("Minimum word length must be at least 1, {$minWordLength} given.");
        }

        $words = (new UserContext(words: $appWords))->words;
        $this->appValues = self::valuesFrom($words);
        $this->appWordSet = $this->wordsFrom($words);
        $this->variants = new Variants(...$normalizers);
    }

    /**
     * Compares every form of the password (folded, leet…) with the app's and
     * the user's values and words. The whole-password match runs in both
     * modes, so substring mode is always at least as strict as the default.
     */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        $values = $this->appValues + self::valuesFrom($context->words);

        if ($values === []) {
            return null;
        }

        $words = $this->appWordSet + $this->wordsFrom($context->words);

        // Also read leet once punctuation is removed: in "3lsh3rif!" the "!" is
        // punctuation, not a leet "i". Removed from the ends only ("h4$$an!!",
        // whose "$" are letters) and from everywhere ("M0n4+H4ss4n"); all
        // readings are compared.
        $edgesTrimmed = (string) preg_replace('/^[\s\p{Z}\p{P}\p{S}]+|[\s\p{Z}\p{P}\p{S}]+$/u', '', Text::fold($password));
        $forms = array_unique([
            ...$this->variants->of($password),
            ...$this->variants->of($edgesTrimmed),
            ...$this->variants->of(self::key($password)),
        ]);

        foreach ($forms as $variant) {
            $key = self::key($variant);

            $matches = isset($values[$key])
                || isset($words[$key])
                || ($this->substrings && self::containsAny($variant, $words));

            if ($matches) {
                return new Violation(self::CODE);
            }
        }

        return null;
    }

    /**
     * Splits each value into lower-cased words, keeping only long enough ones.
     *
     * @param  list<string|null>  $values
     * @return array<string, true>
     */
    private function wordsFrom(array $values): array
    {
        $words = [];

        foreach ($values as $value) {
            // Marks belong to their word: Indic vowel signs, Thai tones (fold() keeps them).
            foreach (preg_split('/[^\p{L}\p{N}\p{M}]+/u', Text::fold((string) $value), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $word) {
                if (mb_strlen($word, 'UTF-8') >= $this->minWordLength) {
                    $words[(string) $word] = true;
                }
            }
        }

        return $words;
    }

    /**
     * Each whole value as a key, e.g. "Mona Hassan" becomes "monahassan".
     * An email (a value with an @ and no spaces, fullwidth ＠ included) also
     * gives its part before the last @ ("mona.k.hassan@example.com" gives
     * "monakhassan"), since that is the user's username in all but name.
     * A value of two to four words also gives its words in any order and any
     * two of them, so "Mona Hassan Ali" gives "hassanmona" and "monaali" too.
     * Kept whatever the length of its words; values left empty once spaces,
     * punctuation and keyboard symbols are removed are skipped.
     *
     * @param  list<string|null>  $values
     * @return array<string, true>
     */
    private static function valuesFrom(array $values): array
    {
        $keys = [];

        foreach ($values as $value) {
            $value = Text::trim(Text::fold((string) $value));
            $at = strrpos($value, '@');
            $isEmail = $at !== false && $at > 0 && preg_match('/[\s\p{Z}]/u', $value) !== 1;
            $candidates = $isEmail ? [$value, substr($value, 0, $at)] : [$value];

            foreach ($candidates as $candidate) {
                foreach (self::orderings($candidate) as $key) {
                    if ($key !== '') {
                        $keys[$key] = true;
                    }
                }
            }
        }

        return $keys;
    }

    /**
     * The value's key, plus, for two to four words, the keys of every order of
     * all its words and of every ordered pair. At most 1 + 24 + 12 keys a value.
     *
     * @return list<string>
     */
    private static function orderings(#[SensitiveParameter] string $value): array
    {
        $keys = [self::key($value)];
        $parts = preg_split('/[^\p{L}\p{N}\p{M}]+/u', Text::fold($value), -1, PREG_SPLIT_NO_EMPTY) ?: [];

        if (count($parts) < 2 || count($parts) > 4) {
            return $keys;
        }

        foreach (self::permutations($parts) as $order) {
            $keys[] = implode('', $order);
        }

        foreach ($parts as $i => $first) {
            foreach ($parts as $j => $second) {
                if ($i !== $j) {
                    $keys[] = $first.$second;
                }
            }
        }

        return $keys;
    }

    /**
     * Every order of the given words.
     *
     * @param  list<string>  $items
     * @return list<list<string>>
     */
    private static function permutations(array $items): array
    {
        if (count($items) <= 1) {
            return [$items];
        }

        $all = [];

        foreach ($items as $i => $item) {
            $rest = $items;
            unset($rest[$i]);

            foreach (self::permutations(array_values($rest)) as $order) {
                $all[] = [$item, ...$order];
            }
        }

        return $all;
    }

    /**
     * The folded text without spaces, punctuation and keyboard symbols
     * (+ = $ ^ …), so "mona.hassan" and "Mona Hassan!" compare equal. Other
     * symbols, such as emoji, are kept: they are a visible part of the password.
     */
    private static function key(#[SensitiveParameter] string $text): string
    {
        return (string) preg_replace('/[\s\p{Z}\p{P}\p{Sm}\p{Sc}\p{Sk}\p{Cc}]+/u', '', Text::fold($text));
    }

    /**
     * True when any word appears anywhere in the text.
     *
     * @param  array<string, true>  $words
     */
    private static function containsAny(#[SensitiveParameter] string $text, array $words): bool
    {
        foreach ($words as $word => $_) {
            if (str_contains($text, (string) $word)) {
                return true;
            }
        }

        return false;
    }
}
