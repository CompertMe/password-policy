<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Normalizers;

use CompertMe\PasswordPolicy\Normalizer;

/**
 * Reads common "leet speak" swaps back as letters: "p@ssw0rd" becomes
 * "password", "$un$h1n3" becomes "sunshine".
 *
 * Each character maps to one letter only, so "1" is always read as "i",
 * never as "l". Digits that really are digits get swapped too, which is why
 * rules check the original password as well as this version; a password that
 * mixes both, such as "p@ssword1" against an entry "password1", is read as
 * "passwordi" and missed.
 *
 * The policy hands this the folded (lower-case) password, so map keys must be
 * folded too: PasswordPolicy::withLeetSpeak() does that for you; when you
 * build a LeetSpeak yourself, use lower-case keys.
 *
 * @internal Used by PasswordPolicy::withLeetSpeak(); not part of the public API and may change in any release.
 */
final class LeetSpeak implements Normalizer
{
    public const DEFAULT_MAP = [
        '@' => 'a',
        '4' => 'a',
        '3' => 'e',
        '1' => 'i',
        '!' => 'i',
        '0' => 'o',
        '$' => 's',
        '5' => 's',
        '7' => 't',
        '+' => 't',
    ];

    /**
     * Uses DEFAULT_MAP unless the app passes its own swaps.
     *
     * @param  array<string, string>  $map  Character => the letter it stands for
     */
    public function __construct(
        private readonly array $map = self::DEFAULT_MAP,
    ) {}

    /** Swaps every mapped character for its letter in one pass ("p@ssw0rd" → "password"). */
    public function normalize(#[\SensitiveParameter] string $password): string
    {
        return strtr($password, $this->map);
    }
}
