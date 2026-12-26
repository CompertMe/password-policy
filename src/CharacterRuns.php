<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use SensitiveParameter;

/**
 * Finds runs of characters: one character repeated ("aaaa", any script), or
 * printable ASCII rising or falling by one ("abcd", "4321"), where 0 also
 * follows 9 ("7890", "2109").
 *
 * The text is also read with ASCII letters upper-cased, since folding
 * lower-cases them: "XYZ[" folds to "xyz[", which is a run only as "XYZ[".
 *
 * @internal Shared by PatternBlocklist and NoCharacterRuns; may change in any release.
 */
final class CharacterRuns
{
    /** The length of the longest run in $text; 0 for an empty text. */
    public static function longest(#[SensitiveParameter] string $text): int
    {
        return max(self::scan($text)[0], self::scan(strtoupper($text))[0]);
    }

    /** True when the whole of $text is one run, such as "aaaa" or "abcd". */
    public static function isWhole(#[SensitiveParameter] string $text): bool
    {
        foreach ([$text, strtoupper($text)] as $form) {
            [$longest, $length] = self::scan($form);

            if ($length > 0 && $longest === $length) {
                return true;
            }
        }

        return false;
    }

    /**
     * The longest run and the number of characters.
     *
     * @return array{int, int}
     */
    private static function scan(#[SensitiveParameter] string $text): array
    {
        // Broken input never reaches the rules (it is reported alone); read it byte by byte all the same.
        $codes = mb_check_encoding($text, 'UTF-8')
            ? array_map(fn (string $c) => mb_ord($c, 'UTF-8'), mb_str_split($text, 1, 'UTF-8'))
            : array_map(ord(...), str_split($text));

        $longest = $run = 0;
        $step = $previous = null;

        foreach ($codes as $code) {
            $delta = match ([$previous, $code]) {
                [0x39, 0x30] => 1,  // "9" then "0": the digits start again
                [0x30, 0x39] => -1,
                default => $previous === null ? null : $code - $previous,
            };
            $sequential = ($delta === 1 || $delta === -1) && self::printable($code) && self::printable($previous);

            if ($delta === 0 || $sequential) {
                // A run keeps one step all the way: "abcb" is "abc" then "cb".
                $run = $delta === $step ? $run + 1 : 2;
                $step = $delta;
            } else {
                $run = 1;
                $step = null;
            }

            $longest = max($longest, $run);
            $previous = $code;
        }

        return [$longest, count($codes)];
    }

    /** Space to "~": the only range where "the next character" is plain to a user. */
    private static function printable(?int $code): bool
    {
        return $code !== null && $code >= 0x20 && $code <= 0x7E;
    }
}
