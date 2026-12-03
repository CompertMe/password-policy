<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use Stringable;

/**
 * What the app knows about the user whose password is being checked.
 *
 * Everything is optional. A policy is built once for the whole app; this is
 * what changes from one check to the next.
 */
final class UserContext
{
    /**
     * Longest word value kept, in bytes. Names and emails are far shorter; the
     * cap keeps a huge profile field from costing a check seconds and megabytes.
     */
    public const MAX_WORD_BYTES = 1024;

    /** @var list<string|null> */
    public readonly array $words;

    /** @var list<string|null> */
    public readonly array $hashes;

    /**
     * Copies both into plain lists so they can be read more than once.
     * Accepts strings, Stringable objects and nulls; anything else throws.
     *
     * Words that are not valid UTF-8 (a Latin-1 database column, say) are read
     * as Windows-1252, so "Jos\xE9 Hassan" still blocks "hassan". Words longer
     * than MAX_WORD_BYTES are cut there, at a character boundary.
     *
     * @param  iterable<string|Stringable|null>  $words  Name, email, company… as whole values
     * @param  iterable<string|Stringable|null>  $hashes  Current password hash first, then recent ones
     *
     * @throws InvalidConfiguration
     */
    public function __construct(iterable $words = [], iterable $hashes = [])
    {
        $this->words = array_map(self::cleanWord(...), self::toList($words, 'words'));
        $this->hashes = self::toList($hashes, 'hashes');
    }

    /**
     * Turns any iterable (array, generator, collection) into a 0-indexed list of strings and nulls.
     *
     * @param  iterable<mixed>  $values
     * @return list<string|null>
     */
    private static function toList(iterable $values, string $name): array
    {
        $list = [];

        foreach ($values as $value) {
            $list[] = match (true) {
                $value === null, is_string($value) => $value,
                $value instanceof Stringable => (string) $value,
                default => throw new InvalidConfiguration(
                    "UserContext {$name} must be strings or null, ".get_debug_type($value).' given.'
                ),
            };
        }

        return $list;
    }

    /** Makes a word valid UTF-8 (reading broken bytes as Windows-1252) and cuts it to MAX_WORD_BYTES. */
    private static function cleanWord(?string $word): ?string
    {
        if ($word === null) {
            return null;
        }

        if (! mb_check_encoding($word, 'UTF-8')) {
            $word = mb_convert_encoding($word, 'UTF-8', 'Windows-1252');
        }

        return strlen($word) > self::MAX_WORD_BYTES ? mb_strcut($word, 0, self::MAX_WORD_BYTES, 'UTF-8') : $word;
    }
}
