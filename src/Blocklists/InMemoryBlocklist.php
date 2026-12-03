<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Blocklists;

use CompertMe\PasswordPolicy\Blocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Text;
use SensitiveParameter;

/**
 * A blocklist held in memory as a hash set.
 *
 * Entries are stored folded (Unicode-normalized, lower-cased) as array keys,
 * so each lookup is a single isset(): just as fast with 100,000 entries as
 * with 10.
 */
final class InMemoryBlocklist implements Blocklist
{
    /** @internal The message thrown for an empty list, so FileBlocklist can name its file instead. */
    public const EMPTY_MESSAGE = 'A blocklist needs at least one entry; this one is empty.';

    /** @var array<string, true> */
    private array $entries = [];

    /**
     * Loads the entries once, folded, skipping blank ones. Entries that are
     * not valid UTF-8 are read as Windows-1252 (Latin-1), as older lists are.
     * An empty list throws: it would screen nothing while looking like a screen.
     *
     * @param  iterable<string>  $entries
     *
     * @throws InvalidConfiguration When no entry is left
     */
    public function __construct(iterable $entries)
    {
        foreach ($entries as $entry) {
            // Many public lists mix in Latin-1 lines ("caf\xE9"); read them as Windows-1252.
            if (! mb_check_encoding($entry, 'UTF-8')) {
                $entry = mb_convert_encoding($entry, 'UTF-8', 'Windows-1252');
            }

            $key = Text::fold($entry);

            if ($key !== '') {
                $this->entries[$key] = true;
            }
        }

        if ($this->entries === []) {
            throw new InvalidConfiguration(self::EMPTY_MESSAGE);
        }
    }

    /** One isset() lookup on the folded password. */
    public function contains(#[SensitiveParameter] string $password): bool
    {
        return isset($this->entries[Text::fold($password)]);
    }

    /** How many unique entries were loaded (duplicates and blanks don't count). */
    public function count(): int
    {
        return count($this->entries);
    }
}
