<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Blocklists;

use CompertMe\PasswordPolicy\Blocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use Generator;
use SensitiveParameter;

/**
 * A blocklist read from a text file, one password per line (UTF-8).
 *
 * The file is read on the first lookup, not when the object is built, so
 * registering it in a service container costs nothing on requests that never
 * check a password. It is read once per object, and every entry is kept:
 * dropping short entries is not safe, because Unicode folding can turn a
 * long password into a short entry.
 *
 * A missing file throws instead of silently allowing every password.
 */
final class FileBlocklist implements Blocklist
{
    private ?InMemoryBlocklist $entries = null;

    /**
     * Checks the file exists and is readable now, so a wrong path fails at boot.
     *
     * @throws InvalidConfiguration
     */
    public function __construct(
        private readonly string $path,
    ) {
        if (! is_file($path) || ! is_readable($path)) {
            throw new InvalidConfiguration("Blocklist file not found or not readable: {$path}");
        }

        // The common way a list goes missing in a deploy, caught at boot for free.
        if (filesize($path) === 0) {
            throw new InvalidConfiguration("Blocklist file is empty: {$path}");
        }
    }

    /** Reads the file on the first call, then looks the password up in memory. */
    public function contains(#[SensitiveParameter] string $password): bool
    {
        return $this->entries()->contains($password);
    }

    /** How many unique entries the file holds; reads the file if needed. */
    public function count(): int
    {
        return $this->entries()->count();
    }

    /**
     * Loads the file into an InMemoryBlocklist once and keeps it. A file with
     * only blank lines (or only a byte order mark) throws here, on first use.
     */
    private function entries(): InMemoryBlocklist
    {
        if ($this->entries === null) {
            try {
                $this->entries = new InMemoryBlocklist($this->lines());
            } catch (InvalidConfiguration $e) {
                throw $e->getMessage() === InMemoryBlocklist::EMPTY_MESSAGE
                    ? new InvalidConfiguration("Blocklist file has no entries: {$this->path}", previous: $e)
                    : $e;
            }
        }

        return $this->entries;
    }

    /**
     * Yields each non-empty line, one at a time, so the whole file is never
     * held as one big string.
     *
     * @return Generator<int, string>
     */
    private function lines(): Generator
    {
        // The path may have been replaced (by a directory, say) since construction.
        $handle = is_file($this->path) ? @fopen($this->path, 'rb') : false;

        if ($handle === false) {
            throw new InvalidConfiguration("Blocklist file could not be opened: {$this->path}");
        }

        try {
            $first = true;

            while (($chunk = @fgets($handle)) !== false) {
                if ($first) {
                    if (str_starts_with($chunk, "\xFF\xFE") || str_starts_with($chunk, "\xFE\xFF")) {
                        throw new InvalidConfiguration("Blocklist file is UTF-16; save it as UTF-8: {$this->path}");
                    }

                    // Files saved by some Windows editors start with a byte order mark.
                    $chunk = str_starts_with($chunk, "\u{FEFF}") ? substr($chunk, 3) : $chunk;
                    $first = false;
                }

                // Lines may end in \n, \r\n or a lone \r (old Mac files). Only the
                // line ending is removed: spaces can be part of a password.
                foreach (explode("\r", rtrim($chunk, "\n")) as $line) {
                    // A line of only spaces or NULs is no password anyone could pick.
                    if (trim($line, " \t\0") !== '') {
                        yield $line;
                    }
                }
            }

            // fgets() also returns false on a read error; never keep half a list.
            if (! feof($handle)) {
                throw new InvalidConfiguration("Blocklist file could not be read to the end: {$this->path}");
            }
        } finally {
            fclose($handle);
        }
    }
}
