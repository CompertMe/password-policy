<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * A list of passwords that must never be accepted: breached, common or
 * otherwise easy to guess.
 *
 * Implementations decide where the list lives (memory, a file, a database)
 * but must answer the same way: is this exact value on the list?
 *
 * The policy calls contains() with candidates that are already folded (the
 * password, and its leet reading when leet speak is on), each distinct form
 * once. Store your entries folded the same way and compare them exactly,
 * e.g. when importing into a database:
 *
 *     $entry = PasswordPolicy::blocklistForm($line);
 */
interface Blocklist
{
    /** True when this folded value is on the list. */
    public function contains(#[\SensitiveParameter] string $password): bool;
}
