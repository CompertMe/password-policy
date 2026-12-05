<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * Turns a password into another spelling of itself, so a rule can also
 * check that spelling — e.g. "p@ssw0rd" read as "password".
 *
 * A normalizer never replaces the original: rules check the password as
 * typed and then each normalized version.
 *
 * @internal Used by PasswordPolicy::withLeetSpeak(); not part of the public API and may change in any release.
 */
interface Normalizer
{
    /** Returns the other spelling; the original password is left as it is. */
    public function normalize(#[\SensitiveParameter] string $password): string;
}
