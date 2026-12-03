<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * Checks a plain password against a stored hash.
 *
 * The package never hashes or stores passwords itself; the app already has a
 * hasher (Laravel's Hash, Symfony's PasswordHasher, password_hash()), and
 * this is how the history rule asks it "is this the same password?".
 */
interface HashVerifier
{
    /** True when the plain password is the one this hash was made from. */
    public function verify(#[\SensitiveParameter] string $password, string $hash): bool;
}
