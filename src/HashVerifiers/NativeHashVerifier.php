<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\HashVerifiers;

use CompertMe\PasswordPolicy\HashVerifier;

/**
 * Uses PHP's own password_verify(), which understands every hash made by
 * password_hash() — bcrypt and Argon2 — including Laravel's default hashes.
 */
final class NativeHashVerifier implements HashVerifier
{
    /** Delegates to password_verify(), which reads the algorithm from the hash itself. */
    public function verify(#[\SensitiveParameter] string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }
}
