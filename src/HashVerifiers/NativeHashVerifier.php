<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\HashVerifiers;

use CompertMe\PasswordPolicy\HashVerifier;

/**
 * Uses PHP's own password_verify(), which understands every hash made by
 * password_hash() — bcrypt and Argon2 — including Laravel's default hashes.
 *
 * Any other hash never matches. password_verify() would also accept old
 * crypt() formats such as DES, which read only the first 8 characters, so
 * "abcdefgh-anything-else" would match the hash of "abcdefgh".
 */
final class NativeHashVerifier implements HashVerifier
{
    /**
     * Delegates to password_verify() for bcrypt and Argon2 hashes, including
     * the $2a$ and $2b$ bcrypt hashes Node libraries make; false for any other.
     */
    public function verify(#[\SensitiveParameter] string $password, string $hash): bool
    {
        // password_get_info() knows only $2y$ among the bcrypt prefixes.
        $known = password_get_info($hash)['algo'] !== null || preg_match('/^\$2[ab]\$\d{2}\$/', $hash) === 1;

        return $known && password_verify($password, $hash);
    }
}
