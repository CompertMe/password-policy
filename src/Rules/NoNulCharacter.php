<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must not contain the NUL character (U+0000).
 *
 * It is valid UTF-8, but nobody types it, and PHP's bcrypt can't handle it:
 * password_hash() throws on it, and password_verify() stops reading there,
 * so "secret\0anything" would unlock an account whose password is "secret".
 * The policy runs this among the input checks, before any other rule: raw
 * size, valid UTF-8, then this, then the character and byte limits.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class NoNulCharacter implements Rule
{
    public const CODE = 'nul_character';

    /** Rejects with 'nul_character' when the password contains a NUL byte. */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        return str_contains($password, "\0") ? new Violation(self::CODE) : null;
    }
}
