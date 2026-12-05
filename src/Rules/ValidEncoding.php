<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must be valid UTF-8.
 *
 * Broken bytes can't be counted, compared or normalized reliably, and the
 * same "password" might not be typeable again. The policy runs this right
 * after the raw size check, before every other rule.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class ValidEncoding implements Rule
{
    public const CODE = 'invalid_encoding';

    /** Rejects with 'invalid_encoding' when the bytes are not valid UTF-8. */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        return mb_check_encoding($password, 'UTF-8') ? null : new Violation(self::CODE);
    }
}
