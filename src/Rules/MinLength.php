<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Text;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must be at least $min characters long.
 *
 * Length is counted in characters, not bytes: "كلمة" is 4 characters even
 * though it takes 8 bytes. NIST SP 800-63B rev 4 asks for 15 characters when
 * the password is the only factor, and 8 when it is used with MFA.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class MinLength implements Rule
{
    public const CODE = 'too_short';

    /** Throws when $min is below 1. */
    public function __construct(
        private readonly int $min = 15,
    ) {
        if ($min < 1) {
            throw new InvalidConfiguration("Minimum length must be at least 1, {$min} given.");
        }
    }

    /**
     * Counts characters after NFC, leaving out invisible characters and the
     * spaces at either end, so padding never makes a password long enough.
     * Rejects with 'too_short' and the min.
     */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        if (Text::visibleLength($password) >= $this->min) {
            return null;
        }

        return new Violation(self::CODE, ['min' => $this->min]);
    }
}
