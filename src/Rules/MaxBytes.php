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
 * The password must fit in $max bytes.
 *
 * For apps hashing with bcrypt, which silently ignores everything after the
 * first 72 bytes: two passwords that share their first 72 bytes would
 * unlock each other, and NIST asks verifiers to check the entire password.
 * Bytes are not characters: an Arabic letter takes 2, an emoji 4, so 72
 * bytes can be as few as 18 characters.
 *
 * Both the password as typed and its NFC form must fit, since the package
 * can't know which one the app hashes. That can reject a rare password whose
 * NFC form would fit (36 "é" typed decomposed are 108 bytes, 72 after NFC).
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class MaxBytes implements Rule
{
    public const CODE = 'too_many_bytes';

    public const BCRYPT = 72;

    /** Throws when $max is below 1. */
    public function __construct(
        private readonly int $max = self::BCRYPT,
    ) {
        if ($max < 1) {
            throw new InvalidConfiguration("Maximum bytes must be at least 1, {$max} given.");
        }
    }

    /** Rejects with 'too_many_bytes' and the max when the typed or the NFC form is too big. */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        $bytes = max(strlen($password), strlen(Text::nfc($password)));

        return $bytes <= $this->max ? null : new Violation(self::CODE, ['max' => $this->max]);
    }
}
