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
 * The password must be at most $max characters long.
 *
 * This is not about strength: it stops someone sending a megabyte "password"
 * to make the server hash and scan it. NIST SP 800-63B rev 4 asks for at
 * least 64 characters to be allowed, so keep $max at 64 or more.
 *
 * Characters are counted after NFC, like MinLength, so "é" typed as one or
 * two code points counts the same. A raw byte budget is checked first, so a
 * huge input is rejected before it is normalized.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class MaxLength implements Rule
{
    public const CODE = 'too_long';

    /**
     * Bytes allowed per character before normalization. NFC can shrink input
     * a lot (a decomposed Hangul syllable is 9 bytes, 1 character after NFC),
     * so the budget is generous; it only exists to bound the work.
     */
    public const RAW_BYTES_PER_CHARACTER = 16;

    /** Throws when $max is below 1. */
    public function __construct(
        private readonly int $max = 128,
    ) {
        if ($max < 1) {
            throw new InvalidConfiguration("Maximum length must be at least 1, {$max} given.");
        }
    }

    /** Rejects with 'too_long' and the max: first on raw bytes (cheap), then on NFC characters. */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        if (strlen($password) > $this->max * self::RAW_BYTES_PER_CHARACTER || Text::length($password) > $this->max) {
            return new Violation(self::CODE, ['max' => $this->max]);
        }

        return null;
    }

    /** True when the input is too big to even look at; the policy checks this before anything else. */
    public function exceedsRawBudget(#[SensitiveParameter] string $password): bool
    {
        return strlen($password) > $this->max * self::RAW_BYTES_PER_CHARACTER;
    }
}
