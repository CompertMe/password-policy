<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * One problem in a policy's own settings, found by PasswordPolicy::diagnostics().
 *
 * The code is stable and machine-readable (e.g. "max_length_below_nist"); the
 * message is an English sentence for logs and console output. Params carry
 * the numbers behind it (e.g. ['max_length' => 32]).
 */
final class Diagnostic
{
    public const BYTE_LIMIT_BELOW_NIST_MAXIMUM = 'byte_limit_below_nist_maximum';

    public const MAX_LENGTH_BELOW_NIST = 'max_length_below_nist';

    /**
     * A plain value object.
     *
     * @param  array<string, int|string>  $params
     */
    public function __construct(
        public readonly string $code,
        public readonly Severity $severity,
        public readonly string $message,
        public readonly array $params = [],
    ) {}
}
