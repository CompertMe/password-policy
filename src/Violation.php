<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * One reason a password was rejected.
 *
 * The code is stable and machine-readable (e.g. "too_short"), so each app can
 * turn it into its own message and language. Params carry the values the
 * message needs (e.g. ['min' => 15]).
 */
final class Violation
{
    /**
     * A plain value object: the code, and the values the message needs.
     *
     * @param  array<string, int|string>  $params
     */
    public function __construct(
        public readonly string $code,
        public readonly array $params = [],
    ) {}
}
