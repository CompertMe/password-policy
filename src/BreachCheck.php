<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * The outcome of the breach check for one password, from Result::breachCheck().
 * For the server's logs: it is not part of Result::toArray() or the JSON.
 *
 * $times is set for Clear and Breached; $reason for Unavailable, with
 * $httpStatus when the reason is HttpStatus.
 */
final class BreachCheck
{
    /** A plain value object. */
    public function __construct(
        public readonly BreachCheckStatus $status,
        public readonly ?int $times = null,
        public readonly ?UnavailableReason $reason = null,
        public readonly ?int $httpStatus = null,
    ) {}
}
