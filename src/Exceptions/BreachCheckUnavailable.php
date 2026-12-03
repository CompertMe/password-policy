<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Exceptions;

use CompertMe\PasswordPolicy\UnavailableReason;
use RuntimeException;
use Throwable;

/**
 * The breach source could not give an answer: network error, timeout, or an
 * unexpected response. The password's status is unknown, not "safe".
 *
 * Log $reason and $httpStatus. Don't log the previous exception's message as
 * it is: HTTP clients often put the request URL in it, and that URL holds the
 * first 5 characters of the password's SHA-1 hash.
 */
final class BreachCheckUnavailable extends RuntimeException
{
    /** $httpStatus is set when $reason is HttpStatus. */
    public function __construct(
        string $message,
        public readonly UnavailableReason $reason,
        public readonly ?int $httpStatus = null,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, previous: $previous);
    }
}
