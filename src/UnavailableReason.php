<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/** Why a breach source could not answer. Carried by BreachCheckUnavailable and BreachCheck. */
enum UnavailableReason: string
{
    /** The request failed: DNS, TLS, a timeout, a refused connection. */
    case Transport = 'transport';

    /** The source answered with an HTTP status other than 200. */
    case HttpStatus = 'http_status';

    /** The answer was empty, malformed, cut short or too large. */
    case InvalidResponse = 'invalid_response';
}
