<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/** How far a Diagnostic takes the policy from NIST SP 800-63B. */
enum Severity: string
{
    /** Allowed, but some users get less than NIST asks for. */
    case Warning = 'warning';

    /** Every user gets less than NIST asks for. */
    case Error = 'error';
}
