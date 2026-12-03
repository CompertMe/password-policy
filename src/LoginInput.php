<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/** What PasswordPolicy::checkLoginInput() decided about a login form's password field. */
enum LoginInput: string
{
    /** Within the current limits: verify it as usual. */
    case Accepted = 'accepted';

    /** Never verify it: empty, broken UTF-8, a NUL, or over every limit. */
    case Rejected = 'rejected';

    /**
     * Over the current limits but within the legacy ceilings: verify it, and
     * when it verifies, make the user choose a new password.
     */
    case AcceptedOverLimit = 'accepted_over_limit';
}
