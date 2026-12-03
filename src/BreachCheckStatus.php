<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/** What the breach check found for one password. See BreachCheck. */
enum BreachCheckStatus: string
{
    /** The policy has no breach check. */
    case NotConfigured = 'not_configured';

    /** A quick rule failed first, or it was a checkQuick() call. */
    case NotRun = 'not_run';

    /** Seen fewer times than the policy's minimum (possibly more than 0). */
    case Clear = 'clear';

    /** Seen at least the policy's minimum number of times. */
    case Breached = 'breached';

    /** The source could not answer; see BreachCheck::$reason. */
    case Unavailable = 'unavailable';
}
