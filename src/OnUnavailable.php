<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * What a rule does when the outside service it depends on can't answer.
 *
 * There is no default: the app must choose. Backed by a string so it can
 * come from config: OnUnavailable::from('reject'). from() throws PHP's
 * ValueError for any other string.
 */
enum OnUnavailable: string
{
    /** Let the password through; the other rules still apply. With no local blocklist, the password is then not screened at all. */
    case Allow = 'allow';

    /** Reject the password and ask the user to try again later. */
    case Reject = 'reject';
}
