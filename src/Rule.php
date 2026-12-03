<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use SensitiveParameter;

/**
 * A single check a password must pass.
 *
 * Every rule answers one question: is this password acceptable for this
 * user? It returns null when it is, or a Violation saying why it is not.
 *
 * Add your own with PasswordPolicy::withRule() (quick, also runs while the
 * user types) or withSlowRule() (database lookups, network calls).
 * Mark the password parameter #[\SensitiveParameter] in your rule too, so it
 * never shows up in a stack trace.
 */
interface Rule
{
    /** Null when the password is fine, or a Violation saying why it is not. */
    public function check(#[SensitiveParameter] string $password, UserContext $context): ?Violation;
}
