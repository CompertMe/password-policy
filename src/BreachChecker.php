<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;

/**
 * Asks an outside source how many times a password has appeared in known
 * data breaches.
 *
 * The policy passes the password in NFC form (the form apps are told to
 * hash), so an implementation receives "é" as one code point however the
 * user typed it. It should look the value up exactly as given.
 */
interface BreachChecker
{
    /**
     * Asks the source how often this password appeared in breaches.
     *
     * @return int How many times the password was seen; 0 when never
     *
     * @throws BreachCheckUnavailable When the source cannot be reached or answers badly
     */
    public function timesBreached(#[\SensitiveParameter] string $password): int;
}
