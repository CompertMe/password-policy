<?php

/*
|--------------------------------------------------------------------------
| Pest configuration
|--------------------------------------------------------------------------
|
| Pest loads this file before any test runs. Helpers shared by several test
| files live here, so each file also runs on its own.
|
*/

use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\UnavailableReason;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;

/** A long passphrase no rule objects to. */
const GOOD = 'correct horse battery staple';

/**
 * A real bcrypt hash at cost 4, the lowest bcrypt allows: the same format an
 * app stores, but fast enough to make many of them in tests.
 */
function testHash(string $password): string
{
    return password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]);
}

/** recommended() without a blocklist, for tests that focus on other rules (the README's test idiom). */
function unscreened(): PasswordPolicy
{
    return PasswordPolicy::recommended()->withoutScreening();
}

/** A breach checker that remembers how often it was asked. */
function spyBreachChecker(int $times = 0, bool $down = false): BreachChecker
{
    return new class($times, $down) implements BreachChecker
    {
        public int $calls = 0;

        public function __construct(private readonly int $times, private readonly bool $down) {}

        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            $this->calls++;

            if ($this->down) {
                throw new BreachCheckUnavailable('down', UnavailableReason::Transport);
            }

            return $this->times;
        }
    };
}

/** A rule that remembers how often it ran and can fail with a code. */
function spyRule(?string $code = null): Rule
{
    return new class($code) implements Rule
    {
        public int $calls = 0;

        public ?UserContext $context = null;

        public function __construct(private readonly ?string $code) {}

        public function check(#[SensitiveParameter] string $password, UserContext $context): ?Violation
        {
            $this->calls++;
            $this->context = $context;

            return $this->code === null ? null : new Violation($this->code);
        }
    };
}
