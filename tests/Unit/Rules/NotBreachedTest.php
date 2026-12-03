<?php

use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\Rules\NotBreached;
use CompertMe\PasswordPolicy\UnavailableReason;

function breachCheckerReturning(int $times): BreachChecker
{
    return new class($times) implements BreachChecker
    {
        public array $received = [];

        public function __construct(private readonly int $times) {}

        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            $this->received[] = $password;

            return $this->times;
        }
    };
}

function breachCheckerThatIsDown(): BreachChecker
{
    return new class implements BreachChecker
    {
        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            throw new BreachCheckUnavailable('down', UnavailableReason::Transport);
        }
    };
}

it('rejects a breached password and says how many times it was seen', function () {
    expect((new NotBreached(breachCheckerReturning(42), OnUnavailable::Reject))->check('anything'))
        ->code->toBe(NotBreached::CODE)
        ->params->toBe(['times' => 42]);
});

it('accepts a password that was never seen', function () {
    expect((new NotBreached(breachCheckerReturning(0), OnUnavailable::Reject))->check('anything'))->toBeNull();
});

it('accepts a password seen fewer times than the minimum', function () {
    expect((new NotBreached(breachCheckerReturning(2), OnUnavailable::Reject, 3))->check('anything'))->toBeNull()
        ->and((new NotBreached(breachCheckerReturning(3), OnUnavailable::Reject, 3))->check('anything'))->not->toBeNull();
});

it('lets the password through when the checker is down and the app chose Allow', function () {
    expect((new NotBreached(breachCheckerThatIsDown(), OnUnavailable::Allow))->check('anything'))->toBeNull();
});

it('rejects with its own code when the checker is down and the app chose Reject', function () {
    expect((new NotBreached(breachCheckerThatIsDown(), OnUnavailable::Reject))->check('anything'))
        ->code->toBe(NotBreached::CODE_UNAVAILABLE);
});

it('gives the checker the NFC form, once, and leaves fullwidth letters as they are', function () {
    $checker = breachCheckerReturning(0);
    $rule = new NotBreached($checker, OnUnavailable::Reject);

    $rule->check("rene\u{0301} likes tea");
    $rule->check('ｐａｓｓｗｏｒｄ');

    expect($checker->received)->toBe(["ren\u{00E9} likes tea", 'ｐａｓｓｗｏｒｄ']);
});

it('refuses a minimum below 1', function () {
    new NotBreached(breachCheckerReturning(0), OnUnavailable::Reject, 0);
})->throws(InvalidConfiguration::class);
