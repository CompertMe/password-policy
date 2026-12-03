<?php

use CompertMe\PasswordPolicy\BreachCheckers\HaveIBeenPwned;
use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\BreachCheckStatus;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Tests\Fakes\FakeHttpClient;
use CompertMe\PasswordPolicy\UnavailableReason;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;

// P001-R36 to P001-R39: the breach outcome in the Result, and why the source couldn't answer.

/** A Have I Been Pwned checker over a fake client. */
function outcomeHibp(FakeHttpClient $client): HaveIBeenPwned
{
    return new HaveIBeenPwned($client, new Psr17Factory);
}

/** A checker that answers each call with the next count in the list. */
function sequenceBreachChecker(int ...$answers): BreachChecker
{
    return new class($answers) implements BreachChecker
    {
        public function __construct(private array $answers) {}

        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            return array_shift($this->answers);
        }
    };
}

function withBreach(BreachChecker $checker, OnUnavailable $onUnavailable = OnUnavailable::Reject, int $minOccurrences = 1): PasswordPolicy
{
    return PasswordPolicy::recommended()->withBreachCheck($checker, $onUnavailable, $minOccurrences);
}

it('with Allow and a failed connection, passes and records a transport outage', function () {
    $result = withBreach(outcomeHibp(FakeHttpClient::failing()), OnUnavailable::Allow)->check(GOOD);

    expect($result->passed())->toBeTrue()
        ->and($result->breachCheck()->status)->toBe(BreachCheckStatus::Unavailable)
        ->and($result->breachCheck()->reason)->toBe(UnavailableReason::Transport)
        ->and($result->breachCheck()->httpStatus)->toBeNull();
});

it('with Reject and HTTP 503, rejects as before and keeps the status', function () {
    $result = withBreach(outcomeHibp(FakeHttpClient::answering(new Response(503))))->check(GOOD);

    expect($result->codes())->toBe(['breach_check_unavailable'])
        ->and($result->breachCheck()->status)->toBe(BreachCheckStatus::Unavailable)
        ->and($result->breachCheck()->reason)->toBe(UnavailableReason::HttpStatus)
        ->and($result->breachCheck()->httpStatus)->toBe(503);
});

it('records a malformed answer as an invalid response', function (string $body) {
    $result = withBreach(outcomeHibp(FakeHttpClient::answering(new Response(200, [], $body))), OnUnavailable::Allow)->check(GOOD);

    expect($result->breachCheck()->status)->toBe(BreachCheckStatus::Unavailable)
        ->and($result->breachCheck()->reason)->toBe(UnavailableReason::InvalidResponse);
})->with([
    'empty' => [''],
    'an HTML page' => ['<html>Sign in to the Wi-Fi</html>'],
    'a NUL in a line' => ["0018A45C4D1DEF81644B54AB7F969B88D65:1\0"],
]);

it('puts the reason on the exception', function (FakeHttpClient $client, UnavailableReason $reason, ?int $status) {
    try {
        outcomeHibp($client)->timesBreached(GOOD);
        $this->fail('No exception thrown');
    } catch (BreachCheckUnavailable $e) {
        expect($e->reason)->toBe($reason)
            ->and($e->httpStatus)->toBe($status);
    }
})->with([
    'transport' => [fn () => FakeHttpClient::failing(), UnavailableReason::Transport, null],
    'HTTP 429' => [fn () => FakeHttpClient::answering(new Response(429)), UnavailableReason::HttpStatus, 429],
    'invalid' => [fn () => FakeHttpClient::answering(new Response(200, [], 'nope')), UnavailableReason::InvalidResponse, null],
    'cut short' => [
        fn () => FakeHttpClient::answering(new Response(200, ['Content-Length' => '500'], '0018A45C4D1DEF81644B54AB7F969B88D65:1')),
        UnavailableReason::InvalidResponse,
        null,
    ],
    'far too large' => [
        fn () => FakeHttpClient::answering(new Response(200, [], str_repeat("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n", 30_000))),
        UnavailableReason::InvalidResponse,
        null,
    ],
]);

it('gives Clear with 0 times for a password never seen', function () {
    $outcome = withBreach(spyBreachChecker(times: 0))->check(GOOD)->breachCheck();

    expect($outcome->status)->toBe(BreachCheckStatus::Clear)
        ->and($outcome->times)->toBe(0)
        ->and($outcome->reason)->toBeNull();
});

it('compares the count with the minimum', function (int $times, BreachCheckStatus $status, array $codes) {
    $result = withBreach(spyBreachChecker(times: $times), minOccurrences: 3)->check(GOOD);

    expect($result->breachCheck()->status)->toBe($status)
        ->and($result->breachCheck()->times)->toBe($times)
        ->and($result->codes())->toBe($codes);
})->with([
    'seen 5 times' => [5, BreachCheckStatus::Breached, ['breached']],
    'seen twice' => [2, BreachCheckStatus::Clear, []],
]);

it('gives NotConfigured without a breach check, in check() and checkQuick()', function () {
    $policy = unscreened();

    expect($policy->check(GOOD)->breachCheck()->status)->toBe(BreachCheckStatus::NotConfigured)
        ->and($policy->check('short')->breachCheck()->status)->toBe(BreachCheckStatus::NotConfigured)
        ->and($policy->checkQuick(GOOD)->breachCheck()->status)->toBe(BreachCheckStatus::NotConfigured);
});

it('gives NotRun when a quick rule fails, and in checkQuick(), without asking the checker', function () {
    $checker = spyBreachChecker(times: 9);
    $policy = withBreach($checker);

    expect($policy->check('short')->breachCheck()->status)->toBe(BreachCheckStatus::NotRun)
        ->and($policy->check(str_repeat('x', 200))->breachCheck()->status)->toBe(BreachCheckStatus::NotRun)
        ->and($policy->checkQuick(GOOD)->breachCheck()->status)->toBe(BreachCheckStatus::NotRun)
        ->and($checker->calls)->toBe(0);
});

it('keeps the outcome out of toArray() and the JSON', function () {
    $passed = withBreach(spyBreachChecker(times: 0))->check(GOOD);
    $breached = withBreach(spyBreachChecker(times: 7))->check(GOOD);

    expect(json_encode($passed))->toBe('{"passed":true,"violations":[]}')
        ->and(json_encode($breached))->toBe('{"passed":false,"violations":[{"code":"breached","params":{"times":7}}]}')
        ->and($passed->toArray())->toHaveKeys(['passed', 'violations'])->toHaveCount(2);
});

it('gives independent outcomes for two checks in a row on one policy', function () {
    $policy = withBreach(sequenceBreachChecker(5, 0));

    $first = $policy->check(GOOD);
    $second = $policy->check(GOOD);

    expect($first->breachCheck()->status)->toBe(BreachCheckStatus::Breached)
        ->and($first->breachCheck()->times)->toBe(5)
        ->and($second->breachCheck()->status)->toBe(BreachCheckStatus::Clear)
        ->and($second->breachCheck()->times)->toBe(0)
        ->and($first->breachCheck()->status)->toBe(BreachCheckStatus::Breached);
});
