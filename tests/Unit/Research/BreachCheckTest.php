<?php

/*
 * Research area E: the breach check (Have I Been Pwned).
 * Covered elsewhere, all in HaveIBeenPwnedTest unless named:
 * E4 ("throws BreachCheckUnavailable on a non-200 answer" — 429 takes the
 * same branch as 503 —, "treats a 200 that is not a range response as
 * unavailable, never as safe", "treats a body shorter than its declared
 * length as unavailable", "treats a huge body as unavailable", "treats lines
 * that are almost right as a broken answer"), E5 ("treats a padding line with
 * a count of 0 as not breached", "reads every well-formed shape" row "the
 * suffix twice", NotBreachedTest "accepts a password seen fewer times than
 * the minimum"), E9 (PasswordPolicyTest "does not call the breach checker when
 * a quick rule fails", "never calls the breach checker, even when the quick
 * rules pass").
 */

use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\BreachCheckers\HaveIBeenPwned;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\Tests\Fakes\FakeHttpClient;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

require_once __DIR__.'/fixtures.php';

const RESEARCH_RANGE = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n011053FD0102E94D6AE2F8B83D76FAF94F6:0";

/** A PSR-18 client that fails the way cURL does on a bad certificate. */
function researchTlsFailingClient(): ClientInterface
{
    return new class implements ClientInterface
    {
        public function sendRequest(RequestInterface $request): ResponseInterface
        {
            throw new class('cURL error 60: SSL certificate problem: unable to get local issuer certificate') extends RuntimeException implements ClientExceptionInterface {};
        }
    };
}

test('the request carries only a 5-character prefix, never the password or its full hash [E1, P001-R18]', function () {
    $client = FakeHttpClient::answering(new Response(200, [], RESEARCH_RANGE));
    $password = researchFixtures()['marker'];
    $sha1 = sha1($password);

    (new HaveIBeenPwned($client, new Psr17Factory))->timesBreached($password);
    $request = $client->requests[0];
    $sent = (string) $request->getUri().' '.json_encode($request->getHeaders()).' '.$request->getBody();

    expect($request->getUri()->getPath())->toMatch('~^/range/[0-9A-F]{5}$~')
        ->and($request->getHeaderLine('Add-Padding'))->toBe('true')
        ->and($sent)->not->toContain(RESEARCH_MARKER)
        ->and(strtolower($sent))->not->toContain(substr($sha1, 5))
        ->and(strtolower($sent))->not->toContain($sha1);
})->group('research');

test('NFD and NFC spellings send the same prefix [E2, P001-R18, TDR-002]', function () {
    $client = FakeHttpClient::answering(new Response(200, [], RESEARCH_RANGE));
    $policy = unscreened()->withBreachCheck(new HaveIBeenPwned($client, new Psr17Factory), OnUnavailable::Reject);
    $fixtures = researchFixtures();

    $policy->check($fixtures['nfd']);
    $policy->check($fixtures['nfc']);

    expect($client->requests)->toHaveCount(2)
        ->and((string) $client->requests[0]->getUri())->toBe((string) $client->requests[1]->getUri());
})->group('research');

test('a TLS failure is never read as "not breached" [E3, P001-R19, Laravel #46353]', function () {
    $hibp = new HaveIBeenPwned(researchTlsFailingClient(), new Psr17Factory);

    expect(unscreened()->withBreachCheck($hibp, OnUnavailable::Allow)->check(GOOD)->passed())->toBeTrue()
        ->and(unscreened()->withBreachCheck($hibp, OnUnavailable::Reject)->check(GOOD)->codes())->toBe(['breach_check_unavailable']);
})->group('research');

test('the Result says what the breach check found [E6, P001-R36, P001-R37, P001-R38]')
    ->todo('P001-R36 to P001-R38 (P0-3): NotConfigured, NotRun (quick-rule failure and checkQuick()), Clear, Breached, Unavailable with Transport, HttpStatus (+503) and InvalidResponse; toArray() and JSON unchanged')
    ->group('research');

test('two checks in a row on one policy give independent breach results [E7, P001-R39, TDR-007]', function () {
    $checker = new class implements BreachChecker
    {
        private array $answers = [5, 0];

        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            return array_shift($this->answers);
        }
    };
    $policy = unscreened()->withBreachCheck($checker, OnUnavailable::Reject);

    $first = $policy->check(GOOD);
    $second = $policy->check(GOOD);

    // Only the violations can be compared until P001-R36 adds the breach outcome.
    expect($first->codes())->toBe(['breached'])
        ->and($first->violations()[0]->params)->toBe(['times' => 5])
        ->and($second->passed())->toBeTrue();
})->group('research');

test('breach-check errors never name the password, its SHA-1 or its prefix [E8, research: diagnostics leak credentials]', function (Closure $client) {
    $password = researchFixtures()['marker'];
    $sha1 = strtoupper(sha1($password));

    try {
        (new HaveIBeenPwned($client(), new Psr17Factory))->timesBreached($password);
        $message = null;
    } catch (BreachCheckUnavailable $e) {
        $message = strtoupper($e->getMessage());
    }

    expect($message)->not->toBeNull()
        ->and($message)->not->toContain(strtoupper(RESEARCH_MARKER))
        ->and($message)->not->toContain($sha1)
        ->and($message)->not->toContain(substr($sha1, 0, 5));
})->with([
    'TLS failure' => [fn () => researchTlsFailingClient()],
    'timeout' => [fn () => FakeHttpClient::failing()],
    'HTTP 429' => [fn () => FakeHttpClient::answering(new Response(429))],
    'HTML page' => [fn () => FakeHttpClient::answering(new Response(200, [], '<html>login</html>'))],
    'empty body' => [fn () => FakeHttpClient::answering(new Response(200, [], ''))],
    'oversized body' => [fn () => FakeHttpClient::answering(new Response(200, [], str_repeat("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n", 30_000)))],
])->group('research');
