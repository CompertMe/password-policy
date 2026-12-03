<?php

/*
 * Research area H: secret hygiene.
 */

use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\BreachCheckers\HaveIBeenPwned;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Tests\Fakes\FakeHttpClient;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;

require_once __DIR__.'/fixtures.php';

test('every secret-carrying parameter in src/ is marked #[SensitiveParameter] [H1, README, TDR conventions]', function () {
    $src = realpath(__DIR__.'/../../../src');
    $missing = [];
    $seen = 0;

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, FilesystemIterator::SKIP_DOTS)) as $file) {
        $class = 'CompertMe\\PasswordPolicy\\'.str_replace('/', '\\', substr($file->getPathname(), strlen($src) + 1, -4));
        $reflection = new ReflectionClass($class);

        foreach ($reflection->getMethods() as $method) {
            foreach ($method->getParameters() as $parameter) {
                if (in_array($parameter->getName(), ['password', 'entry', 'text'], true)) {
                    $seen++;

                    if ($parameter->getAttributes(SensitiveParameter::class) === []) {
                        $missing[] = "{$class}::{$method->getName()}(\${$parameter->getName()})";
                    }
                }
            }
        }
    }

    expect($seen)->toBeGreaterThan(20)
        ->and($missing)->toBe([]);
})->group('research');

test('a rule that throws inside check() leaves no password in the trace [H2, Sentry CVE-2024-32474, GitLab #342445]', function () {
    $previous = ini_set('zend.exception_ignore_args', '0');
    $throwing = new class implements Rule
    {
        public function check(#[SensitiveParameter] string $password, UserContext $context): ?Violation
        {
            throw new RuntimeException('rule broke');
        }
    };

    try {
        unscreened()->withRule($throwing)->check(researchFixtures()['marker']);
        $caught = null;
    } catch (RuntimeException $e) {
        $caught = $e;
    } finally {
        ini_set('zend.exception_ignore_args', (string) $previous);
    }

    $checkFrame = array_values(array_filter($caught->getTrace(), fn (array $frame) => ($frame['class'] ?? null) === PasswordPolicy::class && $frame['function'] === 'check'))[0];

    expect($checkFrame['args'][0])->toBeInstanceOf(SensitiveParameterValue::class)
        ->and($caught->getTraceAsString())->not->toContain(RESEARCH_MARKER)
        ->and(print_r($caught->getTrace(), true))->not->toContain(RESEARCH_MARKER);
})->group('research');

test('the marker never appears in results, params or the package\'s exception messages [H3, research: diagnostics leak credentials]', function () {
    $marker = researchFixtures()['marker'];
    $context = new UserContext(words: [$marker], hashes: [testHash($marker)]);
    $results = [
        researchFullPolicy()->check($marker, $context),
        researchFullPolicy()->check($marker.str_repeat('x', 80)),
        PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist([$marker]))->check($marker, $context),
        unscreened()->withBreachCheck(spyBreachChecker(times: 7), OnUnavailable::Reject)->check($marker),
    ];

    foreach ($results as $result) {
        expect(json_encode($result))->not->toContain(RESEARCH_MARKER)
            ->and(var_export(array_map(fn ($v) => $v->params, $result->violations()), true))->not->toContain(RESEARCH_MARKER);
    }

    $messages = [];
    $collect = function (Closure $call) use (&$messages) {
        try {
            $call();
        } catch (Throwable $e) {
            for ($current = $e; $current !== null; $current = $current->getPrevious()) {
                $messages[] = $current->getMessage();
            }
        }
    };

    // Invalid configuration: no screening, strict NIST, min above max.
    $collect(fn () => PasswordPolicy::recommended()->check($marker));
    $collect(fn () => unscreened()->withHashAlgorithm('bcrypt')->withStrictNist()->check($marker));
    $collect(fn () => unscreened()->withMinLength(200)->check($marker));
    // Breach-check failures.
    $collect(fn () => (new HaveIBeenPwned(FakeHttpClient::failing(), new Psr17Factory))->timesBreached($marker));
    $collect(fn () => (new HaveIBeenPwned(FakeHttpClient::answering(new Response(503)), new Psr17Factory))->timesBreached($marker));
    $collect(fn () => (new HaveIBeenPwned(FakeHttpClient::answering(new Response(200, [], '<html>')), new Psr17Factory))->timesBreached($marker));
    // Blocklist errors: a file deleted before first use, and one with no entries.
    $path = tempnam(sys_get_temp_dir(), 'research');
    file_put_contents($path, "x\n");
    $list = new FileBlocklist($path);
    unlink($path);
    $collect(fn () => PasswordPolicy::recommended()->withBlocklist($list)->check($marker));
    file_put_contents($path, "\n\n");
    $collect(fn () => PasswordPolicy::recommended()->withBlocklist(new FileBlocklist($path))->check($marker));
    unlink($path);

    // 8 calls; the transport failure and the empty file each wrap one more exception.
    expect($messages)->toHaveCount(10)
        ->and(implode("\n", $messages))->not->toContain(RESEARCH_MARKER);
})->group('research');
