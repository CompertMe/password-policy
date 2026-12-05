<?php

/*
 * Research area I: configuration and immutability.
 * Covered elsewhere: I1 (PasswordPolicyTest "accepts numbers and flags written
 * as strings…", "names an unknown key…", "refuses values of the wrong type"
 * row "leading zero"; PolicyEdgeCasesTest "refuses values of the wrong type
 * for every key", "reads hash_algorithm from an array…", "accepts the integers
 * 1 and 0…", "keeps the bcrypt limit when max_bytes is null…"; DiagnosticsTest
 * "reads strict_nist from a config array").
 * The legacy-ceiling half of I2 is in LoginInputTest ("refuses ceilings below
 * the current limits, in any builder order").
 */

use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Diagnostic;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\HashedForm;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

require_once __DIR__.'/fixtures.php';

test('a minimum above the byte limit throws whichever setting comes first [I2, P001-R34]', function (Closure $build) {
    expect(fn () => $build()->check(GOOD))->toThrow(InvalidConfiguration::class, 'cannot be greater than max_bytes');
})->with([
    'minimum first' => [fn () => unscreened()->withMinLength(80)->withHashAlgorithm('bcrypt')],
    'byte limit first' => [fn () => unscreened()->withHashAlgorithm('bcrypt')->withMinLength(80)],
    'array, minimum first' => [fn () => PasswordPolicy::fromArray(['min_length' => 80, 'hash_algorithm' => 'bcrypt'])],
    'array, byte limit first' => [fn () => PasswordPolicy::fromArray(['hash_algorithm' => 'bcrypt', 'min_length' => 80])],
])->group('research');

test('every with…() and without…() returns a new policy and leaves the original unchanged [I3, P001-R26]', function () {
    $arguments = [
        'withMinLength' => fn () => [30],
        'withMaxLength' => fn () => [40],
        'withMaxBytes' => fn () => [20],
        'withoutMaxBytes' => fn () => [],
        'withHashAlgorithm' => fn () => ['argon2id'],
        'withLeetSpeak' => fn () => [['%' => 'y']],
        'withoutLeetSpeak' => fn () => [],
        'withHistory' => fn () => [],
        'withoutHistory' => fn () => [],
        'withHistoryLimit' => fn () => [1],
        'withHashedForm' => fn () => [HashedForm::Typed],
        'withLegacyLoginLimits' => fn () => [200, 400],
        'withoutLegacyLoginLimits' => fn () => [],
        'withContextWords' => fn () => [[GOOD]],
        'withContextMinWordLength' => fn () => [1],
        'withContextSubstrings' => fn () => [],
        'withoutContextSubstrings' => fn () => [],
        'withCharacterRuns' => fn () => [3],
        'withoutCharacterRuns' => fn () => [],
        'withBlocklist' => fn () => [new InMemoryBlocklist([GOOD])],
        'withoutBlocklist' => fn () => [],
        'withBreachCheck' => fn () => [spyBreachChecker(times: 9), OnUnavailable::Reject],
        'withoutBreachCheck' => fn () => [],
        'withoutScreening' => fn () => [],
        'withStrictNist' => fn () => [],
        'withoutStrictNist' => fn () => [],
        'withHashVerifier' => fn () => [new class implements HashVerifier
        {
            public function verify(#[SensitiveParameter] string $password, string $hash): bool
            {
                return true;
            }
        }],
        'withRule' => fn () => [spyRule('app_rule')],
        'withSlowRule' => fn () => [spyRule('app_slow_rule')],
    ];
    $builders = array_values(array_filter(
        array_map(fn (ReflectionMethod $m) => $m->getName(), (new ReflectionClass(PasswordPolicy::class))->getMethods(ReflectionMethod::IS_PUBLIC)),
        fn (string $name) => preg_match('/^with(out)?[A-Z]/', $name) === 1,
    ));
    $original = PasswordPolicy::recommended()
        ->withBlocklist(new InMemoryBlocklist(['blocked phrase here']))
        ->withBreachCheck(spyBreachChecker(), OnUnavailable::Allow)
        ->withHashAlgorithm('bcrypt')
        ->withContextSubstrings();
    $snapshot = fn (PasswordPolicy $p) => [
        $p->minLength(), $p->maxLength(), $p->maxBytes(), $p->maxHistoryVerifications(),
        $p->checkLoginInput(str_repeat('k', 80)),
        array_map(fn (Diagnostic $d) => $d->code, $p->diagnostics()),
        $p->check('blocked phrase here')->codes(),
        $p->check('mona hassan walks by', new UserContext(words: ['Mona']))->codes(),
        $p->check(GOOD, new UserContext(hashes: [testHash(GOOD)]))->codes(),
        $p->check('my %%%% long passphrase')->codes(),
        $p->check(str_repeat('k', 80))->codes(),
    ];
    $expected = $snapshot($original);

    expect($builders)->toEqualCanonicalizing(array_keys($arguments));

    foreach ($arguments as $method => $args) {
        $copy = $original->{$method}(...$args());

        expect($copy)->toBeInstanceOf(PasswordPolicy::class)
            ->and($copy)->not->toBe($original)
            ->and($snapshot($original))->toBe($expected, "{$method}() changed the original");
    }
})->group('research');

test('one policy gives the same results over 1,000 mixed checks as fresh policies [I4, TDR-007]', function () {
    mt_srand(20261203);
    $checker = new class implements BreachChecker
    {
        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            return strlen($password) % 3 === 0 ? 4 : 0;
        }
    };
    $build = fn () => PasswordPolicy::recommendedWithMfa()
        ->withBlocklist(new InMemoryBlocklist(['password', 'sunshine']))
        ->withBreachCheck($checker, OnUnavailable::Reject)
        ->withContextWords(['Acme Rockets']);
    $passwords = [...array_values(researchFixtures()), 'password', 'acme rockets', 'mona hassan', 'globex corp', GOOD, 'p@ssw0rd'];
    $hashes = [testHash(GOOD), testHash('mona hassan'), testHash('acme rockets')];
    $words = [['Mona Hassan'], ['Globex Corp'], ['Acme'], []];
    $shared = $build();

    foreach (range(1, 1000) as $_) {
        $password = $passwords[mt_rand(0, count($passwords) - 1)];
        $context = new UserContext(words: $words[mt_rand(0, 3)], hashes: mt_rand(0, 1) === 1 ? [$hashes[mt_rand(0, 2)]] : []);

        expect($shared->check($password, $context)->toArray())->toEqual($build()->check($password, $context)->toArray());
    }
})->group('research');
