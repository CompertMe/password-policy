<?php

use CompertMe\PasswordPolicy\Blocklist;
use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Diagnostic;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Severity;

// P001-R29, P001-R30, P001-R42: settings that fall short of NIST's 64-character floor.

/** A blocklist that counts its lookups. */
function countingBlocklist(): Blocklist
{
    return new class implements Blocklist
    {
        public int $calls = 0;

        public function contains(#[SensitiveParameter] string $password): bool
        {
            $this->calls++;

            return false;
        }
    };
}

/** The diagnostic codes, in order. */
function diagnosticCodes(PasswordPolicy $policy): array
{
    return array_map(fn (Diagnostic $d) => $d->code, $policy->diagnostics());
}

it('warns once about bcrypt, with how many characters of each script fit in 72 bytes', function () {
    $diagnostics = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt')->diagnostics();

    expect($diagnostics)->toHaveCount(1)
        ->and($diagnostics[0]->code)->toBe('byte_limit_below_nist_maximum')
        ->and($diagnostics[0]->severity)->toBe(Severity::Warning)
        ->and($diagnostics[0]->params)->toBe([
            'max_bytes' => 72,
            'latin_characters' => 72,
            'arabic_characters' => 36,
            'emoji_characters' => 18,
        ])
        ->and($diagnostics[0]->message)->toContain('36 Arabic letters')->toContain('18 emoji');
});

it('finds nothing with the recommended settings or with Argon2', function (PasswordPolicy $policy) {
    expect($policy->diagnostics())->toBe([]);
})->with([
    'recommended' => fn () => PasswordPolicy::recommended(),
    'argon2id' => fn () => PasswordPolicy::recommended()->withHashAlgorithm('argon2id'),
    'bcrypt, then the limit removed' => fn () => PasswordPolicy::recommended()->withHashAlgorithm('bcrypt')->withoutMaxBytes(),
]);

it('warns below 256 bytes, the room 64 four-byte characters need, and not from 256 up', function () {
    expect(diagnosticCodes(PasswordPolicy::recommended()->withMaxBytes(255)))->toBe(['byte_limit_below_nist_maximum'])
        ->and(diagnosticCodes(PasswordPolicy::recommended()->withMaxBytes(256)))->toBe([]);
});

it('rounds the characters that fit down', function () {
    $params = PasswordPolicy::recommended()->withMaxBytes(73)->diagnostics()[0]->params;

    expect($params['arabic_characters'])->toBe(36)
        ->and($params['emoji_characters'])->toBe(18);
});

it('caps the characters that fit at the maximum length', function () {
    $diagnostic = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt')->withMaxLength(32)->diagnostics()[0];

    expect($diagnostic->params)->toBe([
        'max_bytes' => 72,
        'latin_characters' => 32,
        'arabic_characters' => 32,
        'emoji_characters' => 18,
    ])
        ->and($diagnostic->message)->toContain('32 ASCII letters fit, but only 32 Arabic letters or 18 emoji');
});

it('tells pre-hashing apps to remove the byte limit', function () {
    $message = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt')->diagnostics()[0]->message;

    expect($message)->toContain('withoutMaxBytes()');
});

it('reports a maximum length under 64 characters as an error', function () {
    $diagnostics = PasswordPolicy::recommended()->withMaxLength(63)->diagnostics();

    expect($diagnostics)->toHaveCount(1)
        ->and($diagnostics[0]->code)->toBe('max_length_below_nist')
        ->and($diagnostics[0]->severity)->toBe(Severity::Error)
        ->and($diagnostics[0]->params)->toBe(['max_length' => 63])
        ->and(diagnosticCodes(PasswordPolicy::recommended()->withMaxLength(64)))->toBe([]);
});

it('reports both problems together', function () {
    $policy = PasswordPolicy::recommended()->withMaxLength(32)->withHashAlgorithm('bcrypt');

    expect(diagnosticCodes($policy))->toBe(['byte_limit_below_nist_maximum', 'max_length_below_nist']);
});

it('never throws, even on a policy that check() would refuse', function () {
    $noScreen = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt');

    expect(diagnosticCodes($noScreen))->toBe(['byte_limit_below_nist_maximum'])
        ->and(fn () => $noScreen->check(GOOD))->toThrow(InvalidConfiguration::class);
});

it('reads no blocklist and calls no breach checker', function () {
    $blocklist = countingBlocklist();
    $breach = spyBreachChecker();

    PasswordPolicy::recommended()
        ->withHashAlgorithm('bcrypt')
        ->withBlocklist($blocklist)
        ->withBreachCheck($breach, OnUnavailable::Reject)
        ->diagnostics();

    expect($blocklist->calls)->toBe(0)
        ->and($breach->calls)->toBe(0);
});

it('never loads a blocklist file', function () {
    // A UTF-16 file throws the moment it is read, so any load would show.
    $path = tempnam(sys_get_temp_dir(), 'blocklist');
    file_put_contents($path, "\xFF\xFEp\0a\0s\0s\0");

    try {
        $diagnostics = PasswordPolicy::recommended()
            ->withHashAlgorithm('bcrypt')
            ->withBlocklist(new FileBlocklist($path))
            ->diagnostics();

        expect($diagnostics)->toHaveCount(1);
    } finally {
        @unlink($path);
    }
});

it('leaves assertReady() as it was when strict mode is off', function () {
    $policy = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt')->withMaxLength(32)->withoutScreening();

    $policy->assertReady();
    expect($policy->check(str_repeat('a', 20))->passed())->toBeTrue();
});

it('makes every entry point throw in strict mode, naming each diagnostic', function (Closure $call) {
    $policy = PasswordPolicy::recommended()
        ->withBlocklist(new InMemoryBlocklist(['password']))
        ->withHashAlgorithm('bcrypt')
        ->withMaxLength(32)
        ->withStrictNist();

    expect(fn () => $call($policy))->toThrow(InvalidConfiguration::class, 'byte_limit_below_nist_maximum')
        ->and(fn () => $call($policy))->toThrow(InvalidConfiguration::class, 'max_length_below_nist');
})->with([
    'assertReady' => [fn (PasswordPolicy $p) => $p->assertReady()],
    'warmUp' => [fn (PasswordPolicy $p) => $p->warmUp()],
    'check' => [fn (PasswordPolicy $p) => $p->check(GOOD)],
    'checkQuick' => [fn (PasswordPolicy $p) => $p->checkQuick(GOOD)],
]);

it('treats a warning as enough to fail in strict mode', function () {
    $policy = unscreened()->withHashAlgorithm(PASSWORD_BCRYPT)->withStrictNist();

    expect(fn () => $policy->assertReady())->toThrow(InvalidConfiguration::class, 'byte_limit_below_nist_maximum');
});

it('treats an error alone as enough to fail in strict mode', function () {
    $policy = unscreened()->withHashAlgorithm('argon2id')->withMaxLength(63)->withStrictNist();

    expect(diagnosticCodes($policy))->toBe(['max_length_below_nist'])
        ->and(fn () => $policy->assertReady())->toThrow(InvalidConfiguration::class, 'max_length_below_nist');
});

it('passes in strict mode when nothing falls short', function () {
    $policy = unscreened()->withHashAlgorithm('argon2id')->withStrictNist();

    $policy->assertReady();
    expect($policy->check(GOOD)->passed())->toBeTrue();
});

it('reports the screening problem first in strict mode, followed by the diagnostics', function () {
    $policy = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt')->withMaxLength(32)->withStrictNist();

    expect(fn () => $policy->assertReady())
        ->toThrow(fn (InvalidConfiguration $e) => expect($e->getMessage())
            ->toStartWith('The password policy has no blocklist and no breach check')
            ->toContain('[byte_limit_below_nist_maximum]')
            ->toContain('[max_length_below_nist]'));
});

it('keeps the screening error unchanged when strict mode is off', function () {
    $policy = PasswordPolicy::recommended()->withHashAlgorithm('bcrypt');

    expect(fn () => $policy->assertReady())
        ->toThrow(fn (InvalidConfiguration $e) => expect($e->getMessage())
            ->toEndWith('(for example in tests).')
            ->not->toContain('withStrictNist'));
});

it('turns strict mode off again, and leaves the original policy strict', function () {
    $strict = unscreened()->withHashAlgorithm('bcrypt')->withStrictNist();
    $relaxed = $strict->withoutStrictNist();

    $relaxed->assertReady();
    expect(fn () => $strict->assertReady())->toThrow(InvalidConfiguration::class);
});

it('reads strict_nist from a config array', function (mixed $value, bool $strict) {
    $policy = PasswordPolicy::fromArray(['hash_algorithm' => 'bcrypt', 'strict_nist' => $value])->withoutScreening();

    if ($strict) {
        expect(fn () => $policy->assertReady())->toThrow(InvalidConfiguration::class, 'byte_limit_below_nist_maximum');
    } else {
        $policy->assertReady();
        expect($policy->diagnostics())->toHaveCount(1);
    }
})->with([
    'true' => [true, true],
    '"true"' => ['true', true],
    '1' => [1, true],
    'false' => [false, false],
    '" false "' => [' false ', false],
]);

it('refuses a strict_nist value it would have to guess at', function () {
    expect(fn () => PasswordPolicy::fromArray(['strict_nist' => 'yes']))
        ->toThrow(InvalidConfiguration::class, 'strict_nist');
});
