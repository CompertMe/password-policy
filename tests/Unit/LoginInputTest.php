<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\LoginInput;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

// P001-R32 to P001-R34: legacy login ceilings for passwords set under older limits.

function bcryptPolicy(): PasswordPolicy
{
    return unscreened()->withHashAlgorithm('bcrypt');
}

it('rejects 80 bytes on bcrypt without ceilings, and accepts it over the limit with them', function () {
    $input = str_repeat('a', 80);
    $legacy = bcryptPolicy()->withLegacyLoginLimits(128, 256);

    expect(bcryptPolicy()->checkLoginInput($input))->toBe(LoginInput::Rejected)
        ->and(bcryptPolicy()->acceptsLoginInput($input))->toBeFalse()
        ->and($legacy->checkLoginInput($input))->toBe(LoginInput::AcceptedOverLimit)
        ->and($legacy->acceptsLoginInput($input))->toBeFalse();
});

it('accepts input within the current limits, with and without ceilings', function (PasswordPolicy $policy) {
    expect($policy->checkLoginInput(GOOD))->toBe(LoginInput::Accepted)
        ->and($policy->acceptsLoginInput(GOOD))->toBeTrue()
        // Below the minimum still logs in, as acceptsLoginInput() always allowed.
        ->and($policy->checkLoginInput('ten chars!'))->toBe(LoginInput::Accepted);
})->with([
    'no ceilings' => [fn () => bcryptPolicy()],
    'ceilings' => [fn () => bcryptPolicy()->withLegacyLoginLimits(128, 256)],
]);

it('always rejects empty input, broken UTF-8 and a NUL', function (string $input) {
    expect(bcryptPolicy()->checkLoginInput($input))->toBe(LoginInput::Rejected)
        ->and(bcryptPolicy()->withLegacyLoginLimits(1000, 4000)->checkLoginInput($input))->toBe(LoginInput::Rejected);
})->with([
    'empty' => [''],
    'broken UTF-8' => ["p\xE4sswort long enough here"],
    'NUL' => ["secret\0anything-long-enough"],
]);

it('rejects input over the ceilings too', function () {
    $policy = bcryptPolicy()->withLegacyLoginLimits(128, 256);

    expect($policy->checkLoginInput(str_repeat('a', 129)))->toBe(LoginInput::Rejected)
        // 100 Arabic letters are 200 bytes: over 72, within 256.
        ->and($policy->checkLoginInput(str_repeat('ب', 100)))->toBe(LoginInput::AcceptedOverLimit)
        // 70 emoji are 70 characters but 280 bytes: over the byte ceiling.
        ->and($policy->checkLoginInput(str_repeat("\u{1F600}", 70)))->toBe(LoginInput::Rejected);
});

it('with no byte ceiling, accepts any byte size within the length ceiling', function () {
    $policy = bcryptPolicy()->withLegacyLoginLimits(128);

    expect($policy->checkLoginInput(str_repeat("\u{1F600}", 100)))->toBe(LoginInput::AcceptedOverLimit)
        ->and($policy->checkLoginInput(str_repeat("\u{1F600}", 129)))->toBe(LoginInput::Rejected);
});

it('accepts over the limit after the maximum length was lowered', function () {
    $policy = unscreened()->withMaxLength(64)->withLegacyLoginLimits(128);

    expect($policy->checkLoginInput(str_repeat('a', 80)))->toBe(LoginInput::AcceptedOverLimit)
        ->and($policy->withoutLegacyLoginLimits()->checkLoginInput(str_repeat('a', 80)))->toBe(LoginInput::Rejected);
});

it('refuses ceilings below the current limits, in any builder order', function (Closure $build, string $message) {
    expect(fn () => $build()->checkLoginInput(GOOD))->toThrow(InvalidConfiguration::class, $message)
        ->and(fn () => $build()->check(GOOD))->toThrow(InvalidConfiguration::class, $message);
})->with([
    'length, ceiling first' => [fn () => unscreened()->withLegacyLoginLimits(64)->withMaxLength(128), 'legacy_login_max_length (64)'],
    'length, maximum first' => [fn () => unscreened()->withMaxLength(128)->withLegacyLoginLimits(64), 'legacy_login_max_length (64)'],
    'bytes, ceiling first' => [fn () => unscreened()->withLegacyLoginLimits(128, 50)->withHashAlgorithm('bcrypt'), 'legacy_login_max_bytes (50)'],
    'bytes, algorithm first' => [fn () => bcryptPolicy()->withLegacyLoginLimits(128, 50), 'legacy_login_max_bytes (50)'],
    'byte ceiling without a byte limit' => [fn () => unscreened()->withLegacyLoginLimits(128, 256), 'no byte limit'],
]);

it('never changes check() or checkQuick()', function (string $password) {
    $plain = bcryptPolicy();
    $legacy = bcryptPolicy()->withLegacyLoginLimits(1000, 4000);

    expect(json_encode($legacy->check($password)))->toBe(json_encode($plain->check($password)))
        ->and(json_encode($legacy->checkQuick($password)))->toBe(json_encode($plain->checkQuick($password)));
})->with([
    'good' => [GOOD],
    'over 72 bytes' => [str_repeat('a', 80)],
    'over 128 characters' => [str_repeat('a', 200)],
    'short' => ['short'],
]);

it('reads the ceilings from a config array', function () {
    $policy = PasswordPolicy::fromArray([
        'hash_algorithm' => 'bcrypt',
        'legacy_login_max_length' => '128',
        'legacy_login_max_bytes' => 256,
    ]);

    expect($policy->checkLoginInput(str_repeat('a', 80)))->toBe(LoginInput::AcceptedOverLimit)
        ->and(PasswordPolicy::fromArray(['legacy_login_max_length' => null])->checkLoginInput(str_repeat('a', 200)))
        ->toBe(LoginInput::Rejected);
});

it('refuses a byte ceiling without a length ceiling in a config array', function () {
    expect(fn () => PasswordPolicy::fromArray(['hash_algorithm' => 'bcrypt', 'legacy_login_max_bytes' => 256]))
        ->toThrow(InvalidConfiguration::class, 'legacy_login_max_bytes needs legacy_login_max_length');
});

it('loads every P001-R42 key together, each one taking effect', function () {
    $policy = PasswordPolicy::fromArray([
        'hash_algorithm' => 'bcrypt',
        'strict_nist' => true,
        'legacy_login_max_length' => 128,
        'legacy_login_max_bytes' => 256,
        'hashed_form' => 'typed',
    ]);
    $decomposed = "rene\u{0301} likes long walks";
    $nfcHash = testHash(PasswordPolicy::normalize($decomposed));
    $ready = $policy->withoutStrictNist()->withoutScreening();

    expect(fn () => $policy->withoutScreening()->assertReady())->toThrow(InvalidConfiguration::class, 'byte_limit_below_nist_maximum')
        ->and($policy->checkLoginInput(str_repeat('a', 80)))->toBe(LoginInput::AcceptedOverLimit)
        // 70 emoji: within 128 characters, over the 256-byte ceiling.
        ->and($policy->checkLoginInput(str_repeat("\u{1F600}", 70)))->toBe(LoginInput::Rejected)
        // Typed: the decomposed input is not compared in its NFC form.
        ->and($ready->check($decomposed, new UserContext(hashes: [$nfcHash]))->passed())->toBeTrue();
});

it('never widens acceptsLoginInput(), even for input far over the current limits', function () {
    $policy = unscreened()->withLegacyLoginLimits(100_000);

    expect($policy->acceptsLoginInput(str_repeat('a', 129)))->toBeFalse()
        ->and($policy->acceptsLoginInput(str_repeat('a', 128 * 16 + 1)))->toBeFalse()
        ->and($policy->checkLoginInput(str_repeat('a', 128 * 16 + 1)))->toBe(LoginInput::AcceptedOverLimit);
});
