<?php

/*
 * Research area A: length, bytes and bcrypt truncation.
 * Covered elsewhere: A5 (DiagnosticsTest), A6 (PolicyEdgeCasesTest and
 * PasswordPolicyTest), A7 (RealWorldTest "does not let padding reach the minimum length").
 */

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

require_once __DIR__.'/fixtures.php';

test('a password sharing the first 72 bytes cannot log in [A1, P001-R24, Spring CVE-2025-22228]', function () {
    $real = str_repeat('k', 72).'-the-real-tail';
    $other = str_repeat('k', 72).'-another-tail';
    // What bcrypt really stores for the longer password: its first 72 bytes.
    $hash = testHash(substr($real, 0, 72));
    $policy = unscreened()->withHashAlgorithm('bcrypt');

    expect(password_verify($other, $hash))->toBeTrue()
        ->and($policy->acceptsLoginInput($other))->toBeFalse()
        ->and($policy->acceptsLoginInput($real))->toBeFalse();
})->group('research');

test('36 Arabic letters fit the bcrypt limit and 37 are rejected alone [A2, P001-R6, P001-R8]', function () {
    $policy = unscreened()->withHashAlgorithm('bcrypt');
    $fixtures = researchFixtures();
    $rejected = $policy->check($fixtures['arabic37']);

    expect(strlen($fixtures['arabic36']))->toBe(72)
        ->and($policy->check($fixtures['arabic36'])->passed())->toBeTrue()
        ->and($rejected->codes())->toBe(['too_many_bytes'])
        ->and($rejected->violations()[0]->params)->toBe(['max' => 72]);
})->group('research');

test('18 emoji fit the bcrypt limit and 19 are rejected [A3, P001-R6]', function () {
    $policy = unscreened()->withHashAlgorithm('bcrypt');
    $fixtures = researchFixtures();

    expect($policy->check($fixtures['emoji18'])->passed())->toBeTrue()
        ->and($policy->check($fixtures['emoji19'])->codes())->toBe(['too_many_bytes']);
})->group('research');

test('decomposed accents count their raw bytes against the limit [A4, P001-R24]', function () {
    // 36 "é" typed decomposed: 108 bytes as typed, 72 after NFC. MaxBytes takes the larger.
    $decomposed = str_repeat("e\u{0301}", 36);

    expect(strlen($decomposed))->toBe(108)
        ->and(strlen(PasswordPolicy::normalize($decomposed)))->toBe(72)
        ->and(unscreened()->withHashAlgorithm('bcrypt')->check($decomposed)->codes())->toBe(['too_many_bytes']);
})->group('research');

test('a password of only spaces is reported as too short and nothing else [A8, P001-R5, P001-R23, Firebase #8655]', function (string $spaces) {
    $policy = PasswordPolicy::recommended()
        ->withBlocklist(new InMemoryBlocklist(['password']))
        ->withContextWords(['Acme Rockets']);

    expect($policy->check($spaces, new UserContext(words: ['Mona Hassan']))->codes())->toBe(['too_short']);
})->with([
    '20 ASCII spaces' => [str_repeat(' ', 20)],
    '20 no-break spaces' => [str_repeat("\u{00A0}", 20)],
    'mixed spaces and tabs' => [str_repeat(" \t\u{3000}", 7)],
])->group('research');

test('every password that passes sign-up is accepted at login [A9, P001-R24]', function (PasswordPolicy $policy) {
    foreach (researchFixtures() as $name => $password) {
        if ($policy->check($password)->passed()) {
            expect($policy->acceptsLoginInput($password))->toBeTrue("{$name} passed check() but is refused at login");
        }
    }
})->with([
    'recommended' => [fn () => unscreened()],
    'with MFA' => [fn () => PasswordPolicy::recommendedWithMfa()->withoutScreening()],
    'bcrypt' => [fn () => unscreened()->withHashAlgorithm('bcrypt')],
    'bcrypt with MFA' => [fn () => PasswordPolicy::recommendedWithMfa()->withoutScreening()->withHashAlgorithm('bcrypt')],
    'Argon2 with a high maximum' => [fn () => unscreened()->withHashAlgorithm('argon2id')->withMaxLength(1000)],
])->group('research');

test('legacy login ceilings accept old passwords over the limit without changing check() [A10, P001-R32, P001-R33, P001-R34]')
    ->todo('P001-R32 to P001-R34 (P0-2): withLegacyLoginLimits(128, 256), AcceptedOverLimit vs Rejected, NUL and invalid UTF-8 always Rejected, ceilings below the limits throw in any builder order (also the legacy half of I2)')
    ->group('research');

test('lowering the maximum locks out a password set under the old one [A11, P001-R35]', function () {
    $password = str_repeat('long passphrase ', 6).'end'; // 99 characters
    $before = unscreened();
    $after = unscreened()->withMaxLength(64);
    $hash = testHash(PasswordPolicy::normalize($password));

    // The risk A10's ceilings exist for: the hash still matches, but login input is refused.
    expect($before->check($password)->passed())->toBeTrue()
        ->and(password_verify(PasswordPolicy::normalize($password), $hash))->toBeTrue()
        ->and($after->acceptsLoginInput($password))->toBeFalse();
})->group('research');
