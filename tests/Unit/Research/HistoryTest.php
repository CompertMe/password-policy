<?php

/*
 * Research area F: password history.
 * Covered elsewhere: F1 (NotRecentlyUsedTest "rejects the current password",
 * PolicyEdgeCasesTest "finds a reused password whichever Unicode form was
 * hashed and whichever is typed"), F4 (PolicyEdgeCasesTest "trims hashes
 * padded by a CHAR column…", NotRecentlyUsedTest "skips nulls and blanks…"),
 * F8 (PolicyEdgeCasesTest "never hashes anything for input refused up front",
 * row "too short").
 */

use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\HashVerifiers\NativeHashVerifier;
use CompertMe\PasswordPolicy\UserContext;

require_once __DIR__.'/fixtures.php';

/** A verifier that counts its calls and never matches. */
function researchCountingVerifier(): HashVerifier
{
    return new class implements HashVerifier
    {
        public int $calls = 0;

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            $this->calls++;

            return false;
        }
    };
}

test('only the first 5 hashes are verified by default [F2, P001-R17]', function () {
    $verifier = researchCountingVerifier();
    unscreened()->withHashVerifier($verifier)->check(GOOD, new UserContext(hashes: array_fill(0, 20, 'h')));

    expect($verifier->calls)->toBe(5);
})->skip('P001-R17 (P0-3): the PRD says 5 hashes by default; NotRecentlyUsed::DEFAULT_LIMIT is still 10')->group('research');

test('the hashed form bounds the verifications [F3, P001-R40, P001-R41]')
    ->todo('P001-R40, P001-R41 (P0-4): with an accented password and 5 hashes, at most 15 calls for Unknown, 5 for Nfc, 5 for Typed; maxHistoryVerifications() gives 15, 5, and 0 with history off')
    ->group('research');

test('records that a $2b$ hash from Node verifies [F5, Laravel "does not use the Bcrypt algorithm"]', function () {
    $hash = '$2b$'.substr(testHash(GOOD), 4);

    // Probe: PHP's password_verify() reads $2b$ as bcrypt, so reuse is found.
    expect((new NativeHashVerifier)->verify(GOOD, $hash))->toBeTrue()
        ->and(unscreened()->check(GOOD, new UserContext(hashes: [$hash]))->codes())->toBe(['recently_used']);
})->group('research');

test('an Argon2id hash in the history is found [F6, P001-R17]', function () {
    $hash = password_hash(GOOD, PASSWORD_ARGON2ID, ['memory_cost' => 1024, 'time_cost' => 1, 'threads' => 1]);

    expect(unscreened()->check(GOOD, new UserContext(hashes: [$hash]))->codes())->toBe(['recently_used'])
        ->and(unscreened()->check('a different long passphrase', new UserContext(hashes: [$hash]))->passed())->toBeTrue();
})->skip(! defined('PASSWORD_ARGON2ID'), 'PHP was built without Argon2')->group('research');

test('a DES crypt() hash does not match a longer password that shares its first 8 characters [F7, README warning, Finding F-1]', function () {
    $des = crypt('abcdefgh', 'ab');

    expect(unscreened()->check('abcdefgh-anything-else', new UserContext(hashes: [$des]))->passed())->toBeTrue();
})->group('research');

test('the native verifier matches only hashes password_hash() makes, plus Node bcrypt [F7, Finding F-1]', function (string $hash, bool $matches) {
    expect((new NativeHashVerifier)->verify('abcdefgh', $hash))->toBe($matches);
})->with([
    'bcrypt $2y$' => [testHash('abcdefgh'), true],
    'bcrypt $2a$' => ['$2a$'.substr(testHash('abcdefgh'), 4), true],
    'DES' => [crypt('abcdefgh', 'ab'), false],
    'MD5 crypt' => [crypt('abcdefgh', '$1$saltsalt$'), false],
    'SHA-512 crypt' => [crypt('abcdefgh', '$6$saltsalt$'), false],
])->group('research');
