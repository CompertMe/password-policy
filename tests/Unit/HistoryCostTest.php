<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\HashedForm;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

// P001-R17, P001-R40, P001-R41: how many slow hash verifications history costs.

/** A verifier that counts its calls and matches the hashes it is given, by password. */
function historyVerifier(array $matches = []): HashVerifier
{
    return new class($matches) implements HashVerifier
    {
        public int $calls = 0;

        public function __construct(private readonly array $matches) {}

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            $this->calls++;

            return ($this->matches[$hash] ?? null) === $password;
        }
    };
}

const ACCENTED_DECOMPOSED = "rene\u{0301} likes long walks";

it('checks at most 5 hashes by default: the 5th matches, the 6th is never verified', function () {
    $fifth = historyVerifier(['h5' => GOOD]);
    $sixth = historyVerifier(['h6' => GOOD]);
    $hashes = ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'];

    expect(unscreened()->withHashVerifier($fifth)->check(GOOD, new UserContext(hashes: $hashes))->codes())->toBe(['recently_used'])
        ->and(unscreened()->withHashVerifier($sixth)->check(GOOD, new UserContext(hashes: $hashes))->passed())->toBeTrue();
});

it('verifies only the first 5 of 20 hashes', function () {
    $verifier = historyVerifier();
    unscreened()->withHashVerifier($verifier)->check(GOOD, new UserContext(hashes: array_fill(0, 20, 'h')));

    expect($verifier->calls)->toBe(5);
});

it('verifies an ASCII password once per hash, whatever the hashed form', function (HashedForm $form) {
    $verifier = historyVerifier();
    unscreened()->withHashVerifier($verifier)->withHashedForm($form)
        ->check(GOOD, new UserContext(hashes: array_fill(0, 5, 'h')));

    expect($verifier->calls)->toBe(5);
})->with(HashedForm::cases());

it('tries three forms of an accented password only when the hashed form is unknown', function (HashedForm $form, int $calls) {
    $verifier = historyVerifier();
    // A precomposed and a decomposed accent: typed, NFC and NFD all differ.
    unscreened()->withHashVerifier($verifier)->withHashedForm($form)
        ->check("r\u{00E9}sume\u{0301} of a long walk", new UserContext(hashes: array_fill(0, 5, 'h')));

    expect($verifier->calls)->toBe($calls);
})->with([
    'unknown' => [HashedForm::Unknown, 15],
    'nfc' => [HashedForm::Nfc, 5],
    'typed' => [HashedForm::Typed, 5],
]);

it('with NFC set, finds a reuse typed decomposed against a hash of the NFC form', function () {
    $hash = testHash(PasswordPolicy::normalize(ACCENTED_DECOMPOSED));
    $policy = unscreened()->withHashedForm(HashedForm::Nfc);

    expect($policy->check(ACCENTED_DECOMPOSED, new UserContext(hashes: [$hash]))->codes())->toBe(['recently_used']);
});

it('with Typed set, compares the input exactly as typed', function () {
    $hash = testHash(ACCENTED_DECOMPOSED);
    $nfcHash = testHash(PasswordPolicy::normalize(ACCENTED_DECOMPOSED));
    $policy = unscreened()->withHashedForm(HashedForm::Typed);

    expect($policy->check(ACCENTED_DECOMPOSED, new UserContext(hashes: [$hash]))->codes())->toBe(['recently_used'])
        ->and($policy->check(ACCENTED_DECOMPOSED, new UserContext(hashes: [$nfcHash]))->passed())->toBeTrue();
});

it('reports the most verifications one check can make', function (PasswordPolicy $policy, int $most) {
    expect($policy->maxHistoryVerifications())->toBe($most);
})->with([
    'recommended' => [fn () => PasswordPolicy::recommended(), 15],
    'nfc' => [fn () => PasswordPolicy::recommended()->withHashedForm(HashedForm::Nfc), 5],
    'typed, limit 4' => [fn () => PasswordPolicy::recommended()->withHashedForm(HashedForm::Typed)->withHistoryLimit(4), 4],
    'history off' => [fn () => PasswordPolicy::recommended()->withoutHistory(), 0],
]);

it('never verifies a hash when a quick rule fails', function () {
    $verifier = historyVerifier();
    unscreened()->withHashVerifier($verifier)->check('too short', new UserContext(hashes: ['h']));

    expect($verifier->calls)->toBe(0);
});

it('reads hashed_form from a config array', function (mixed $value, int $most, bool $findsNfcHash, bool $findsTypedHash) {
    $policy = PasswordPolicy::fromArray(['hashed_form' => $value])->withoutScreening();
    $finds = fn (string $hash) => $policy->check(ACCENTED_DECOMPOSED, new UserContext(hashes: [$hash]))->failed();

    expect($policy->maxHistoryVerifications())->toBe($most)
        ->and($finds(testHash(PasswordPolicy::normalize(ACCENTED_DECOMPOSED))))->toBe($findsNfcHash)
        ->and($finds(testHash(ACCENTED_DECOMPOSED)))->toBe($findsTypedHash);
})->with([
    "'nfc'" => ['nfc', 5, true, false],
    "' Typed '" => [' Typed ', 5, false, true],
    "'unknown'" => ['unknown', 15, true, true],
    'enum' => [HashedForm::Nfc, 5, true, false],
]);

it('reports a huge history limit without overflowing', function () {
    expect(PasswordPolicy::recommended()->withHistoryLimit(PHP_INT_MAX)->maxHistoryVerifications())->toBe(PHP_INT_MAX)
        ->and(PasswordPolicy::recommended()->withHistoryLimit(PHP_INT_MAX)->withHashedForm(HashedForm::Nfc)->maxHistoryVerifications())
        ->toBe(PHP_INT_MAX);
});

it('refuses a hashed_form it would have to guess at', function (mixed $value) {
    expect(fn () => PasswordPolicy::fromArray(['hashed_form' => $value]))
        ->toThrow(InvalidConfiguration::class, 'hashed_form');
})->with(['nfd', '', 1, null]);
