<?php

use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\Rules\NotRecentlyUsed;
use CompertMe\PasswordPolicy\UserContext;

beforeEach(function () {
    $this->context = new UserContext(hashes: [
        testHash('my current passphrase'),
        testHash('the one before that'),
        testHash('an older passphrase'),
    ]);
});

it('rejects the current password', function () {
    expect((new NotRecentlyUsed)->check('my current passphrase', $this->context))
        ->code->toBe(NotRecentlyUsed::CODE);
});

it('rejects an older password from the list', function () {
    expect((new NotRecentlyUsed)->check('an older passphrase', $this->context))->not->toBeNull();
});

it('accepts a password that is not in the list', function () {
    expect((new NotRecentlyUsed)->check('a brand new passphrase', $this->context))->toBeNull();
});

it('accepts anything when there is no history', function () {
    expect((new NotRecentlyUsed)->check('my current passphrase'))->toBeNull();
});

it('skips nulls and blanks, such as a user who never set a password', function () {
    expect((new NotRecentlyUsed)->check('anything at all here', new UserContext(hashes: [null, ''])))->toBeNull();
});

it('can check hashes that came from a generator more than once', function () {
    $context = new UserContext(hashes: (function () {
        yield testHash('my current passphrase');
    })());
    $rule = new NotRecentlyUsed;

    expect($rule->check('a brand new passphrase', $context))->toBeNull()
        ->and($rule->check('my current passphrase', $context))->not->toBeNull();
});

it('uses the hash verifier the app gives it', function () {
    $verifier = new class implements HashVerifier
    {
        public array $calls = [];

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            $this->calls[] = $hash;

            return $hash === 'plain:'.$password;
        }
    };

    $rule = new NotRecentlyUsed($verifier);

    expect($rule->check('second one', new UserContext(hashes: ['plain:first one', 'plain:second one'])))->not->toBeNull()
        ->and($verifier->calls)->toBe(['plain:first one', 'plain:second one']);
});

it('refuses a history limit below 1', function () {
    new NotRecentlyUsed(limit: 0);
})->throws(\CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration::class, 'at least 1, 0 given');
