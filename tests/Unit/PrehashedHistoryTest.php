<?php

use CompertMe\PasswordPolicy\HashedForm;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

/** The README's pre-hashing verifier for bcrypt, as an app would write it. */
function prehashedBcrypt(): HashVerifier
{
    return new class('test-pepper') implements HashVerifier
    {
        public function __construct(#[SensitiveParameter] private readonly string $pepper) {}

        public function prehash(#[SensitiveParameter] string $password): string
        {
            return base64_encode(hash_hmac('sha384', $password, $this->pepper, true));
        }

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            return password_verify($this->prehash($password), $hash);
        }
    };
}

it('finds a reused password among pre-hashed bcrypt hashes only with the matching verifier', function () {
    $bcrypt = prehashedBcrypt();
    $password = 'كلمة مرور طويلة جداً للتجربة '.str_repeat('🔐', 12);  // over 72 bytes
    $context = new UserContext(hashes: [password_hash($bcrypt->prehash(PasswordPolicy::normalize($password)), PASSWORD_BCRYPT, ['cost' => 4])]);
    $policy = unscreened()->withHashAlgorithm('bcrypt')->withoutMaxBytes()->withHashedForm(HashedForm::Nfc);

    expect($policy->check($password, $context)->passed())->toBeTrue()  // raw password vs pre-hashed hash: missed
        ->and($policy->withHashVerifier($bcrypt)->check($password, $context)->codes())->toBe(['recently_used']);
});
