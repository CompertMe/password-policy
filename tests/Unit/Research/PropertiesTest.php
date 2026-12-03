<?php

/*
 * Research area K: seeded property checks over 500 random inputs
 * (mt_srand(20261203)): random bytes, random Unicode, joined fixtures.
 */

use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Result;
use CompertMe\PasswordPolicy\UserContext;

require_once __DIR__.'/fixtures.php';

test('check() always returns a Result once the policy is ready [K1, P001-R1]', function () {
    $policy = researchFullPolicy();
    $context = new UserContext(words: ['Mona Hassan', 'mona@example.com'], hashes: [testHash(GOOD)]);

    foreach (researchRandomInputs() as $input) {
        expect($policy->check($input, $context))->toBeInstanceOf(Result::class);
    }
})->group('research');

test('normalize() and blocklistForm() are idempotent, and NFC and NFD fold alike [K2, TDR-002]', function () {
    foreach (researchRandomInputs() as $input) {
        $normalized = PasswordPolicy::normalize($input);
        $folded = PasswordPolicy::blocklistForm($input);

        expect(PasswordPolicy::normalize($normalized))->toBe($normalized)
            ->and(PasswordPolicy::blocklistForm($folded))->toBe($folded, 'not idempotent for '.bin2hex($input));

        if (mb_check_encoding($input, 'UTF-8')) {
            expect(PasswordPolicy::blocklistForm(Normalizer::normalize($input, Normalizer::FORM_C)))
                ->toBe(PasswordPolicy::blocklistForm(Normalizer::normalize($input, Normalizer::FORM_D)));
        }
    }
})->group('research');

test('whatever passes check() is accepted at login [K3, P001-R24]', function () {
    $policies = [researchFullPolicy(), unscreened(), PasswordPolicy::recommendedWithMfa()->withoutScreening()->withMaxBytes(100)];

    foreach (researchRandomInputs() as $input) {
        foreach ($policies as $policy) {
            if ($policy->check($input)->passed()) {
                expect($policy->acceptsLoginInput($input))->toBeTrue('refused at login: '.bin2hex($input));
            }
        }
    }
})->group('research');

test('substring mode rejects whatever the default mode rejects [K4, P001-R15]', function () {
    $default = PasswordPolicy::recommendedWithMfa()->withoutScreening()->withMinLength(1);
    $substrings = $default->withContextSubstrings();
    $inputs = researchRandomInputs();

    foreach ($inputs as $i => $input) {
        // The word list comes from the inputs themselves, so some checks match.
        $context = new UserContext(words: [$inputs[($i * 7) % count($inputs)], $input]);

        if ($default->check($input, $context)->has('context_word')) {
            expect($substrings->check($input, $context)->has('context_word'))->toBeTrue();
        }
    }
})->group('research');

test('a Result always encodes to JSON [K5, P001-R1]', function () {
    $policy = researchFullPolicy();

    foreach (researchRandomInputs() as $input) {
        expect(fn () => json_encode($policy->check($input), JSON_THROW_ON_ERROR))->not->toThrow(JsonException::class);
    }
})->group('research');
