<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

it('keeps strings and nulls, and turns Stringable objects into strings', function () {
    $email = new class implements Stringable
    {
        public function __toString(): string
        {
            return 'mona@example.com';
        }
    };

    expect((new UserContext(words: ['Mona', null, $email]))->words)->toBe(['Mona', null, 'mona@example.com']);
});

it('reads a generator once into a list', function () {
    $context = new UserContext(hashes: (fn () => yield 'a hash')());

    expect($context->hashes)->toBe(['a hash'])->and($context->hashes)->toBe(['a hash']);
});

it('reads words that are not valid UTF-8 as Windows-1252, so they still count', function (string $value, string $password) {
    // A Latin-1 column or a value cut mid-character used to switch the whole value off.
    $policy = PasswordPolicy::recommendedWithMfa()->withoutScreening()->withMinLength(1);

    expect($policy->check($password, new UserContext(words: [$value]))->codes())->toBe(['context_word'])
        ->and($policy->withContextWords([$value])->check($password)->codes())->toBe(['context_word']);
})->with([
    'Latin-1 accent' => ["Jos\xE9 Hassan", 'hassan'],
    'cut in the middle of a character' => ["Mona Hassan \xD9", 'mona'],
]);

it('cuts a huge word value at a character boundary, keeping its start', function () {
    $value = 'Mona Hassan '.str_repeat('ك', 1_000_000);
    $words = (new UserContext(words: [$value]))->words;

    expect(strlen($words[0]))->toBeLessThanOrEqual(UserContext::MAX_WORD_BYTES)
        ->and(mb_check_encoding($words[0], 'UTF-8'))->toBeTrue()
        ->and(unscreened()->withMinLength(4)->check('hassan mona', new UserContext(words: [$value]))->codes())->toBe(['context_word']);
});

it('leaves hashes untouched', function () {
    $hash = str_repeat('x', 2000)."\xE9";

    expect((new UserContext(hashes: [$hash]))->hashes)->toBe([$hash]);
});

it('refuses values that are not text', function (array $words, array $hashes, string $message) {
    expect(fn () => new UserContext($words, $hashes))->toThrow(InvalidConfiguration::class, $message);
})->with([
    'a number as a hash' => [[], [12345], 'UserContext hashes must be strings or null, int given'],
    'an array as a word' => [[['Mona']], [], 'UserContext words must be strings or null, array given'],
]);
