<?php

use CompertMe\PasswordPolicy\Rules\MinLength;
use CompertMe\PasswordPolicy\Violation;

it('accepts a password at or above the minimum', function (string $password) {
    expect((new MinLength(15))->check($password))->toBeNull();
})->with([
    'exactly 15 characters' => 'exactly15chars!',
    'a long passphrase' => 'correct horse battery staple',
]);

it('rejects a password one character short of the minimum', function () {
    $violation = (new MinLength(15))->check('fourteen chars');

    expect($violation)
        ->toBeInstanceOf(Violation::class)
        ->code->toBe(MinLength::CODE)
        ->params->toBe(['min' => 15]);
});

it('counts characters, not bytes', function () {
    // 9 Arabic letters take 18 bytes: a byte count would wrongly pass min 15.
    expect((new MinLength(15))->check('كلمةسرقصي'))->not->toBeNull();
});

it('defaults to 15 characters', function () {
    expect((new MinLength)->check(str_repeat('a', 14)))->not->toBeNull()
        ->and((new MinLength)->check(str_repeat('a', 15)))->toBeNull();
});

it('refuses a minimum below 1', function (int $min) {
    new MinLength($min);
})->with([0, -5])->throws(InvalidArgumentException::class);
