<?php

use CompertMe\PasswordPolicy\Rules\MaxLength;

it('accepts a password at or below the maximum', function () {
    expect((new MaxLength(20))->check(str_repeat('a', 20)))->toBeNull();
});

it('rejects a password over the maximum', function () {
    expect((new MaxLength(20))->check(str_repeat('a', 21)))
        ->code->toBe(MaxLength::CODE)
        ->params->toBe(['max' => 20]);
});

it('defaults to 128 characters, counted as characters', function () {
    expect((new MaxLength)->check(str_repeat('ك', 128)))->toBeNull()
        ->and((new MaxLength)->check(str_repeat('ك', 129)))->not->toBeNull();
});

it('refuses a maximum below 1', function () {
    new MaxLength(0);
})->throws(InvalidArgumentException::class);
