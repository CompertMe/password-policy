<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Rules\MaxBytes;

it('accepts a password that fits in the byte limit', function () {
    expect((new MaxBytes)->check(str_repeat('a', 72)))->toBeNull();
});

it('rejects a password over the byte limit', function () {
    expect((new MaxBytes)->check(str_repeat('a', 73)))
        ->code->toBe(MaxBytes::CODE)
        ->params->toBe(['max' => 72]);
});

it('counts bytes, not characters', function () {
    // 37 Arabic letters are 37 characters but 74 bytes.
    expect((new MaxBytes)->check(str_repeat('ك', 36)))->toBeNull()
        ->and((new MaxBytes)->check(str_repeat('ك', 37)))->not->toBeNull();
});

it('refuses a limit below 1', function () {
    new MaxBytes(0);
})->throws(InvalidConfiguration::class);
