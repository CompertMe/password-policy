<?php

use CompertMe\PasswordPolicy\Normalizers\LeetSpeak;
use CompertMe\PasswordPolicy\Variants;

it('returns only the original when there are no normalizers', function () {
    expect((new Variants)->of('p@ssw0rd'))->toBe(['p@ssw0rd']);
});

it('puts the original first, then each normalized version', function () {
    expect((new Variants(new LeetSpeak))->of('p@ssw0rd'))->toBe(['p@ssw0rd', 'password']);
});

it('drops a version that is the same as the original', function () {
    expect((new Variants(new LeetSpeak))->of('nothing to swap'))->toBe(['nothing to swap']);
});
