<?php

use CompertMe\PasswordPolicy\Normalizers\LeetSpeak;

it('reads leet swaps back as letters', function (string $typed, string $read) {
    expect((new LeetSpeak)->normalize($typed))->toBe($read);
})->with([
    'p@ssw0rd' => ['p@ssw0rd', 'password'],
    '$un$h1n3' => ['$un$h1n3', 'sunshine'],
    'm0nk3y!' => ['m0nk3y!', 'monkeyi'],
]);

it('leaves characters outside the map untouched', function () {
    expect((new LeetSpeak)->normalize('Hello World 2 6 8 9'))->toBe('Hello World 2 6 8 9');
});

it('accepts a custom map', function () {
    expect((new LeetSpeak(['1' => 'l']))->normalize('he11o'))->toBe('hello');
});
