<?php

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;

it('finds an entry on the list', function () {
    expect((new InMemoryBlocklist(['password123']))->contains('password123'))->toBeTrue();
});

it('matches different Unicode spellings of the same password', function () {
    // "café" as one code point per letter, as "e" plus a combining accent, and in fullwidth letters.
    $blocklist = new InMemoryBlocklist(["caf\u{00E9} au lait"]);

    expect($blocklist->contains("cafe\u{0301} au lait"))->toBeTrue()
        ->and($blocklist->contains('ｃａｆé ａｕ ｌａｉｔ'))->toBeTrue();
});

it('ignores letter case on both sides', function () {
    $blocklist = new InMemoryBlocklist(['Password123', 'PASSWÖRTER']);

    expect($blocklist->contains('PASSWORD123'))->toBeTrue()
        ->and($blocklist->contains('passwörter'))->toBeTrue();
});

it('does not match a part of the password', function () {
    expect((new InMemoryBlocklist(['password']))->contains('my password is a long sentence'))->toBeFalse();
});

it('compares exactly, spaces included; trimming is the policy\'s job', function () {
    expect((new InMemoryBlocklist(['password']))->contains(' password '))->toBeFalse();
});

it('refuses to be empty, since it would screen nothing', function (array $entries) {
    expect(fn () => new InMemoryBlocklist($entries))->toThrow(InvalidConfiguration::class, 'needs at least one entry');
})->with([
    'no entries' => [[]],
    'only blanks' => [['', '']],
]);

it('skips empty entries and counts duplicates once', function () {
    $blocklist = new InMemoryBlocklist(['', 'abc', 'ABC', 'abc']);

    expect($blocklist->count())->toBe(1)
        ->and($blocklist->contains(''))->toBeFalse();
});

it('accepts any iterable, such as a generator reading a file line by line', function () {
    $lines = (function () {
        yield 'first';
        yield 'second';
    })();

    expect((new InMemoryBlocklist($lines))->contains('second'))->toBeTrue();
});
