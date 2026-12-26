<?php

use CompertMe\PasswordPolicy\Blocklists\AnyBlocklist;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Blocklists\PatternBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;

it('holds every line of the repeated and sequential pattern files', function () {
    // The files: each printable ASCII character repeated 1 to 59 times (5,605 lines),
    // and every rising or falling printable ASCII run of 1 to 59 characters (7,693 lines).
    $lines = [];
    foreach (range(0x20, 0x7E) as $code) {
        for ($n = 1; $n <= 59; $n++) {
            $lines[] = str_repeat(chr($code), $n);
        }
    }
    for ($length = 1; $length <= 59; $length++) {
        for ($start = 0x20; $start + $length - 1 <= 0x7E; $start++) {
            $run = implode('', array_map(chr(...), range($start, $start + $length - 1)));
            $lines[] = $run;
            $lines[] = strrev($run);
        }
    }
    $blocklist = new PatternBlocklist;

    expect(count(array_unique($lines)))->toBe(5605 + 7693 - 95)  // single characters are in both files
        ->and(array_filter($lines, fn (string $line) => ! $blocklist->contains($line)))->toBe([]);
});

it('knows a whole-password pattern', function (string $password, bool $listed) {
    expect((new PatternBlocklist)->contains($password))->toBe($listed);
})->with([
    'one letter repeated' => ['aaaaaaaaaaaaaaa', true],
    'one digit repeated' => ['777777777777777', true],
    'any script repeated' => ['ممممممممممممممم', true],
    'rising' => ['abcdefghijklmnop', true],
    'falling' => ['ponmlkjihgfedcba', true],
    'across symbols' => ['789:;<=>', true],
    '0 after 9' => ['123456789012345', true],
    '9 after 0, falling' => ['543210987654321', true],
    '9 and 0 back and forth' => ['909090', false],
    'one letter off at the end' => ['abcdefghijklmnoq', false],
    'repeated, then one more' => ['aaaaaaaaaaaaaab', false],
    'rising, then falling' => ['abcba', false],
    'a run inside' => ['aaaa123', false],
    'Arabic letters next to each other' => ['ابتث', false],
    'empty' => ['', false],
]);

it('is matched after folding, like any blocklist', function (string $password) {
    $policy = PasswordPolicy::recommended()->withBlocklist(new PatternBlocklist, new InMemoryBlocklist(['unrelated']));

    expect($policy->check($password)->codes())->toBe(['blocklisted']);
})->with([
    'upper case' => ['ABCDEFGHIJKLMNOP'],
    'leet speak' => ['@@@@@@@@@@@@@@@'],
    'spaces around' => ['  aaaaaaaaaaaaaaa  '],
]);

it('is not screening on its own', function () {
    $alone = PasswordPolicy::recommended()->withBlocklist(new PatternBlocklist);

    expect(fn () => $alone->check(GOOD))->toThrow(InvalidConfiguration::class, "PatternBlocklist alone doesn't count")
        ->and($alone->withBlocklist(new PatternBlocklist, new InMemoryBlocklist(['x']))->check(GOOD)->passed())->toBeTrue()
        ->and($alone->withBreachCheck(spyBreachChecker(), OnUnavailable::Allow)->check(GOOD)->passed())->toBeTrue();
});

it('catches a pattern through the policy, after folding', function (string $password) {
    expect(PasswordPolicy::recommended()->withoutScreening()->withBlocklist(new PatternBlocklist, new InMemoryBlocklist(['x']))
        ->check($password)->codes())->toBe(['blocklisted']);
})->with([
    'Latin' => ['aaaaaaaaaaaaaaa'],
    'Arabic' => ['ممممممممممممممم'],
    'digits' => ['777777777777777'],
    'upper case into punctuation' => ['QRSTUVWXYZ[\]^_'],
    'Arabic-Indic digits' => ['٠١٢٣٤٥٦٧٨٩:;<=>'],
]);

it('is not screening even inside nested lists', function () {
    $nested = new AnyBlocklist(new PatternBlocklist);

    expect(fn () => PasswordPolicy::recommended()->withBlocklist(new PatternBlocklist, $nested)->check(GOOD))
        ->toThrow(InvalidConfiguration::class);
});

it('reads invalid UTF-8 byte by byte: a repeated byte is a run, other high bytes are not', function () {
    expect((new PatternBlocklist)->contains("\xFF\xFF\xFF"))->toBeTrue()
        ->and((new PatternBlocklist)->contains("\xFF\xFE\xFD"))->toBeFalse();
});
