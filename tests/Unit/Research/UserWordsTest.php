<?php

/*
 * Research area D: user words and multi-tenancy.
 * Covered elsewhere: D4 (UserContextTest "reads words that are not valid
 * UTF-8 as Windows-1252, so they still count", row "Latin-1 accent").
 */

use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

require_once __DIR__.'/fixtures.php';

test('an email with an apostrophe is accepted as a word and its local part is rejected [D1, Supabase #2329]', function (string $password) {
    $context = new UserContext(words: ["o'neil.smith@example.com"]);

    expect(PasswordPolicy::recommendedWithMfa()->withoutScreening()->check($password, $context)->codes())->toBe(['context_word']);
})->with(["o'neil.smith", 'oneilsmith', "O'Neil Smith", 'oneil-smith!'])->group('research');

test('an Arabic name is rejected with tashkeel and in another order [D2, P001-R14, P001-R10]', function (string $password) {
    $context = new UserContext(words: ['محمد عبد الله']);

    expect(PasswordPolicy::recommendedWithMfa()->withoutScreening()->check($password, $context)->codes())->toBe(['context_word']);
})->with([
    'joined' => ['محمدعبدالله'],
    'with tashkeel' => ["\u{0645}\u{064F}\u{062D}\u{064E}\u{0645}\u{0651}\u{064E}\u{062F}\u{0639}\u{064E}\u{0628}\u{0652}\u{062F}\u{064F}\u{0627}\u{0644}\u{0644}\u{0647}"],
    'another order' => ['عبد الله محمد'],
    'another order, joined' => ['اللهعبدمحمد'],
])->group('research');

test('one shared policy never carries a tenant word into another check [D3, Laravel #27320, TDR-007]', function () {
    $policy = unscreened()->withMinLength(4);
    $tenants = [
        'acme' => [new UserContext(words: ['Acme Rockets']), 'acmerockets'],
        'globex' => [new UserContext(words: ['Globex Corporation']), 'globexcorporation'],
    ];

    foreach (range(1, 100) as $i) {
        [$own, $other] = $i % 2 === 0 ? ['acme', 'globex'] : ['globex', 'acme'];
        [$context, $ownWord] = $tenants[$own];

        expect($policy->check($ownWord, $context)->codes())->toBe(['context_word'])
            ->and($policy->check($tenants[$other][1], $context)->passed())->toBeTrue();
    }
})->group('research');

test('a 1 MB profile value is cut to 1,024 bytes and the check stays fast [D5, UserContext::MAX_WORD_BYTES]', function () {
    $huge = str_repeat('mona hassan ', 90_000); // about 1 MB
    $context = new UserContext(words: [$huge]);

    $start = microtime(true);
    // One word of the value; the whole 1,024-byte value is no one's password.
    $result = unscreened()->withMinLength(4)->check('hassan', $context);

    expect(strlen($context->words[0]))->toBe(UserContext::MAX_WORD_BYTES)
        ->and($result->codes())->toBe(['context_word'])
        ->and(microtime(true) - $start)->toBeLessThan(0.5);
})->group('research', 'perf');

test('substring mode rejects every fixture the default mode rejects [D6, P001-R15]', function () {
    $contexts = [['Mona Hassan'], ['احمد السيد'], ["o'neil.smith@example.com"], ['café river'], ['passphrase']];
    $default = PasswordPolicy::recommendedWithMfa()->withoutScreening();
    $substrings = $default->withContextSubstrings();

    foreach ($contexts as $words) {
        $context = new UserContext(words: $words);

        foreach ([...researchFixtures(), ...$words] as $password) {
            if ($default->check($password, $context)->has('context_word')) {
                expect($substrings->check($password, $context)->has('context_word'))->toBeTrue();
            }
        }
    }
})->group('research');
