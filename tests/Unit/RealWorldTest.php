<?php

/*
 * What real users try. Each row is a password a person could plausibly pick,
 * checked against the details the app passes. Shorter passwords use the MFA
 * policy (8 characters) so the length rule doesn't hide the rule under test.
 */

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;

function contextCodes(string $password, array $words, bool $substrings = false): array
{
    $policy = PasswordPolicy::recommendedWithMfa()->withoutScreening();
    $policy = $substrings ? $policy->withContextSubstrings() : $policy;

    return $policy->check($password, new UserContext(words: $words))->codes();
}

// ----------------------------------------------------------------------
// The user's own details, rejected in both modes
// ----------------------------------------------------------------------

// Regression: on 2026-12-02 a password equal to the user's email before the @
// ("first.m.last" for first.m.last@…) passed in the demo app. Keep these rows.
it('rejects a password built from the user details', function (string $password, array $words) {
    expect(contextCodes($password, $words))->toContain('context_word')
        ->and(contextCodes($password, $words, substrings: true))->toContain('context_word');
})->with([
    'email before the @' => ['mona.k.hassan', ['mona.k.hassan@example.com']],
    'email before the @, no dots' => ['monakhassan', ['mona.k.hassan@example.com']],
    'email before the @, other punctuation' => ['MONA_K_HASSAN', ['mona.k.hassan@example.com']],
    'email with a +tag' => ['mona.k+shop', ['mona.k+shop@example.com']],
    'email in capitals' => ['MONA.K.HASSAN', ['Mona.K.Hassan@Example.COM']],
    'the whole email' => ['mona.k.hassan@example.com', ['mona.k.hassan@example.com']],
    'full name' => ['Mona Hassan', ['Mona Hassan']],
    'full name, reversed' => ['hassan mona', ['Mona Hassan']],
    'full name, reversed, no space' => ['hassanmona', ['Mona Hassan']],
    'first and last of three names' => ['mona elsherif', ['Mona Hassan Elsherif']],
    'three names in another order' => ['elsherif mona hassan', ['Mona Hassan Elsherif']],
    'one long word of the name' => ['elsherif', ['Mona Hassan Elsherif']],
    'name with an apostrophe' => ["o'brien sean", ["Sean O'Brien"]],
    'name with a hyphen' => ['al-sherif mona', ['Mona Al-Sherif']],
    'accented name typed without accents' => ['jose garcia', ['José García']],
    'accentless name typed with accents' => ['josé garcía', ['Jose Garcia']],
    'German name with ß' => ['strasse weiss', ['Straße Weiß']],
    'Turkish name in capitals' => ['İSMAİL YILMAZ', ['İsmail Yılmaz']],
    'leet spelling of the name' => ['m0na h4$$an', ['Mona Hassan']],
    'name with an invisible space inside' => ["mona\u{200B}hassan", ['Mona Hassan']],
    'company name' => ['acme widgets', ['Acme Widgets Ltd']],
    'company domain' => ['acmewidgets', ['acmewidgets.com']],
    'birth date' => ['1990-05-17', ['1990-05-17']],
    'birth date in another order' => ['17051990', ['1990-05-17']],
]);

it('matches names and emails from many cultures, including reversed and partial', function (string $password, string $value) {
    $policy = PasswordPolicy::recommendedWithMfa()->withoutScreening()->withMinLength(2);

    expect($policy->check($password, new UserContext(words: [$value]))->codes())->toBe(['context_word']);
})->with([
    'quoted local part with an @ inside' => ['monakhassan', '"mona@k.hassan"@example.com'],
    'tagged local part, unicode domain' => ['monaklab', 'MONA.K+LAB@DEPT.例子.EXAMPLE'],
    'fullwidth email' => ['monakhassan', 'ｍｏｎａ．ｋ．ｈａｓｓａｎ＠ｅｘａｍｐｌｅ．ｃｏｍ'],
    'four words reversed' => ['riosolalbaluz', 'Luz Alba Sol Río'],
    'short particle kept in the full order' => ['hassanaliibnmona', 'Mona ibn Ali Hassan'],
    'Chinese name reversed' => ['安林', '林 安'],
    'Japanese name reversed' => ['葵山田', '山田 葵'],
    'Korean name reversed' => ['하늘김', '김 하늘'],
    'fullwidth digits with leading zeros' => ['0007', 'Room ０００７'],
]);

// Round 5 tester report, 2026-12-03: marks inside Indic and Thai words used to split them apart.
it('matches names in scripts whose letters carry marks', function (string $password, string $name, bool $substrings) {
    $policy = PasswordPolicy::recommendedWithMfa()->withoutScreening()->withMinLength(1);
    $policy = $substrings ? $policy->withContextSubstrings() : $policy;

    expect($policy->check($password, new UserContext(words: [$name]))->codes())->toBe(['context_word']);
})->with([
    'Hindi first name' => ['सुब्रमण्यम', 'सुब्रमण्यम कुमार', false],
    'Hindi name reversed' => ['कुमार सुब्रमण्यम', 'सुब्रमण्यम कुमार', false],
    'Hindi name inside, substring mode' => ['सुब्रमण्यम2026xyz', 'सुब्रमण्यम कुमार', true],
    'Thai first name with tone marks' => ['ศิริพร', 'ศิริพร ใจดี', false],
    'Bengali first name' => ['সুব্রত', 'সুব্রত দাস', false],
]);

it('reads leet in a name even next to punctuation that is itself a leet character', function (string $password) {
    expect(contextCodes($password, ['Mona Hassan Elsherif']))->toBe(['context_word']);
})->with(['3lsh3rif!', 'M0n4 H4ss4n Elsherif!', 'M0n4+H4ss4n+Elsherif', 'h4$$an!!', '!!h4$$an']);

it('does not let a control character hide a blocklisted password', function (string $password) {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['password']));

    expect($policy->check($password)->codes())->toBe(['blocklisted']);
})->with(["password\x01", "\x7fpassword", "pass\u{0085}word"]);

it('rejects any blocklist entry typed as is or padded, with leet on or off (fuzzed)', function () {
    mt_srand(20261203);
    $alphabet = ['a', 'b', 'Z', '7', ' ', 'é', 'ك', 'ü', '中', '@', '-', '1'];

    foreach (range(1, 300) as $_) {
        $entry = '';
        foreach (range(1, mt_rand(8, 20)) as $__) {
            $entry .= $alphabet[mt_rand(0, count($alphabet) - 1)];
        }
        $entry = 'x'.$entry.'x'; // no outer spaces in the entry itself

        foreach ([PasswordPolicy::recommendedWithMfa(), PasswordPolicy::recommendedWithMfa()->withoutLeetSpeak()] as $base) {
            $policy = $base->withBlocklist(new InMemoryBlocklist([$entry]));

            expect($policy->check($entry)->has('blocklisted'))->toBeTrue()
                ->and($policy->check("  {$entry} \t")->has('blocklisted'))->toBeTrue();
        }
    }
});

it('accepts at login exactly what passes the input checks at sign-up (fuzzed)', function () {
    mt_srand(31122026);
    $pieces = ['a', 'é', "e\u{0301}", 'ك', '😀', "\0", "\xFF", ' ', str_repeat('k', 40), "\u{200B}"];
    $policy = unscreened()->withHashAlgorithm('bcrypt');
    $inputCodes = ['too_long', 'too_many_bytes', 'invalid_encoding', 'nul_character'];

    foreach (range(1, 500) as $_) {
        $password = '';
        foreach (range(1, mt_rand(1, 6)) as $__) {
            $password .= $pieces[mt_rand(0, count($pieces) - 1)];
        }

        $refusedAtSignUp = array_intersect($policy->check($password)->codes(), $inputCodes) !== [];

        expect($policy->acceptsLoginInput($password))->toBe(! $refusedAtSignUp);
    }
});

it('does not treat a value with spaces around an @ as an email', function () {
    // "Tea at Five @ Union Square" is a name, not an address: "teaatfive" is only part of it.
    $policy = PasswordPolicy::recommendedWithMfa()->withoutScreening()->withContextWords(['Tea at Five @ Union Square']);

    expect($policy->check('teaatfive')->passed())->toBeTrue()
        ->and($policy->check('tea at five @ union square')->codes())->toBe(['context_word']);
});

it('keeps emoji as part of the password when comparing with user words', function () {
    // Only spaces, punctuation and keyboard symbols are ignored; "M🌱o🧲n🔔a" is not "mona".
    expect(contextCodes('🌙🪶M🌱🧵o🧲🪁n🔔🪴a🪵🍋🧊🪐', ['Mona Hassan']))->toBe([])
        ->and(contextCodes('mona!hassan+', ['Mona Hassan']))->toBe(['context_word']);
});

it('rejects Arabic names however the letters are typed', function (string $password, string $name) {
    expect(contextCodes($password, [$name]))->toContain('context_word');
})->with([
    'without tashkeel' => ['منى حسن', 'مُنى حَسَن'],
    'alef without hamza' => ['احمد علي', 'أحمد علي'],
    'alef without hamza below' => ['اسلام علي', 'إسلام علي'],
    'yeh for alef maqsura' => ['مصطفي حسن', 'مصطفى حسن'],
    'heh for teh marbuta' => ['فاطمه علي', 'فاطمة علي'],
    'with tatweel' => ['مـنـى حسن', 'منى حسن'],
    'with a right-to-left mark pasted in' => ["\u{200F}منى حسن", 'منى حسن'],
    'names reversed' => ['حسن منى', 'منى حسن'],
    'Arabic-Indic digits in the value' => ['منى1990', 'منى١٩٩٠'],
]);

// ----------------------------------------------------------------------
// Passphrases that only mention the user, accepted by default
// ----------------------------------------------------------------------

it('accepts a passphrase that only mentions a user detail, unless substrings are on', function (string $password, array $words) {
    expect(contextCodes($password, $words))->toBe([])
        ->and(contextCodes($password, $words, substrings: true))->toBe(['context_word']);
})->with([
    'first name inside a sentence' => ['mona walks along the river', ['Mona Hassan']],
    'email domain inside a sentence' => ['example sentences make long passwords', ['mona@example.com']],
    'name plus digits' => ['mona2026xyz', ['Mona Hassan']],
    'name said twice' => ['monamonamona', ['Mona Hassan']],
]);

it('accepts passwords that share nothing with the user', function (string $password, array $words) {
    expect(contextCodes($password, $words, substrings: true))->toBe([]);
})->with([
    'unrelated passphrase' => ['correct horse battery staple', ['Mona Hassan', 'mona@example.com']],
    'short words of the name are ignored' => ['al li ng wu yu', ['Al Hassan']],
    'only the email domain ending' => ['dotcom things here', ['mona@example.com']],
    'empty context values' => ['anything goes here', ['', '   ', '@', '---']],
]);

// ----------------------------------------------------------------------
// Blocklisted passwords in disguise
// ----------------------------------------------------------------------

it('rejects a blocklisted password however it is disguised', function (string $password) {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['password', '12345678']));

    expect($policy->check($password)->codes())->toBe(['blocklisted']);
})->with([
    'capitals' => ['PASSWORD'],
    'leet' => ['p@$$w0rd'],
    'leet in capitals' => ['P@SSW0RD'],
    'fullwidth' => ['ｐａｓｓｗｏｒｄ'],
    'spaces around' => ['  password  '],
    'tab after' => ["password\t"],
    'newline after' => ["password\n"],
    'NBSP around' => ["\u{00A0}password\u{00A0}"],
    'zero-width space inside' => ["pass\u{200B}word"],
    'soft hyphen inside' => ["pass\u{00AD}word"],
    'right-to-left mark before' => ["\u{200F}password"],
    'Arabic-Indic digits' => ['١٢٣٤٥٦٧٨'],
    'Persian digits' => ['۱۲۳۴۵۶۷۸'],
    'fullwidth digits' => ['１２３４５６７８'],
    'zero-width space before the leading spaces' => ["\u{200B} password"],
    'direction mark after the trailing space' => ["password \u{200E}"],
    'byte order mark and a space' => ["\u{FEFF} password"],
    'spacing accent in front' => ["\u{00B4}password"],
]);

it('keeps Latin-1 entries of an older list instead of dropping them', function () {
    $list = new InMemoryBlocklist(["caf\xE9 au lait", "ni\xF1o12345", 'password']);

    expect($list->count())->toBe(3)
        ->and(PasswordPolicy::recommendedWithMfa()->withBlocklist($list)->check('café au lait')->codes())->toBe(['blocklisted']);
});

it('accepts passwords that only contain a blocklisted one', function (string $password) {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['password']));

    expect($policy->check($password)->passed())->toBeTrue();
})->with([
    'inside a sentence' => ['my password is long'],
    'twice' => ['passwordpassword'],
    'with a space inside' => ['pass word'],
    'with a digit added' => ['password1'],
]);

// ----------------------------------------------------------------------
// Length padding
// ----------------------------------------------------------------------

it('does not let padding reach the minimum length', function (string $password) {
    expect(PasswordPolicy::recommended()->withoutScreening()->check($password)->codes())->toBe(['too_short']);
})->with([
    '15 spaces' => [str_repeat(' ', 15)],
    '15 tabs' => [str_repeat("\t", 15)],
    '14 letters and a trailing space' => ['fourteen chars '],
    '14 letters between spaces' => ['  fourteen chars  '],
    '8 letters and 7 zero-width spaces' => ['abcdefgh'.str_repeat("\u{200B}", 7)],
    '13 letters and direction marks' => ['thirteenchars'.str_repeat("\u{200E}", 5)],
]);

it('counts spaces inside the password', function () {
    expect(PasswordPolicy::recommended()->withoutScreening()->check('a b c d e f g h')->passed())->toBeTrue();
});
