<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Normalizers\LeetSpeak;
use CompertMe\PasswordPolicy\Rules\NoContextWords;
use CompertMe\PasswordPolicy\UserContext;

function words(string|null ...$values): UserContext
{
    return new UserContext(words: $values);
}

// ----------------------------------------------------------------------
// Whole password (default)
// ----------------------------------------------------------------------

it('rejects a password equal to a whole value, ignoring case, spaces and punctuation', function (string $password) {
    expect((new NoContextWords)->check($password, words('Mona Hassan')))->code->toBe(NoContextWords::CODE);
})->with(['Mona Hassan', 'MONAHASSAN', 'mona.hassan', 'mona_hassan!', ' mona hassan ']);

it('rejects a password equal to one word of a value', function (string $password) {
    expect((new NoContextWords)->check($password, words('Mona Hassan', 'mona.k@example.com')))->not->toBeNull();
})->with(['hassan', 'Hassan!', 'example']);

it('rejects the part of an email before the @, however it is punctuated', function (bool $substrings, string $password) {
    expect((new NoContextWords(4, $substrings))->check($password, words('mona.k.hassan@example.com')))->not->toBeNull();
})->with([
    'default' => false,
    'substrings' => true,
])->with(['mona.k.hassan', 'monakhassan', 'MONA_K_HASSAN', 'mona.k.hassan@example.com']);

it('accepts a passphrase that only contains a user word', function (string $password) {
    expect((new NoContextWords)->check($password, words('Mona Hassan', 'info@example.com')))->toBeNull();
})->with([
    'a name inside' => 'mona walks along the river',
    'the email domain inside' => 'example sentences make long passwords',
    'a word that starts like one' => 'information is a long word here',
]);

it('ignores words shorter than the minimum', function () {
    expect((new NoContextWords)->check('ali', words('Ali Omar')))->toBeNull()
        ->and((new NoContextWords(3))->check('ali', words('Ali Omar')))->not->toBeNull();
});

it('reads leet speak only with the LeetSpeak normalizer', function () {
    expect((new NoContextWords)->check('h4$$an', words('Hassan')))->toBeNull()
        ->and((new NoContextWords(4, false, [], new LeetSpeak))->check('h4$$an', words('Hassan')))->not->toBeNull();
});

it('matches fullwidth and decomposed spellings of the same word', function () {
    expect((new NoContextWords)->check('ｈａｓｓａｎ', words('Hassan')))->not->toBeNull()
        ->and((new NoContextWords)->check("rene\u{0301}", words('René')))->not->toBeNull();
});

it('works with Arabic names', function () {
    expect((new NoContextWords)->check('الشريف', words('منى حسن الشريف')))->not->toBeNull();
});

it('keeps numeric words working', function () {
    expect((new NoContextWords)->check('2026', words('Acme 2026')))->not->toBeNull();
});

it('accepts anything when the app passes no words', function (UserContext $context) {
    expect((new NoContextWords)->check('mona hassan', $context))->toBeNull();
})->with(fn () => [new UserContext, words(null, '', '   ')]);

// ----------------------------------------------------------------------
// Substrings (opt-in)
// ----------------------------------------------------------------------

it('rejects a word anywhere in the password when substrings are on', function (string $password) {
    expect((new NoContextWords(4, true))->check($password, words('Mona Hassan')))->code->toBe(NoContextWords::CODE);
})->with([
    'at the start' => 'Mona-is-a-long-passphrase',
    'in the middle' => 'my name is HASSAN and I like tea',
    'at the end' => 'a long passphrase by mona',
    'with digits' => 'mona2026xyz',
]);

it('still accepts a passphrase without any user word when substrings are on', function () {
    expect((new NoContextWords(4, true))->check('correct horse battery staple', words('Mona Hassan')))->toBeNull();
});

it('finds numeric and Arabic words inside the password when substrings are on', function () {
    expect((new NoContextWords(4, true))->check('my secret 2026 passphrase', words('Acme 2026')))->not->toBeNull()
        ->and((new NoContextWords(4, true))->check('كلمة سر الشريف الطويلة', words('منى حسن الشريف')))->not->toBeNull();
});

it('compares a whole value even when all its words are short', function (bool $substrings) {
    expect((new NoContextWords(4, $substrings))->check('Al Li Ng Wu Yu Yi', words('Al Li Ng Wu Yu Yi')))->not->toBeNull();
})->with(['default' => false, 'substrings' => true]);

it('rejects in substring mode everything the default rejects', function (string $password) {
    expect((new NoContextWords(4, true))->check($password, words('Mona Hassan')))->not->toBeNull();
})->with(['m.o.n.a h.a.s.s.a.n', 'h.a.s.s.a.n', 'MONA-HASSAN']);

it('ignores a value with no letters or digits', function () {
    expect((new NoContextWords)->check('!!!', words('!!!', '---')))->toBeNull();
});

it('refuses a minimum word length below 1', function () {
    new NoContextWords(0);
})->throws(InvalidConfiguration::class);
