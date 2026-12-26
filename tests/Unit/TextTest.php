<?php

use CompertMe\PasswordPolicy\Text;

// ----------------------------------------------------------------------
// fold(): the form every comparison uses
// ----------------------------------------------------------------------

it('folds spellings people treat as the same text to one form', function (string $a, string $b) {
    expect(Text::fold($a))->toBe(Text::fold($b));
})->with([
    'upper and lower case' => ['PassWord', 'password'],
    'fullwidth letters' => ['ｐａｓｓｗｏｒｄ', 'password'],
    'fullwidth digits' => ['１２３４', '1234'],
    'ligature fi' => ['ﬁne', 'fine'],
    'composed and decomposed é' => ["caf\u{00E9}", "cafe\u{0301}"],
    'accent typed or not' => ['José García', 'jose garcia'],
    'German sharp s' => ['Straße', 'strasse'],
    'Turkish dotted capital I' => ['İSMAİL', 'ismail'],
    'Turkish dotless i' => ['YILMAZ', 'Yılmaz'],
    'Arabic alef with hamza above' => ['أحمد', 'احمد'],
    'Arabic alef with hamza below' => ['إسلام', 'اسلام'],
    'Arabic alef with madda' => ['آمنة', 'امنه'],
    'Arabic alef maqsura and yeh' => ['مصطفى', 'مصطفي'],
    'Arabic teh marbuta and heh' => ['فاطمة', 'فاطمه'],
    'Arabic tashkeel' => ['مُنَى', 'منى'],
    'Arabic tatweel' => ['مـنـى', 'منى'],
    'Arabic-Indic digits' => ['١٢٣٤٥٦٧٨٩٠', '1234567890'],
    'Persian digits' => ['۱۲۳۴۵۶۷۸۹۰', '1234567890'],
    'zero-width space' => ["pass\u{200B}word", 'password'],
    'zero-width joiner' => ["pass\u{200D}word", 'password'],
    'soft hyphen' => ["pass\u{00AD}word", 'password'],
    'right-to-left mark' => ["\u{200F}password", 'password'],
    'left-to-right mark' => ["password\u{200E}", 'password'],
    'byte order mark' => ["\u{FEFF}password", 'password'],
]);

it('folds more spellings that name the same person', function (string $a, string $b) {
    expect(Text::fold($a))->toBe(Text::fold($b));
})->with([
    'halfwidth katakana with a voicing mark' => ['ｶﾞ', 'ガ'],
    'Persian yeh' => ['علی', 'علي'],
    'Persian keheh' => ['کتاب', 'كتاب'],
    'alef wasla' => ['ٱلله', 'الله'],
    'Polish ł' => ['Łukasz', 'lukasz'],
    'Danish ø' => ['Søren', 'soren'],
    'Croatian đ' => ['Đorđe', 'dorde'],
    'ae ligature' => ['Æsir', 'aesir'],
    'Greek capitals, final sigma and tonos' => ['ΚΩΔΙΚΌΣ', 'κωδικός'],
    'Arabic presentation form' => ["\u{FEFB}", 'لا'],
    'variation selector' => ["pass\u{FE0F}word", 'password'],
    'combining grapheme joiner' => ["pass\u{034F}word", 'password'],
    'Hangul filler' => ["pass\u{3164}word", 'password'],
]);

// Round 1 tester report, 2026-12-03: stripping every combining mark merged these.
it('keeps marks that are letters in their own script', function (string $a, string $b) {
    expect(Text::fold($a))->not->toBe(Text::fold($b));
})->with([
    'Japanese voicing: papa and haha' => ['パパ', 'ハハ'],
    'Japanese voicing: gakkou and kakkou' => ['がっこう', 'かっこう'],
    'Hindi vowel sign' => ['कुल', 'कल'],
    'Hindi virama' => ['क्ष', 'कष'],
    'Thai vowel' => ['กิน', 'กน'],
    'Thai tone mark' => ['ม้า', 'มา'],
]);

it('never folds two different broken inputs to the same text', function () {
    expect(Text::fold("a\xFF"))->not->toBe(Text::fold("b\xFF"))
        ->and(Text::fold("abc\xFF"))->not->toBe('');
});

it('keeps texts apart that are really different', function (string $a, string $b) {
    expect(Text::fold($a))->not->toBe(Text::fold($b));
})->with([
    'a space inside' => ['pass word', 'password'],
    'NBSP inside is still a space' => ["pass\u{00A0}word", 'password'],
    'different letters' => ['password', 'passward'],
    'Arabic seen and sheen' => ['سمس', 'شمش'],
    'Cyrillic look-alike is not folded' => ["p\u{0430}ssword", 'password'],
]);

it('gives the same answer when folded twice', function (string $text) {
    expect(Text::fold(Text::fold($text)))->toBe(Text::fold($text));
})->with(['PassWord', 'ｐａｓｓ', 'José', 'İSMAİL', 'Straße', 'أحمد مُنَى', '١٢٣', "a\u{200B}b", 'ﬁne', '한국어', 'ガギグ']);

it('folds plain ASCII exactly as the full Unicode path would', function () {
    // The ASCII fast path skips normalization; both paths must agree on every printable character.
    $ascii = implode('', array_map('chr', range(32, 126)));

    expect(Text::fold($ascii))->toBe(mb_convert_case($ascii, MB_CASE_FOLD, 'UTF-8'));
});

it('leaves invalid UTF-8 alone instead of failing', function () {
    expect(Text::fold("abc\xFF"))->toBeString()
        ->and(Text::nfc("abc\xFF"))->toBe("abc\xFF");
});

// ----------------------------------------------------------------------
// length() and visibleLength()
// ----------------------------------------------------------------------

it('counts characters after NFC', function (string $text, int $length) {
    expect(Text::length($text))->toBe($length);
})->with([
    'ASCII' => ['password', 8],
    'Arabic' => ['كلمة', 4],
    'decomposed é counts once' => ["e\u{0301}", 1],
    'emoji is one code point' => ['🔒', 1],
    'empty' => ['', 0],
]);

it('leaves invisible characters and outer spaces out of the visible length', function (string $text, int $length) {
    expect(Text::visibleLength($text))->toBe($length);
})->with([
    'plain' => ['password', 8],
    'spaces at both ends' => ['  password  ', 8],
    'spaces inside count' => ['pass word', 9],
    'only spaces' => ['               ', 0],
    'only tabs and newlines' => ["\t\t\n\n", 0],
    'NBSP padding' => ["\u{00A0}password\u{00A0}", 8],
    'zero-width spaces' => ["password\u{200B}\u{200B}\u{200B}", 8],
    'direction marks' => ["\u{200F}abc\u{200E}", 3],
    'Arabic with spaces' => [' كلمة سر ', 7],
]);

it('counts nothing that has no visible form', function (string $text, int $length) {
    expect(Text::visibleLength($text))->toBe($length);
})->with([
    'variation selectors only' => [str_repeat("\u{FE0F}", 15), 0],
    'letters and variation selectors' => ['abc'.str_repeat("\u{FE0F}", 12), 3],
    'combining grapheme joiners' => ['abc'.str_repeat("\u{034F}", 12), 3],
    'Hangul fillers' => [str_repeat("\u{3164}", 15), 0],
    'tag characters' => ['abc'.str_repeat("\u{E0041}", 12), 3],
    'blank braille pattern' => [str_repeat("\u{2800}", 15), 0],
    'a word and tatweels' => ['محمد'.str_repeat("\u{0640}", 11), 4],
    'a word and tatweel presentation forms' => ['محمد'.str_repeat("\u{FE71}\u{FE77}\u{FCF2}", 4), 4],
    'a word and Arabic marks drawn on a space' => ['محمد'.str_repeat("\u{FE70}\u{FE7E}\u{FC60}", 4), 4],
    'only marks PCRE may not know' => [str_repeat("\u{1AD0}", 15), 0],
    'a word and marks on tatweels' => ['محمد'.str_repeat("\u{0640}\u{064E}", 11), 4],
    'spaces between tatweels' => ["\u{0640}a\u{0640}".str_repeat(' ', 14)."\u{0640}", 1],
    'spaces before a mark with no letter' => ['a'.str_repeat(' ', 14)."\u{0301}", 1],
    'letters with a tatweel inside' => ['كلمـة', 4],
    'lone combining marks' => [str_repeat("\u{0301}", 15), 0],
    'control characters' => ['abc'.str_repeat("\x01", 12), 3],
    'an accent on a letter still counts once' => ["e\u{0301}", 1],
]);

it('grows with NFC where NFC makes text longer', function () {
    // U+1D160 (a musical note) and U+0958 (a Devanagari letter) decompose under NFC.
    expect(Text::length("\u{1D160}"))->toBe(3)
        ->and(Text::length("\u{0958}"))->toBe(2);
});

it('trims long runs of spaces in linear time', function () {
    // The old regular expression took seconds here and returned 0 past a million spaces.
    $start = microtime(true);
    $length = Text::visibleLength('a'.str_repeat(' ', 20000).'b');

    expect($length)->toBe(20002)
        ->and(microtime(true) - $start)->toBeLessThan(0.5);
});

it('trims a megabyte of text without copying it character by character', function () {
    // Splitting into an array of characters once cost about 80 bytes of memory per character.
    $text = ' '.str_repeat('a', 1_000_000).' ';
    $before = memory_get_usage();
    $trimmed = Text::trim($text);

    expect(strlen($trimmed))->toBe(1_000_000)
        ->and(memory_get_usage() - $before)->toBeLessThan(4 * 1024 * 1024);
});

it('trims every kind of whitespace from both ends only', function () {
    expect(Text::trim(" \t\u{00A0}\u{3000}pass word\n\u{2003}"))->toBe('pass word');
});

it('measures and trims invalid UTF-8 byte by byte, never as empty text', function () {
    expect(Text::visibleLength(" \xFFab\xFE "))->toBe(4)
        ->and(Text::trim(" \xFFab\xFE "))->toBe("\xFFab\xFE");
});
