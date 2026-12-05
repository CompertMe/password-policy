<?php

/*
 * Shared edge cases for the research tests (research-test-ideas.md, section 2).
 * Every value is built in code, so no invisible character is pasted in here.
 * Synthetic values only; the leak tests look for RESEARCH_MARKER.
 */

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;

const RESEARCH_MARKER = 'SECRET-MARKER-7f3a';

/** @return array<string, string> Name => value */
function researchFixtures(): array
{
    $pad = ' walks along the quiet river';
    $tail = "s 100% + me & you = \"#1\" \\ ok and more";

    return [
        'ascii72' => str_repeat('a', 72),
        'ascii73' => str_repeat('a', 73),
        'arabic36' => str_repeat('ب', 36),
        'arabic37' => str_repeat('ب', 37),
        'emoji18' => str_repeat("\u{1F600}", 18),
        'emoji19' => str_repeat("\u{1F600}", 19),
        'nfc' => "caf\u{00E9}".$pad,
        'nfd' => "cafe\u{0301}".$pad,
        'urlSensitive' => "it'".$tail,
        'smartQuotes' => "it\u{2019}".$tail,
        'edgeSpaces' => "  \u{00A0}a quiet long passphrase\u{00A0}  ",
        'invisible' => "pass\u{200B}wo\u{200F}rd\u{FEFF} on a long road",
        'controlsLf' => "correct horse battery staple\n",
        'controlsCrlf' => "correct horse battery staple\r\n",
        'controlsTab' => "correct horse\tbattery staple",
        'nul' => "secret\0anything-long-enough",
        'latin1' => "p\xE4sswort-long-enough-here",
        'compat' => "\u{FF50}\u{FF41}\u{FF53}\u{FF53}\u{FF57}\u{FF4F}\u{FF52}\u{FF44} \u{FB01}le \u{0131} long enough",
        // 30 Arabic letters, 33 Latin letters and one emoji: 64 characters, 97 bytes.
        'longUnicode' => str_repeat('ك', 30).str_repeat('a', 33)."\u{1F600}",
        'marker' => RESEARCH_MARKER.' long passphrase',
    ];
}

/**
 * Arabic spellings people treat as the same word (P001-R10): typed => the plain entry.
 *
 * @return array<string, array{string, string}>
 */
function researchArabicVariants(): array
{
    return [
        'hamza on alef' => ['أحمد', 'احمد'],
        'tashkeel' => ["\u{0623}\u{064E}\u{062D}\u{0652}\u{0645}\u{064E}\u{062F}", 'احمد'],
        'alef maqsura' => ['مصطفى', 'مصطفي'],
        'teh marbuta' => ['مدرسة', 'مدرسه'],
        'tatweel' => ['محـــمد', 'محمد'],
        'Arabic-Indic digits' => ['١٢٣٤٥٦', '123456'],
        'Persian digits' => ['۱۲۳۴۵۶', '123456'],
    ];
}

/** A policy with every quick rule switched on, for property and leak tests. */
function researchFullPolicy(): PasswordPolicy
{
    return PasswordPolicy::recommendedWithMfa()
        ->withHashAlgorithm('bcrypt')
        ->withBlocklist(new InMemoryBlocklist(['password', 'احمد', 'correct horse battery staple']))
        ->withBreachCheck(spyBreachChecker(), OnUnavailable::Allow)
        ->withContextWords(['Acme Rockets']);
}

/** A seeded random string of valid UTF-8, from scripts and characters known to cause trouble. */
function researchRandomUnicode(int $characters): string
{
    $ranges = [
        [0x20, 0x7E], [0xA0, 0xFF], [0x100, 0x17F], [0x300, 0x36F], [0x600, 0x6FF],
        [0x1100, 0x11FF], [0xAC00, 0xD7A3], [0x4E00, 0x4E80], [0x1F600, 0x1F64F],
        [0xFF01, 0xFF5E], [0x200B, 0x200F], [0x2028, 0x202E], [0xFB00, 0xFB06],
        [0x0130, 0x0131], [0x1E9E, 0x1E9E], [0x0390, 0x03CE], [0x0400, 0x045F],
    ];
    $text = '';

    for ($i = 0; $i < $characters; $i++) {
        [$low, $high] = $ranges[mt_rand(0, count($ranges) - 1)];
        $text .= mb_chr(mt_rand($low, $high), 'UTF-8');
    }

    return $text;
}

/** A seeded random byte string, often not valid UTF-8. */
function researchRandomBytes(int $bytes): string
{
    $text = '';

    for ($i = 0; $i < $bytes; $i++) {
        $text .= chr(mt_rand(0, 255));
    }

    return $text;
}

/**
 * 500 seeded inputs: random bytes, random Unicode and joined fixtures (section K).
 *
 * @return list<string>
 */
function researchRandomInputs(): array
{
    mt_srand(20261203);
    $fixtures = array_values(researchFixtures());
    $inputs = [];

    foreach (range(1, 500) as $i) {
        $inputs[] = match ($i % 3) {
            0 => researchRandomBytes(mt_rand(1, 90)),
            1 => researchRandomUnicode(mt_rand(1, 80)),
            default => $fixtures[mt_rand(0, count($fixtures) - 1)].$fixtures[mt_rand(0, count($fixtures) - 1)],
        };
    }

    return $inputs;
}

/**
 * One live violation for every built-in code, produced by the policy itself.
 *
 * @return array<string, Violation> Code => violation
 */
function researchLiveViolations(): array
{
    $found = [];
    $collect = function (array $violations) use (&$found) {
        foreach ($violations as $violation) {
            $found[$violation->code] ??= $violation;
        }
    };

    $bcrypt = unscreened()->withHashAlgorithm('bcrypt');
    $collect($bcrypt->check('short')->violations());
    $collect($bcrypt->check(str_repeat('a', 129))->violations());
    $collect($bcrypt->check(str_repeat('a', 73))->violations());
    $collect($bcrypt->check("ab\0cdefghijklmnopq")->violations());
    $collect($bcrypt->check("abcdefghijklmnopq\xFF")->violations());
    $collect(PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['mona hassan lives here']))
        ->check('mona hassan lives here', new UserContext(words: ['Mona Hassan lives here']))->violations());
    $collect(unscreened()->check(GOOD, new UserContext(hashes: [testHash(GOOD)]))->violations());
    $collect(unscreened()->withCharacterRuns()->check('a long passphrase 1234')->violations());
    $collect(unscreened()->withBreachCheck(spyBreachChecker(times: 3), OnUnavailable::Reject)->check(GOOD)->violations());
    $collect(unscreened()->withBreachCheck(spyBreachChecker(down: true), OnUnavailable::Reject)->check(GOOD)->violations());

    return $found;
}
