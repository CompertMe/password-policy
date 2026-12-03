<?php

/*
 * Research area B: normalization and character handling.
 * Covered elsewhere: B1 (PasswordPolicyTest "normalizes to NFC for hashing,
 * and leaves compatibility characters alone").
 */

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\PasswordPolicy;

require_once __DIR__.'/fixtures.php';

test('a password set as NFD logs in when typed as NFC [B2, TDR-002, Bitwarden report]', function () {
    $fixtures = researchFixtures();
    $hash = testHash(PasswordPolicy::normalize($fixtures['nfd']));

    expect(password_verify(PasswordPolicy::normalize($fixtures['nfc']), $hash))->toBeTrue()
        // Without normalize() the same person is locked out.
        ->and(password_verify($fixtures['nfc'], testHash($fixtures['nfd'])))->toBeFalse();
})->group('research');

test('normalize() changes nothing but the Unicode form [B3, TeamPass #4162, plus-to-space reports]', function (string $password) {
    expect(PasswordPolicy::normalize($password))->toBe($password);
})->with([
    'URL-sensitive characters' => [researchFixtures()['urlSensitive']],
    'smart quote' => [researchFixtures()['smartQuotes']],
    'edge spaces and NBSP' => [researchFixtures()['edgeSpaces']],
    'mixed case' => ['MiXeD CaSe PassPhrase'],
    'HTML-like text' => ['&lt;b&gt; & <b> "quoted" \'single\''],
])->group('research');

test('a smart quote makes a different password [B4, WebKit #281058]', function () {
    expect(PasswordPolicy::normalize("it's a long password here"))
        ->not->toBe(PasswordPolicy::normalize("it\u{2019}s a long password here"));
})->group('research');

test('records that a blocklist entry with an apostrophe misses the same password typed with a smart quote [B5, P001-R10]', function () {
    $policy = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(["it's a long password here"]));

    // Probe: today the smart-quote spelling is not caught.
    expect($policy->check("it's a long password here")->codes())->toBe(['blocklisted'])
        ->and($policy->check("it\u{2019}s a long password here")->passed())->toBeTrue()
        ->and(PasswordPolicy::blocklistForm("it\u{2019}s"))->toBe("it\u{2019}s");
})->group('research');

test('records that newlines and tabs are accepted at sign-up and at login [B6, OPNsense #11012]', function (string $password) {
    $policy = unscreened();

    // Probe: kept as typed, so "\n" lost by one channel and kept by another can't be verified.
    expect($policy->check($password)->passed())->toBeTrue()
        ->and($policy->acceptsLoginInput($password))->toBeTrue()
        ->and(PasswordPolicy::normalize($password))->toBe($password);
})->with([
    'trailing LF' => [researchFixtures()['controlsLf']],
    'trailing CRLF' => [researchFixtures()['controlsCrlf']],
    'inner tab' => [researchFixtures()['controlsTab']],
])->group('research');

test('Latin-1 bytes are refused at sign-up and at login [B7, XenForo and SQL Anywhere migrations]', function () {
    $latin1 = researchFixtures()['latin1'];

    expect(unscreened()->check($latin1)->codes())->toBe(['invalid_encoding'])
        ->and(unscreened()->acceptsLoginInput($latin1))->toBeFalse();
})->group('research');

test('normalize() and blocklistForm() give the same exact strings with and without intl [B8, TDR-002]', function (string $input, string $normalized, string $folded) {
    expect(PasswordPolicy::normalize($input))->toBe($normalized)
        ->and(PasswordPolicy::blocklistForm($input))->toBe($folded);
})->with([
    'NFD accent' => ["cafe\u{0301} walks", "caf\u{00E9} walks", 'cafe walks'],
    'smart quote kept' => ["It\u{2019}s OK", "It\u{2019}s OK", "it\u{2019}s ok"],
    'NBSP kept by NFC, a space after folding' => ["\u{00A0}a b\u{00A0}", "\u{00A0}a b\u{00A0}", ' a b '],
    'invisible characters' => ["pass\u{200B}wo\u{200F}rd\u{FEFF}", "pass\u{200B}wo\u{200F}rd\u{FEFF}", 'password'],
    'fullwidth, ligature, dotless i' => ["\u{FF50}\u{FF41}\u{FF53}\u{FF53} \u{FB01}le I\u{0131}", "\u{FF50}\u{FF41}\u{FF53}\u{FF53} \u{FB01}le I\u{0131}", 'pass file ii'],
    'sharp s' => ['Straße', 'Straße', 'strasse'],
    'Arabic hamza and tashkeel' => ["\u{0623}\u{064E}\u{062D}\u{0652}\u{0645}\u{064E}\u{062F}", "\u{0623}\u{064E}\u{062D}\u{0652}\u{0645}\u{064E}\u{062F}", 'احمد'],
    'Arabic look-alikes and tatweel' => ['مصطفى مدرسة محـــمد', 'مصطفى مدرسة محـــمد', 'مصطفي مدرسه محمد'],
    'Arabic-Indic and Persian digits' => ['١٢٣ ۱۲۳', '١٢٣ ۱۲۳', '123 123'],
    'decomposed Hangul' => ["\u{1112}\u{1161}\u{11AB}", "\u{D55C}", "\u{D55C}"],
])->group('research');
