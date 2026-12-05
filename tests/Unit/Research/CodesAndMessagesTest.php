<?php

/*
 * Research area G: check order, codes and messages.
 * Covered elsewhere: G2 (PasswordPolicyTest "reports every quick violation at once").
 */

use CompertMe\PasswordPolicy\Messages;

require_once __DIR__.'/fixtures.php';

/** @return array<string, string> Code => template, for one shipped language */
function researchTemplates(string $language): array
{
    return require __DIR__."/../../../lang/{$language}.php";
}

/** @return list<string> Every CODE and CODE_* constant in src/Rules */
function researchRuleCodes(): array
{
    $codes = [];

    foreach (glob(__DIR__.'/../../../src/Rules/*.php') as $file) {
        $class = new ReflectionClass('CompertMe\\PasswordPolicy\\Rules\\'.basename($file, '.php'));

        foreach ($class->getConstants() as $name => $value) {
            if ($name === 'CODE' || str_starts_with($name, 'CODE_')) {
                $codes[] = $value;
            }
        }
    }

    sort($codes);

    return $codes;
}

test('broken input that is also too short is reported alone [G1, P001-R8]', function (string $password, string $code) {
    expect(unscreened()->check($password)->codes())->toBe([$code]);
})->with([
    'invalid UTF-8' => ["ab\xFF", 'invalid_encoding'],
    'NUL' => ["a\0b", 'nul_character'],
])->group('research');

test('the built-in codes and their params do not change [G3, P001-R1, TDR-006]', function () {
    $params = array_map(fn ($violation) => array_keys($violation->params), researchLiveViolations());
    ksort($params);

    expect(researchRuleCodes())->toBe(array_keys($params))
        ->and($params)->toBe([
            'blocklisted' => [],
            'breach_check_unavailable' => [],
            'breached' => ['times'],
            'character_run' => ['min'],
            'context_word' => [],
            'invalid_encoding' => [],
            'nul_character' => [],
            'recently_used' => [],
            'too_long' => ['max'],
            'too_many_bytes' => ['max'],
            'too_short' => ['min'],
        ]);
})->group('research');

test('every code has an English and an Arabic template that uses only real params [G4, P001-R25]', function (string $language) {
    $templates = researchTemplates($language);
    $violations = researchLiveViolations();

    foreach (researchRuleCodes() as $code) {
        expect($templates)->toHaveKey($code);
        preg_match_all('/:([A-Za-z_][A-Za-z0-9_]*)/', $templates[$code], $placeholders);

        foreach ($placeholders[1] as $placeholder) {
            expect($violations[$code]->params)->toHaveKey($placeholder);
        }
    }
})->with(['en', 'ar'])->group('research');

test('records that the byte-limit message gives no number [G5, Firebase #8655]', function (string $language) {
    $violation = researchLiveViolations()['too_many_bytes'];
    $message = Messages::for($language)->message($violation);

    // Probe: an Arabic user can't learn that the limit is about 36 letters.
    expect($violation->params)->toBe(['max' => 72])
        ->and(researchTemplates($language)['too_many_bytes'])->not->toContain(':max')
        ->and($message)->not->toMatch('/\d/');
})->with(['en', 'ar'])->group('research');
