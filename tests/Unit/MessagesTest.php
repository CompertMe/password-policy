<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Messages;
use CompertMe\PasswordPolicy\Result;
use CompertMe\PasswordPolicy\Rules\MaxBytes;
use CompertMe\PasswordPolicy\Rules\MaxLength;
use CompertMe\PasswordPolicy\Rules\MinLength;
use CompertMe\PasswordPolicy\Rules\NoCharacterRuns;
use CompertMe\PasswordPolicy\Rules\NoContextWords;
use CompertMe\PasswordPolicy\Rules\NoNulCharacter;
use CompertMe\PasswordPolicy\Rules\NotBlocklisted;
use CompertMe\PasswordPolicy\Rules\NotBreached;
use CompertMe\PasswordPolicy\Rules\NotRecentlyUsed;
use CompertMe\PasswordPolicy\Rules\ValidEncoding;
use CompertMe\PasswordPolicy\Violation;

/** Every code a built-in rule can return. */
function builtInCodes(): array
{
    return [
        MinLength::CODE,
        MaxLength::CODE,
        MaxBytes::CODE,
        ValidEncoding::CODE,
        NoNulCharacter::CODE,
        NotBlocklisted::CODE,
        NoContextWords::CODE,
        NoCharacterRuns::CODE,
        NotRecentlyUsed::CODE,
        NotBreached::CODE,
        NotBreached::CODE_UNAVAILABLE,
    ];
}

it('ships English and Arabic', function () {
    expect(Messages::available())->toBe(['ar', 'en']);
});

it('has a message for every built-in code, plus the fallback, in every language', function (string $language) {
    $templates = require __DIR__."/../../lang/{$language}.php";

    expect(array_keys($templates))->toEqualCanonicalizing([...builtInCodes(), Messages::FALLBACK]);
})->with(fn () => Messages::available());

it('fills in the params', function () {
    expect(Messages::for('en')->message(new Violation('too_short', ['min' => 15])))
        ->toBe("The password must be at least 15 characters long. Spaces at the start or end don't count.")
        ->and(Messages::for('ar')->message(new Violation('too_long', ['max' => 128])))
        ->toBe('يجب ألا يزيد عدد أحرف كلمة المرور على 128.');
});

it('uses the fallback for a code it does not know', function () {
    expect(Messages::for('en')->message(new Violation('company_name')))->toBe('This password is not allowed.');
});

it('returns one message per violation, in order', function () {
    $result = new Result([new Violation('too_short', ['min' => 15]), new Violation('context_word')]);

    expect(Messages::for('ar')->all($result))->toBe([
        'يجب ألا يقل عدد أحرف كلمة المرور عن 15. لا تُحتسب المسافات في أولها أو آخرها.',
        'كلمة المرور قريبة جدًا من اسمك أو بريدك الإلكتروني أو بياناتك الشخصية، أو من اسم مرتبط بهذه الخدمة.',
    ]);
});

it('returns no messages for a password that passed', function () {
    expect(Messages::for('en')->all(new Result))->toBe([]);
});

it('finds the language for locales in every common shape', function (string $locale, string $starts) {
    expect(Messages::for($locale)->message(new Violation('too_short', ['min' => 15])))->toStartWith($starts);
})->with([
    'en' => ['en', 'The password'],
    'EN' => ['EN', 'The password'],
    'en_GB' => ['en_GB', 'The password'],
    'en-US' => ['en-US', 'The password'],
    'ar_EG' => ['ar_EG', 'يجب'],
    'ar-SA' => ['ar-SA', 'يجب'],
    'AR' => ['AR', 'يجب'],
]);

it('refuses a language it does not ship', function () {
    Messages::for('fr');
})->throws(InvalidConfiguration::class, "No built-in password messages for 'fr'. Available: ar, en.");

it('refuses locales it cannot map to a shipped file, including paths', function (string $locale) {
    expect(fn () => Messages::for($locale))->toThrow(InvalidConfiguration::class);
})->with(['', 'zh-Hant-TW', 'arabic', '../composer', '../en', 'en/../../composer']);

it('lets the app replace or add messages without changing the original', function () {
    $base = Messages::for('en');
    $custom = $base->withOverrides([
        'too_short' => 'Use :min characters or more.',
        'company_name' => 'Leave the company name out.',
    ]);

    expect($custom->message(new Violation('too_short', ['min' => 12])))->toBe('Use 12 characters or more.')
        ->and($custom->message(new Violation('company_name')))->toBe('Leave the company name out.')
        ->and($base->message(new Violation('company_name')))->toBe('This password is not allowed.');
});

it('accepts a whole custom language', function () {
    $french = Messages::from(['too_short' => 'Au moins :min caractères.', '*' => 'Mot de passe refusé.']);

    expect($french->message(new Violation('too_short', ['min' => 15])))->toBe('Au moins 15 caractères.')
        ->and($french->message(new Violation('breached')))->toBe('Mot de passe refusé.');
});

it('requires a fallback in a custom language', function () {
    Messages::from(['too_short' => 'Au moins :min caractères.']);
})->throws(InvalidConfiguration::class, "'*' fallback");

it('refuses templates that are not non-empty strings', function (array $templates) {
    expect(fn () => Messages::for('en')->withOverrides($templates))->toThrow(InvalidConfiguration::class);
})->with([
    'empty template' => [['too_short' => '']],
    'not a string' => [['too_short' => 15]],
    'numeric key' => [['Too short']],
]);

it('replaces whole placeholder names only, once, and leaves unknown ones as written', function (string $template, array $params, string $expected) {
    expect(Messages::from(['*' => $template])->message(new Violation('x', $params)))->toBe($expected);
})->with([
    // ":min" used to eat the start of ":minimum" when only min was given.
    'a shorter name is not part of a longer one' => [':min / :minimum', ['min' => 1], '1 / :minimum'],
    'a param value holding a placeholder is not replaced again' => [':min / :label', ['min' => '01', 'label' => 'Keep :min'], '01 / Keep :min'],
    'unused params are ignored' => [':min', ['min' => 15, 'extra' => 'x'], '15'],
    'a colon not followed by a name stays' => ['Time: 10:30', [], 'Time: 10:30'],
]);

it('keeps its templates when a value passed by reference changes later', function () {
    $template = 'Original';
    $messages = Messages::from(['*' => &$template]);
    $copy = $messages->withOverrides(['other' => 'New']);
    $template = 'Changed outside';

    expect($messages->message(new Violation('x')))->toBe('Original')
        ->and($copy->message(new Violation('x')))->toBe('Original');
});

it('keeps duplicate violations and their params, in order', function () {
    $result = new Result([
        new Violation('too_short', ['min' => 2]),
        new Violation('context_word'),
        new Violation('too_short', ['min' => 3]),
    ]);

    expect($result->codes())->toBe(['too_short', 'context_word', 'too_short'])
        ->and(Messages::from(['too_short' => 'min :min', '*' => 'other'])->all($result))->toBe(['min 2', 'other', 'min 3']);
});

it('puts any number into the Arabic length messages without changing the sentence', function (int $number) {
    $messages = Messages::for('ar');

    expect($messages->message(new Violation('too_short', ['min' => $number])))
        ->toBe("يجب ألا يقل عدد أحرف كلمة المرور عن {$number}. لا تُحتسب المسافات في أولها أو آخرها.")
        ->and($messages->message(new Violation('too_long', ['max' => $number])))
        ->toBe("يجب ألا يزيد عدد أحرف كلمة المرور على {$number}.");
})->with([1, 2, 3, 11, 15, 100, 128]);

it('replaces the longest placeholder first', function () {
    $messages = Messages::from(['*' => ':min / :minimum']);

    expect($messages->message(new Violation('x', ['min' => 1, 'minimum' => 2])))->toBe('1 / 2');
});
