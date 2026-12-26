<?php

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Rules\NoCharacterRuns;

it('finds a run anywhere in the password, at 4 by default', function (string $password, bool $rejected) {
    $violation = (new NoCharacterRuns)->check($password);

    expect($violation?->code)->toBe($rejected ? 'character_run' : null);
})->with([
    'rising digits inside' => ['Summer1234!xyzq', true],
    'repeated letters inside' => ['xaaaay-long-pass', true],
    'falling letters inside' => ['my-dcba-password', true],
    'upper case' => ['My-ABCD-password', true],
    'Arabic-Indic digits' => ['pass١٢٣٤word-long', true],
    'any script repeated' => ['كلمةممممسر', true],
    'a letter that folds to two' => ['prefix-ææææ-suffix', true],
    'upper case into punctuation' => ['pass-XYZ[-long-word', true],
    '0 after 9' => ['Qx-7890-windmill', true],
    '9 after 0, falling' => ['Qx-2109-windmill', true],
    'runs of 3 only' => ['student-first-define', false],
    'a step of two' => ['2468-two-four-six', false],
    'Arabic letters next to each other' => ['ابتث-كلمة', false],
]);

it('carries only the minimum, never the run', function () {
    expect((new NoCharacterRuns(5))->check('xx12345xx')?->params)->toBe(['min' => 5]);
});

it('takes a minimum of 3 at the lowest', function () {
    expect((new NoCharacterRuns(3))->check('student')?->code)->toBe('character_run')
        ->and(fn () => new NoCharacterRuns(2))->toThrow(InvalidConfiguration::class, 'character_runs must be at least 3');
});

it('is off by default and runs in the live check when on', function () {
    $policy = unscreened();

    expect($policy->check('Summer1234!long-pass')->passed())->toBeTrue()
        ->and($policy->withCharacterRuns()->checkQuick('Summer1234!long-pass')->codes())->toBe(['character_run'])
        ->and($policy->withCharacterRuns()->withoutCharacterRuns()->check('Summer1234!long-pass')->passed())->toBeTrue();
});

it('is set from the config array', function () {
    expect(PasswordPolicy::fromArray(['character_runs' => '5'])->withoutScreening()->check('aaaa-is-fine-here')->passed())->toBeTrue()
        ->and(PasswordPolicy::fromArray(['character_runs' => 4])->withoutScreening()->check('aaaa-is-not-fine')->codes())->toBe(['character_run'])
        ->and(PasswordPolicy::fromArray(['character_runs' => null])->withoutScreening()->check('aaaa-is-fine-here')->passed())->toBeTrue()
        ->and(fn () => PasswordPolicy::fromArray(['character_runs' => 'four']))->toThrow(InvalidConfiguration::class, 'character_runs')
        ->and(fn () => PasswordPolicy::fromArray(['character_runs' => 2]))->toThrow(InvalidConfiguration::class, 'character_runs');
});
