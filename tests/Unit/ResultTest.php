<?php

use CompertMe\PasswordPolicy\Result;
use CompertMe\PasswordPolicy\Violation;

it('passes when there are no violations', function () {
    $result = new Result;

    expect($result->passed())->toBeTrue()
        ->and($result->failed())->toBeFalse()
        ->and($result->codes())->toBe([]);
});

it('turns into JSON an API can return, with params always an object', function () {
    $result = new Result([new Violation('too_short', ['min' => 15]), new Violation('context_word')]);

    expect(json_encode($result))->toBe('{"passed":false,"violations":[{"code":"too_short","params":{"min":15}},{"code":"context_word","params":{}}]}')
        ->and(json_encode(new Result))->toBe('{"passed":true,"violations":[]}');
});

it('lists codes and answers has() when there are violations', function () {
    $result = new Result([new Violation('too_short', ['min' => 15]), new Violation('context_word')]);

    expect($result->failed())->toBeTrue()
        ->and($result->codes())->toBe(['too_short', 'context_word'])
        ->and($result->has('context_word'))->toBeTrue()
        ->and($result->has('breached'))->toBeFalse();
});
