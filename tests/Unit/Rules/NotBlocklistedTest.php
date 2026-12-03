<?php

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Normalizers\LeetSpeak;
use CompertMe\PasswordPolicy\Rules\NotBlocklisted;

beforeEach(function () {
    $this->rule = new NotBlocklisted(new InMemoryBlocklist(['iloveyou123456', 'qwertyuiop1234']));
});

it('rejects a password on the blocklist', function () {
    expect($this->rule->check('ILoveYou123456'))
        ->code->toBe(NotBlocklisted::CODE)
        ->params->toBe([]);
});

it('accepts a password that is not on the blocklist', function () {
    expect($this->rule->check('correct horse battery staple'))->toBeNull();
});

it('misses a leet spelling when no normalizer is given', function () {
    $rule = new NotBlocklisted(new InMemoryBlocklist(['sunshinesunshine']));

    expect($rule->check('$un$h1n3$un$h1n3'))->toBeNull();
});

it('catches a leet spelling with the LeetSpeak normalizer', function () {
    $rule = new NotBlocklisted(new InMemoryBlocklist(['sunshinesunshine']), new LeetSpeak);

    expect($rule->check('$un$h1n3$un$h1n3'))->code->toBe(NotBlocklisted::CODE);
});

it('still checks the password as typed when a normalizer is given', function () {
    // The normalizer turns the digits into letters, so only the original matches.
    $rule = new NotBlocklisted(new InMemoryBlocklist(['iloveyou123456']), new LeetSpeak);

    expect($rule->check('iloveyou123456'))->code->toBe(NotBlocklisted::CODE);
});
