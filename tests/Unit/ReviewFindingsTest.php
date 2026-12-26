<?php

use CompertMe\PasswordPolicy\Blocklists\PatternBlocklist;
use CompertMe\PasswordPolicy\PasswordPolicy;

/*
 * Findings from the code review of 2026-12-13. Each test states the behaviour
 * the review asks for, so it fails until its finding is fixed.
 */

it('refuses a password made only of Arabic tatweel, which folding erases (review: tatweel)', function () {
    // fold() drops tatweel, so every blocklist sees "", while MinLength counts 15 characters.
    $policy = PasswordPolicy::recommended()->withBlocklist(new PatternBlocklist)->withoutScreening();

    expect($policy->checkQuick(str_repeat("\u{0640}", 15))->passed())->toBeFalse();
});
