<?php

/*
 * English messages, one per violation code. ":name" is replaced with the
 * violation's param of that name. "*" is used for any code not listed here,
 * such as an app's own rule.
 */

return [
    'too_short' => 'The password must be at least :min characters long. Spaces at the start or end don\'t count.',
    'too_long' => 'The password must be at most :max characters long.',
    'too_many_bytes' => 'The password is too long for this system. Please use a shorter one.',
    'nul_character' => 'The password contains a hidden control character. Please type it again.',
    'invalid_encoding' => 'The password contains characters that could not be read. Please type it again.',
    'blocklisted' => 'This password is on a list of passwords that are easy to guess. Please choose a different one.',
    'context_word' => 'The password is too close to your name, email or other personal details, or to a name tied to this service.',
    'character_run' => 'The password has :min or more repeated or sequential characters in a row. Please choose a different one.',
    'recently_used' => 'You have used this password recently. Please choose a new one.',
    'breached' => 'This password has appeared in a known data breach. Please choose a different one.',
    'breach_check_unavailable' => 'We could not check this password right now. Please try again in a moment.',
    '*' => 'This password is not allowed.',
];
