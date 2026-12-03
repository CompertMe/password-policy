<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * Which form of the password the app hashes, so the history check tries
 * only that form. Set it with PasswordPolicy::withHashedForm().
 */
enum HashedForm: string
{
    /** The app hashes PasswordPolicy::normalize($password), as the README recommends: one form tried. */
    case Nfc = 'nfc';

    /** The app hashes the input as typed: one form tried. */
    case Typed = 'typed';

    /** Not known (the default): the typed, NFC and NFD forms are tried, up to three per hash. */
    case Unknown = 'unknown';
}
