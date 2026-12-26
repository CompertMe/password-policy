<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Blocklists;

use CompertMe\PasswordPolicy\Blocklist;
use CompertMe\PasswordPolicy\CharacterRuns;
use SensitiveParameter;

/**
 * Every password that is, as a whole, one character repeated ("aaaa",
 * "ممممم") or a run of printable ASCII rising or falling by one ("abcd",
 * "4321", and 0 after 9: "7890"), worked out instead of read from a file.
 *
 * Like any blocklist it compares the whole password: "aaaa123" is not on it.
 * For runs inside a password, see PasswordPolicy::withCharacterRuns().
 *
 * It sees only the folded password, so a letter that folds to two
 * ("ææææ" to "aeaeaeae") is not caught; withCharacterRuns() also reads
 * the password as typed and catches it.
 *
 * It doesn't count as screening on its own: pass it with a common-password
 * list or add a breach check, or check() throws.
 */
final class PatternBlocklist implements Blocklist
{
    /** True when the folded value is one run from start to end. */
    public function contains(#[SensitiveParameter] string $password): bool
    {
        return CharacterRuns::isWhole($password);
    }
}
