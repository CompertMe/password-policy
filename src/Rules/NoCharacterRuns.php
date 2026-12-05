<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\CharacterRuns;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Text;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * Stricter than NIST, and off unless the app asks: the password must not
 * contain, anywhere, $min or more characters in a row that repeat ("aaaa")
 * or rise or fall by one ("1234", "dcba").
 *
 * Compared after folding, so "ABCD" and Arabic-Indic "١٢٣٤" count. The
 * violation carries only the minimum, never the run, which is part of the password.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class NoCharacterRuns implements Rule
{
    public const CODE = 'character_run';

    public const DEFAULT_MIN = 4;

    /** Below 3, everyday words fail ("ab", "ss"); 1 would fail every password. */
    private const LOWEST_MIN = 3;

    /** Throws when $min is below 3. */
    public function __construct(
        private readonly int $min = self::DEFAULT_MIN,
    ) {
        if ($min < self::LOWEST_MIN) {
            throw new InvalidConfiguration('character_runs must be at least '.self::LOWEST_MIN.", {$min} given.");
        }
    }

    /** Rejects with 'character_run' and the min when the longest run reaches it. */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        // As typed too: folding turns "ææææ" into "aeaeaeae", which is no run.
        $longest = max(CharacterRuns::longest(Text::fold($password)), CharacterRuns::longest($password));

        if ($longest < $this->min) {
            return null;
        }

        return new Violation(self::CODE, ['min' => $this->min]);
    }
}
