<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\BreachCheck;
use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\BreachCheckStatus;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Text;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must not have appeared in known data breaches, according to
 * the given BreachChecker (usually HaveIBeenPwned).
 *
 * The checker gets the NFC form, the one apps are told to hash, so two
 * spellings of the same password always get the same answer. One lookup only.
 *
 * When the checker can't answer, the app's choice decides: Allow lets the
 * password through, Reject refuses it with its own code so the app can say
 * "try again in a moment".
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class NotBreached implements Rule
{
    public const CODE = 'breached';

    public const CODE_UNAVAILABLE = 'breach_check_unavailable';

    /**
     * The outage choice is required; one breach is enough to reject unless the app says otherwise.
     *
     * @param  int  $minOccurrences  Reject only when seen at least this many times
     */
    public function __construct(
        private readonly BreachChecker $checker,
        private readonly OnUnavailable $onUnavailable,
        private readonly int $minOccurrences = 1,
    ) {
        if ($minOccurrences < 1) {
            throw new InvalidConfiguration("Minimum occurrences must be at least 1, {$minOccurrences} given.");
        }
    }

    /** Rejects with 'breached' and the count; on an outage, follows the OnUnavailable choice. */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        return $this->violationFor($this->evaluate($password));
    }

    /**
     * Asks the checker and returns what it found, without deciding anything:
     * Clear or Breached with the count, or Unavailable with the reason.
     * Stores nothing, so one rule can serve many requests.
     */
    public function evaluate(#[SensitiveParameter] string $password): BreachCheck
    {
        try {
            $times = $this->checker->timesBreached(Text::nfc($password));
        } catch (BreachCheckUnavailable $e) {
            return new BreachCheck(BreachCheckStatus::Unavailable, reason: $e->reason, httpStatus: $e->httpStatus);
        }

        $status = $times < $this->minOccurrences ? BreachCheckStatus::Clear : BreachCheckStatus::Breached;

        return new BreachCheck($status, $times);
    }

    /**
     * The violation for an outcome of evaluate(): 'breached' with the count,
     * 'breach_check_unavailable' on an outage with OnUnavailable::Reject, else none.
     *
     * @internal For PasswordPolicy; may change in any release.
     */
    public function violationFor(BreachCheck $outcome): ?Violation
    {
        return match ($outcome->status) {
            BreachCheckStatus::Breached => new Violation(self::CODE, ['times' => $outcome->times ?? 0]),
            BreachCheckStatus::Unavailable => $this->onUnavailable === OnUnavailable::Reject
                ? new Violation(self::CODE_UNAVAILABLE)
                : null,
            default => null,
        };
    }
}
