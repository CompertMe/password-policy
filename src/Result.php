<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

/**
 * The outcome of checking one password against a policy.
 */
final class Result implements \JsonSerializable
{
    private readonly BreachCheck $breachCheck;

    /**
     * No violations means the password passed. The breach outcome defaults to
     * NotConfigured.
     *
     * @param  list<Violation>  $violations
     */
    public function __construct(
        private readonly array $violations = [],
        ?BreachCheck $breachCheck = null,
    ) {
        $this->breachCheck = $breachCheck ?? new BreachCheck(BreachCheckStatus::NotConfigured);
    }

    /**
     * What the breach check found, for the server's logs: not configured, not
     * run, clear, breached, or unavailable with the reason. Not part of
     * toArray() or the JSON.
     */
    public function breachCheck(): BreachCheck
    {
        return $this->breachCheck;
    }

    /** True when no rule rejected the password. */
    public function passed(): bool
    {
        return $this->violations === [];
    }

    /** True when at least one rule rejected the password. */
    public function failed(): bool
    {
        return ! $this->passed();
    }

    /**
     * Every violation with its params, e.g. to build messages.
     *
     * @return list<Violation>
     */
    public function violations(): array
    {
        return $this->violations;
    }

    /**
     * Just the codes, in the order the rules ran (e.g. ['too_short', 'context_word']).
     *
     * @return list<string>
     */
    public function codes(): array
    {
        return array_map(fn (Violation $violation) => $violation->code, $this->violations);
    }

    /** True when a rule rejected the password with this code. */
    public function has(string $code): bool
    {
        return in_array($code, $this->codes(), true);
    }

    /**
     * For an API response: whether it passed and each violation's code and
     * params, e.g. {"passed":false,"violations":[{"code":"too_short","params":{"min":15}}]}.
     * Params are always an object, even when empty.
     *
     * @return array{passed: bool, violations: list<array{code: string, params: object}>}
     */
    public function toArray(): array
    {
        return [
            'passed' => $this->passed(),
            'violations' => array_map(
                fn (Violation $violation) => ['code' => $violation->code, 'params' => (object) $violation->params],
                $this->violations,
            ),
        ];
    }

    /** json_encode($result) gives toArray(), instead of an empty object. */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
