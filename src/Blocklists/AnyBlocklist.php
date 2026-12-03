<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Blocklists;

use CompertMe\PasswordPolicy\Blocklist;
use SensitiveParameter;

/**
 * Several blocklists read as one: a value is on it when any of them has it.
 * PasswordPolicy::withBlocklist($a, $b, …) builds this for you.
 *
 * Lists are asked in order and the search stops at the first hit, so a lazy
 * FileBlocklist further down may not be read on every check.
 *
 * @internal Not part of the public API; may change in any release.
 */
final class AnyBlocklist implements Blocklist
{
    /** @var list<Blocklist> */
    private readonly array $blocklists;

    /** At least one list, so the type alone guarantees there is something to check. */
    public function __construct(Blocklist $first, Blocklist ...$more)
    {
        $this->blocklists = [$first, ...$more];
    }

    /**
     * The lists, in order; PasswordPolicy::warmUp() loads each one.
     *
     * @return list<Blocklist>
     */
    public function lists(): array
    {
        return $this->blocklists;
    }

    /** True as soon as one list has the value. */
    public function contains(#[SensitiveParameter] string $password): bool
    {
        foreach ($this->blocklists as $blocklist) {
            if ($blocklist->contains($password)) {
                return true;
            }
        }

        return false;
    }
}
