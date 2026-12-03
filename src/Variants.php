<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use SensitiveParameter;

/**
 * The forms of a password a rule compares: the folded password (NFKC, lower
 * case), then one version per normalizer applied to it, without repeats.
 *
 * The folded password always comes first and is never replaced, because a
 * normalizer can damage it (LeetSpeak turns real digits into letters).
 *
 * @internal Not part of the public API; may change in any release.
 */
final class Variants
{
    /** @var list<Normalizer> */
    private readonly array $normalizers;

    /** With no normalizers, of() returns only the folded password. */
    public function __construct(Normalizer ...$normalizers)
    {
        $this->normalizers = $normalizers;
    }

    /**
     * The folded password first, then each normalizer's version of it, with duplicates removed.
     *
     * @return list<string>
     */
    public function of(#[SensitiveParameter] string $password): array
    {
        $folded = Text::fold($password);
        $variants = [$folded];

        // A normalizer's output is folded again, so a custom swap to "A" still
        // reaches a blocklist as the documented lower-case form.
        foreach ($this->normalizers as $normalizer) {
            $variants[] = Text::fold($normalizer->normalize($folded));
        }

        return array_values(array_unique($variants));
    }
}
