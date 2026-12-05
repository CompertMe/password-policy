<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\Blocklist;
use CompertMe\PasswordPolicy\Normalizer;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Text;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Variants;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must not be on the given blocklist.
 *
 * The whole password is compared, never a part of it: NIST SP 800-63B rev 4
 * asks verifiers to check the entire value, so "password" is rejected but
 * "my password is a long sentence" is not.
 *
 * With normalizers, each normalized version is checked too, so "p@ssw0rd"
 * is caught by a list that holds "password".
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class NotBlocklisted implements Rule
{
    public const CODE = 'blocklisted';

    private readonly Variants $variants;

    /** Normalizers are optional; without them only the password as typed is checked. */
    public function __construct(
        private readonly Blocklist $blocklist,
        Normalizer ...$normalizers,
    ) {
        $this->variants = new Variants(...$normalizers);
    }

    /**
     * Rejects when the password, or any normalized spelling of it, is on the
     * list. Leading and trailing spaces are also tried without, so " password "
     * can't slip past "password". Nothing else is changed: hashing still sees every space.
     */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        // Folded first, so invisible characters and spacing accents next to the
        // spaces are gone before the spaces are trimmed. Each distinct form is
        // looked up once, which matters for a list stored in a database.
        $forms = array_unique([
            ...$this->variants->of($password),
            ...$this->variants->of(Text::trim(Text::fold($password))),
        ]);

        foreach ($forms as $form) {
            if ($this->blocklist->contains($form)) {
                return new Violation(self::CODE);
            }
        }

        return null;
    }
}
