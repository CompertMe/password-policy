<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Rules;

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\HashedForm;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\HashVerifiers\NativeHashVerifier;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Text;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;
use SensitiveParameter;

/**
 * The password must not match the user's current password or any of the
 * recent ones, taken from UserContext::$hashes.
 *
 * The app decides how many hashes to keep and where (a password_histories
 * table, a JSON column…) and passes them in, current hash included. The
 * rule only compares; it never reads or writes storage itself.
 *
 * NIST SP 800-63B rev 4 does not require password history. It is here for
 * apps whose own policy or auditors ask for it.
 *
 * Each comparison runs the slow hash on purpose, so only the first $limit
 * hashes are checked (current first, then the most recent), however many the
 * app passes: a long list would turn one form submit into hundreds of hashes.
 *
 * @internal Built by PasswordPolicy; not part of the public API and may change in any release. Its CODE string is public (TDR-009).
 */
final class NotRecentlyUsed implements Rule
{
    public const CODE = 'recently_used';

    /** The current password and the last four, as PCI DSS 4.0.1 requirement 8.3.7 asks. */
    public const DEFAULT_LIMIT = 5;

    /**
     * Uses password_verify() unless the app passes its own verifier, and tries
     * every form unless the app says which one it hashes. Throws when $limit is below 1.
     */
    public function __construct(
        private readonly HashVerifier $verifier = new NativeHashVerifier,
        private readonly int $limit = self::DEFAULT_LIMIT,
        private readonly HashedForm $form = HashedForm::Unknown,
    ) {
        if ($limit < 1) {
            throw new InvalidConfiguration("History limit must be at least 1, {$limit} given.");
        }
    }

    /**
     * Rejects on the first hash that matches; stops there to save slow hashing.
     *
     * With HashedForm::Nfc or HashedForm::Typed, tries that one form. With
     * HashedForm::Unknown, tries the password as typed and, only when they
     * differ, its NFC and NFD forms, so a reuse is found whether or not the app
     * normalized before hashing and however the accents were typed each time:
     * up to three slow hashes per kept hash, one for plain ASCII.
     *
     * Hashes are trimmed first (a CHAR column pads them with spaces) and empty
     * ones skipped. The default NativeHashVerifier matches only bcrypt and
     * Argon2 hashes, never old crypt() formats such as DES.
     */
    public function check(#[SensitiveParameter] string $password, UserContext $context = new UserContext): ?Violation
    {
        $candidates = match ($this->form) {
            HashedForm::Nfc => [Text::nfc($password)],
            HashedForm::Typed => [$password],
            HashedForm::Unknown => array_values(array_unique([$password, Text::nfc($password), Text::nfd($password)])),
        };
        $hashes = array_slice(
            array_values(array_filter(
                array_map(fn (?string $hash) => trim((string) $hash), $context->hashes),
                fn (string $hash) => $hash !== '',
            )),
            0,
            $this->limit,
        );

        foreach ($hashes as $hash) {
            foreach ($candidates as $candidate) {
                if ($this->verifier->verify($candidate, $hash)) {
                    return new Violation(self::CODE);
                }
            }
        }

        return null;
    }
}
