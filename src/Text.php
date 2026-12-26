<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use Normalizer as UnicodeNormalizer;
use SensitiveParameter;

/**
 * Unicode helpers shared by the rules, so every comparison and every length
 * count treats text the same way. The Normalizer class comes from the intl
 * extension when it is installed, or from symfony/polyfill-intl-normalizer
 * otherwise, so normalization always runs.
 *
 * - NFC, as NIST SP 800-63B rev 4 names it: "é" typed as one code point or
 *   as "e" plus an accent becomes the same text. Used for counting length,
 *   and it is the form the app should hash (PasswordPolicy::normalize()).
 * - The folded form, used only to compare with the blocklist and user words,
 *   so look-alike spellings of a banned password are caught too. See fold().
 *
 * Every helper accepts invalid UTF-8 without failing; it is never turned into
 * an empty string, so a broken input never compares equal to everything else
 * that broke. (It is only lower-cased, so "A\xFF" and "a\xFF" do match.)
 *
 * @internal Not part of the public API; may change in any release.
 */
final class Text
{
    /**
     * Characters with no visible form: Unicode's default-ignorable code points
     * (zero-width spaces and joiners, direction marks, soft hyphen, variation
     * selectors, Hangul fillers, tags…), every other format character, and the
     * blank braille pattern.
     */
    private const INVISIBLE = '\p{Cf}\x{00AD}\x{034F}\x{061C}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}'
        .'\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{2800}\x{3164}\x{FE00}-\x{FE0F}\x{FEFF}\x{FFA0}'
        .'\x{FFF0}-\x{FFF8}\x{1BCA0}-\x{1BCA3}\x{1D173}-\x{1D17A}\x{E0000}-\x{E0FFF}';

    /**
     * Marks that are accents on a letter, not letters themselves: Latin, Greek
     * and Cyrillic diacritics, Hebrew points and Arabic tashkeel and hamza.
     * Marks of other scripts (kana voicing, Indic vowel signs, Thai vowels and
     * tones) change the word, so they are kept.
     */
    private const ACCENTS = '\x{0300}-\x{036F}\x{1AB0}-\x{1AFF}\x{1DC0}-\x{1DFF}\x{20D0}-\x{20FF}\x{FE20}-\x{FE2F}'
        .'\x{0591}-\x{05BD}\x{05BF}\x{05C1}\x{05C2}\x{05C4}\x{05C5}\x{05C7}'
        .'\x{0610}-\x{061A}\x{064B}-\x{065F}\x{0670}\x{06D6}-\x{06DC}\x{06DF}-\x{06E4}\x{06E7}\x{06E8}\x{06EA}-\x{06ED}\x{08D3}-\x{08FF}';

    /** Tatweel (kashida), and the Arabic presentation forms that draw a mark on a tatweel or on a space. */
    private const ARABIC_PADDING = '\x{0640}\x{FC5E}-\x{FC63}\x{FCF2}-\x{FCF4}\x{FE70}-\x{FE72}\x{FE74}\x{FE76}-\x{FE7F}';

    /** Letters people type interchangeably, mapped to one form for comparing. */
    private const LOOK_ALIKES = [
        'ى' => 'ي', // Arabic alef maqsura and yeh
        'ی' => 'ي', // Persian yeh
        'ک' => 'ك', // Persian keheh
        'ٱ' => 'ا', // alef wasla
        'ة' => 'ه', // Arabic teh marbuta and heh
        'ـ' => '',  // Arabic tatweel (kashida), only stretches a word
        'ı' => 'i', // Turkish dotless i: "YILMAZ" and "Yılmaz" are the same name
        'ł' => 'l', // Polish
        'ø' => 'o', // Danish, Norwegian
        'đ' => 'd', // Croatian, Vietnamese
        'ð' => 'd', // Icelandic
        'æ' => 'ae',
        'œ' => 'oe',
    ];

    /** The NFC form, or the text unchanged when it is not valid UTF-8. */
    public static function nfc(#[SensitiveParameter] string $text): string
    {
        return self::normalize($text, UnicodeNormalizer::FORM_C);
    }

    /** The NFD form, or the text unchanged when it is not valid UTF-8. */
    public static function nfd(#[SensitiveParameter] string $text): string
    {
        return self::normalize($text, UnicodeNormalizer::FORM_D);
    }

    /** The NFKC form, or the text unchanged when it is not valid UTF-8. */
    public static function nfkc(#[SensitiveParameter] string $text): string
    {
        return self::normalize($text, UnicodeNormalizer::FORM_KC);
    }

    /** Length in characters (code points) after NFC, which is how NIST counts. */
    public static function length(#[SensitiveParameter] string $text): int
    {
        return mb_strlen(self::nfc($text), 'UTF-8');
    }

    /**
     * The length that counts toward the minimum: characters after NFC, minus
     * characters with no visible form, control characters, tatweel, combining
     * marks with no letter to sit on, and spaces at the start and end. Padding
     * a short password with what nobody can see, or with what only stretches
     * a word, doesn't make it longer.
     */
    public static function visibleLength(#[SensitiveParameter] string $text): int
    {
        if (! mb_check_encoding($text, 'UTF-8')) {
            return strlen(trim($text));
        }

        $visible = self::stripInvisible(self::nfc($text));
        $visible = (string) preg_replace('/\p{Cc}+/u', '', $visible);
        // Tatweel only stretches a word, and fold() removes it; a mark on it has no letter.
        $visible = (string) preg_replace('/['.self::ARABIC_PADDING.']\p{M}*/u', '', $visible);
        // A mark at the start or after a space has no letter to sit on.
        $visible = (string) preg_replace('/(^|[\s\p{Z}])\p{M}+/u', '$1', $visible);

        // Last, so what was removed above can't shield the spaces next to it.
        $visible = self::trim($visible);

        // Nothing but marks: newer ones that PCRE doesn't know as \p{M} yet are still in $visible.
        return self::fold($visible) === '' ? 0 : mb_strlen($visible, 'UTF-8');
    }

    /**
     * Removes whitespace, including Unicode spaces such as NBSP, from both
     * ends. Linear time, and no per-character copies, however long the text or
     * its runs of spaces: the end is walked backwards one character at a time.
     */
    public static function trim(#[SensitiveParameter] string $text): string
    {
        if (! mb_check_encoding($text, 'UTF-8')) {
            return trim($text);
        }

        // A possessive, anchored match never backtracks.
        $start = preg_match('/^[\s\p{Z}]++/u', $text, $match) === 1 ? strlen($match[0]) : 0;
        $end = strlen($text);

        while ($end > $start) {
            // Step back to the first byte of the last character (skip UTF-8 continuation bytes).
            $first = $end - 1;
            while ($first > $start && (ord($text[$first]) & 0xC0) === 0x80) {
                $first--;
            }

            if (preg_match('/^[\s\p{Z}]$/u', substr($text, $first, $end - $first)) !== 1) {
                break;
            }

            $end = $first;
        }

        return substr($text, $start, $end - $start);
    }

    /**
     * The form used whenever two texts are compared:
     *
     * - compatibility forms unified (fullwidth "ｐａｓｓ" is "pass", "ﬁ" is "fi"),
     * - accents removed ("José" is "jose", Arabic tashkeel dropped, أ إ آ read
     *   as ا), but marks that are letters in their script kept (パ is not ハ),
     * - characters with no visible form removed (zero-width spaces, direction
     *   marks, variation selectors, control characters other than whitespace),
     * - letters people swap unified (Arabic ى as ي, ة as ه, tatweel removed;
     *   Persian ی and ک; Turkish ı; ł, ø, đ, æ, œ),
     * - Arabic-Indic and Persian digits read as 0–9,
     * - full case folding ("Straße" is "strasse").
     *
     * Plain ASCII needs none of this, so it takes a fast path with
     * strtolower(). Invalid UTF-8 is only lower-cased, byte by byte.
     */
    public static function fold(#[SensitiveParameter] string $text): string
    {
        // Control characters other than whitespace are invisible padding too:
        // "password\x01" must still be "password". (Tabs and newlines stay, so
        // the trimming of whitespace around a password still sees them.)
        $controls = '/[\x00-\x08\x0E-\x1F\x7F]+/';

        if (preg_match('/[\x80-\xFF]/', $text) !== 1 || ! mb_check_encoding($text, 'UTF-8')) {
            return strtolower((string) preg_replace($controls, '', $text));
        }

        $text = self::normalize($text, UnicodeNormalizer::FORM_KD);
        $text = self::stripInvisible($text);
        $text = (string) preg_replace('/[\x{0000}-\x{0008}\x{000E}-\x{001F}\x{007F}-\x{009F}]+/u', '', $text);
        $text = (string) preg_replace('/['.self::ACCENTS.']+/u', '', $text);
        $text = mb_convert_case($text, MB_CASE_FOLD, 'UTF-8');
        $text = strtr($text, self::LOOK_ALIKES);
        $text = (string) preg_replace_callback('/[\x{0660}-\x{0669}\x{06F0}-\x{06F9}]/u', self::digit(...), $text);

        return self::normalize($text, UnicodeNormalizer::FORM_C);
    }

    /** Removes every character with no visible form. */
    private static function stripInvisible(#[SensitiveParameter] string $text): string
    {
        return (string) preg_replace('/['.self::INVISIBLE.']+/u', '', $text);
    }

    /**
     * An Arabic-Indic (٠–٩) or Persian (۰–۹) digit as 0–9.
     *
     * @param  array{0: string}  $match
     */
    private static function digit(array $match): string
    {
        return (string) (mb_ord($match[0], 'UTF-8') % 16);
    }

    /** Normalizes to the given form; Normalizer returns false for invalid UTF-8, so keep the text then. */
    private static function normalize(#[SensitiveParameter] string $text, int $form): string
    {
        $normalized = UnicodeNormalizer::normalize($text, $form);

        return is_string($normalized) ? $normalized : $text;
    }
}
