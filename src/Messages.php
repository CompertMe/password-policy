<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy;

use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;

/**
 * Turns violation codes into sentences a user can read.
 *
 * Optional: an app with its own translation system (Laravel's lang files,
 * Symfony's translator) can map Result::codes() itself and skip this class.
 *
 *     $messages = Messages::for('ar')->withOverrides(['too_short' => '…']);
 *     $messages->all($policy->check($password));
 *
 * Templates use ":name" for a violation param, e.g. ":min". The "*" template
 * covers any code without its own, such as an app's custom rule.
 */
final class Messages
{
    public const FALLBACK = '*';

    private const LANG_DIR = __DIR__.'/../lang';

    /**
     * @param  array<string, string>  $templates
     */
    private function __construct(private readonly array $templates) {}

    /**
     * Loads a built-in language. "ar_EG" or "ar-EG" falls back to "ar"
     * when there is no file for the region.
     *
     * @throws InvalidConfiguration When the package has no messages for that language
     */
    public static function for(string $locale): self
    {
        $available = self::available();
        $language = strtolower((string) preg_split('/[_-]/', $locale)[0]);

        foreach ([$locale, $language] as $candidate) {
            if (in_array($candidate, $available, true)) {
                return new self(require self::LANG_DIR."/{$candidate}.php");
            }
        }

        throw new InvalidConfiguration(sprintf(
            "No built-in password messages for '%s'. Available: %s. Use Messages::from() for another language.",
            $locale,
            implode(', ', $available),
        ));
    }

    /**
     * A whole language supplied by the app. It must include the "*" fallback.
     *
     * @param  array<string, string>  $templates  Code => template
     *
     * @throws InvalidConfiguration
     */
    public static function from(array $templates): self
    {
        self::assertTemplates($templates);

        if (! array_key_exists(self::FALLBACK, $templates)) {
            throw new InvalidConfiguration("Custom password messages must include a '*' fallback.");
        }

        return new self(self::copy($templates));
    }

    /**
     * The languages shipped with the package, e.g. ['ar', 'en'].
     *
     * @return list<string>
     */
    public static function available(): array
    {
        $languages = array_map(fn (string $file) => basename($file, '.php'), glob(self::LANG_DIR.'/*.php') ?: []);
        sort($languages);

        return $languages;
    }

    /**
     * A copy with some templates replaced or added; the original is unchanged.
     *
     * @param  array<string, string>  $templates  Code => template
     *
     * @throws InvalidConfiguration
     */
    public function withOverrides(array $templates): self
    {
        self::assertTemplates($templates);

        return new self([...$this->templates, ...self::copy($templates)]);
    }

    /**
     * A plain copy of the templates, so a value passed by reference can't
     * change the messages afterwards.
     *
     * @param  array<string, string>  $templates
     * @return array<string, string>
     */
    private static function copy(array $templates): array
    {
        $copy = [];
        foreach ($templates as $code => $template) {
            $copy[$code] = $template;
        }

        return $copy;
    }

    /** The sentence for one violation, with its params filled in. */
    public function message(Violation $violation): string
    {
        $template = $this->templates[$violation->code] ?? $this->templates[self::FALLBACK];
        $params = $violation->params;

        // Whole placeholder names only, in one pass: ":min" never eats part of
        // ":minimum", a placeholder with no param stays as written, and a param
        // value that itself contains ":name" is not replaced again.
        return (string) preg_replace_callback(
            '/:([A-Za-z_][A-Za-z0-9_]*)/',
            static fn (array $match): string => array_key_exists($match[1], $params) ? (string) $params[$match[1]] : $match[0],
            $template,
        );
    }

    /**
     * One sentence per violation, in the order the rules ran.
     *
     * @return list<string>
     */
    public function all(Result $result): array
    {
        return array_map(fn (Violation $violation) => $this->message($violation), $result->violations());
    }

    /**
     * Throws unless every key and every template is a non-empty string.
     *
     * @param  array<mixed>  $templates
     */
    private static function assertTemplates(array $templates): void
    {
        foreach ($templates as $code => $template) {
            if (! is_string($code) || $code === '' || ! is_string($template) || $template === '') {
                throw new InvalidConfiguration(
                    'Password messages must map a code to a non-empty string; check the entry for '.var_export($code, true).'.'
                );
            }
        }
    }
}
