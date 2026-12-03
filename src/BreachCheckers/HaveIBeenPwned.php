<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\BreachCheckers;

use CompertMe\PasswordPolicy\BreachChecker;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\UnavailableReason;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamInterface;
use SensitiveParameter;
use Throwable;

/**
 * Checks the Pwned Passwords range API (https://haveibeenpwned.com/API/v3#PwnedPasswords).
 *
 * The password never leaves the server. It is hashed with SHA-1 and only the
 * first 5 characters of the hash are sent (k-anonymity); the API answers
 * with every hash suffix that starts that way, and the match happens here.
 * Padding is requested so the response size doesn't hint at the answer.
 *
 * Any answer that doesn't look like a real range response (an empty body, an
 * HTML page from a proxy or captive portal, a malformed line) is treated as
 * "unavailable", never as "not breached".
 *
 * Works with any PSR-18 HTTP client (Guzzle, Symfony HttpClient's
 * Psr18Client…). Set a short timeout on that client: PSR-18 has no timeout
 * option of its own, and a password form shouldn't hang on a slow API.
 */
final class HaveIBeenPwned implements BreachChecker
{
    public const ENDPOINT = 'https://api.pwnedpasswords.com/range/';

    /** A padded range response is about 40 KB; anything far bigger is not one. */
    private const MAX_BODY_BYTES = 1_048_576;

    private readonly string $endpoint;

    /**
     * Takes the app's PSR-18 client and PSR-17 request factory. The endpoint
     * can point at a mirror, but must use https.
     *
     * @throws InvalidConfiguration
     */
    public function __construct(
        private readonly ClientInterface $client,
        private readonly RequestFactoryInterface $requestFactory,
        string $endpoint = self::ENDPOINT,
    ) {
        if (! str_starts_with(strtolower($endpoint), 'https://')) {
            throw new InvalidConfiguration("The Pwned Passwords endpoint must use https, '{$endpoint}' given.");
        }

        // The prefix is appended to the path; a query or fragment would swallow it.
        if (str_contains($endpoint, '?') || str_contains($endpoint, '#')) {
            throw new InvalidConfiguration("The Pwned Passwords endpoint must not have a query or fragment, '{$endpoint}' given.");
        }

        $this->endpoint = rtrim($endpoint, '/').'/';
    }

    /**
     * Sends the first 5 characters of the SHA-1 hash, then finds the rest of
     * the hash in the answer and returns its count (0 when it isn't there).
     */
    public function timesBreached(#[SensitiveParameter] string $password): int
    {
        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);

        $request = $this->requestFactory
            ->createRequest('GET', $this->endpoint.$prefix)
            ->withHeader('Add-Padding', 'true')
            ->withHeader('User-Agent', 'compertme-password-policy');

        try {
            $response = $this->client->sendRequest($request);
        } catch (ClientExceptionInterface $e) {
            throw new BreachCheckUnavailable(
                'The Pwned Passwords API could not be reached.',
                UnavailableReason::Transport,
                previous: $e,
            );
        }

        $status = $response->getStatusCode();

        if ($status !== 200) {
            throw new BreachCheckUnavailable(
                "The Pwned Passwords API answered with HTTP {$status}.",
                UnavailableReason::HttpStatus,
                $status,
            );
        }

        $body = self::read($response->getBody());

        // A body shorter than the server declared was cut off. (When the client
        // decoded gzip, the declared length is of the compressed body, so skip.)
        $declared = $response->getHeaderLine('Content-Length');
        if ($response->getHeaderLine('Content-Encoding') === '' && preg_match('/^\d{1,18}$/', $declared) === 1 && strlen($body) < (int) $declared) {
            throw self::invalid('The Pwned Passwords answer was shorter than its declared length.');
        }

        return self::countFor($suffix, $body);
    }

    /**
     * Reads at most MAX_BODY_BYTES, from the start. A stream error, a stream
     * that returns nothing without reaching the end, or one that ends before
     * the size it reports counts as unavailable: stopping there could turn a
     * cut-off answer into a clean "not breached".
     */
    private static function read(StreamInterface $body): string
    {
        try {
            if ($body->isSeekable()) {
                $body->rewind();
            }

            $size = $body->getSize();
            $text = '';
            while (! $body->eof() && strlen($text) <= self::MAX_BODY_BYTES) {
                $chunk = $body->read(8192);

                if ($chunk === '' && ! $body->eof()) {
                    throw self::invalid('The Pwned Passwords answer stopped before its end.');
                }

                $text .= $chunk;
            }
        } catch (BreachCheckUnavailable $e) {
            throw $e;
        } catch (Throwable $e) {
            throw self::invalid('The Pwned Passwords answer could not be read.', $e);
        }

        if (strlen($text) > self::MAX_BODY_BYTES) {
            throw self::invalid('The Pwned Passwords answer was far larger than a range response.');
        }

        if ($size !== null && strlen($text) < $size) {
            throw self::invalid('The Pwned Passwords answer stopped before its end.');
        }

        return $text;
    }

    /** An answer that came back but can't be trusted: empty, malformed, cut short or too large. */
    private static function invalid(string $message, ?Throwable $previous = null): BreachCheckUnavailable
    {
        return new BreachCheckUnavailable($message, UnavailableReason::InvalidResponse, previous: $previous);
    }

    /**
     * Checks every line is "35 hex characters:count" and returns the count for
     * the suffix. Padding lines carry a count of 0, so they never match. A
     * count of more than 18 digits is not a real answer; if the suffix appears
     * twice, the larger count wins, so a later 0 can't hide a breach.
     */
    private static function countFor(string $suffix, string $body): int
    {
        $count = 0;
        $lines = 0;

        // Only \r\n, \n and \r end a line (\R would also split on byte 0x85),
        // and only spaces and tabs are trimmed, so a NUL or other stray byte
        // fails the line format instead of vanishing.
        foreach (preg_split('/\r\n|\n|\r/', $body) ?: [] as $line) {
            $line = trim($line, " \t");

            if ($line === '') {
                continue;
            }

            if (preg_match('/^([0-9A-F]{35}):(\d{1,18})$/i', $line, $match) !== 1) {
                throw self::invalid('The Pwned Passwords answer was not a range response.');
            }

            $lines++;

            if (strtoupper($match[1]) === $suffix) {
                $count = max($count, (int) $match[2]);
            }
        }

        if ($lines === 0) {
            throw self::invalid('The Pwned Passwords answer was empty.');
        }

        return $count;
    }
}
