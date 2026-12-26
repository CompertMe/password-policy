<?php

use CompertMe\PasswordPolicy\BreachCheckers\HaveIBeenPwned;
use CompertMe\PasswordPolicy\Exceptions\BreachCheckUnavailable;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Tests\Fakes\FakeHttpClient;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;

// SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:
// prefix 5BAA6 goes to the API, suffix 1E4C9B93F3F0682250B6CF8331B7EE68FD8 stays here.
const PASSWORD_SUFFIX = '1E4C9B93F3F0682250B6CF8331B7EE68FD8';

const OTHER_LINES = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n011053FD0102E94D6AE2F8B83D76FAF94F6:3";

function hibpWith(FakeHttpClient $client, string $endpoint = HaveIBeenPwned::ENDPOINT): HaveIBeenPwned
{
    return new HaveIBeenPwned($client, new Psr17Factory, $endpoint);
}

function hibpAnswering(string $body): HaveIBeenPwned
{
    return hibpWith(FakeHttpClient::answering(new Response(200, [], $body)));
}

it('sends only the first 5 characters of the SHA-1 hash, with padding', function () {
    $client = FakeHttpClient::answering(new Response(200, [], OTHER_LINES));

    hibpWith($client)->timesBreached('password');

    $request = $client->requests[0];
    expect((string) $request->getUri())->toBe('https://api.pwnedpasswords.com/range/5BAA6')
        ->and($request->getHeaderLine('Add-Padding'))->toBe('true')
        // Neither the rest of the hash nor the password goes in the request.
        ->and((string) $request->getUri())->not->toContain(PASSWORD_SUFFIX)
        ->and($request->getUri()->getPath())->toBe('/range/5BAA6')
        ->and((string) $request->getBody())->toBe('');
});

it('returns the count when the suffix is in the response', function () {
    expect(hibpAnswering(OTHER_LINES."\r\n".PASSWORD_SUFFIX.':10434004')->timesBreached('password'))->toBe(10434004);
});

it('matches a suffix written in lower case', function () {
    expect(hibpAnswering(strtolower(PASSWORD_SUFFIX).':7')->timesBreached('password'))->toBe(7);
});

it('returns 0 when the suffix is not in the response', function () {
    expect(hibpAnswering(OTHER_LINES)->timesBreached('password'))->toBe(0);
});

it('treats a padding line with a count of 0 as not breached', function () {
    expect(hibpAnswering(PASSWORD_SUFFIX.':0')->timesBreached('password'))->toBe(0);
});

it('reads every well-formed shape of a range response', function (string $body, int $times) {
    expect(hibpAnswering($body)->timesBreached('password'))->toBe($times);
})->with([
    'Unix line endings' => ["0018A45C4D1DEF81644B54AB7F969B88D65:1\n".PASSWORD_SUFFIX.':42', 42],
    'mixed line endings' => ["0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n".PASSWORD_SUFFIX.":42\n", 42],
    'trailing newline' => [PASSWORD_SUFFIX.":42\r\n", 42],
    'spaces around a line' => ['  '.PASSWORD_SUFFIX.":42  \r\n", 42],
    'count with leading zeros' => [PASSWORD_SUFFIX.':00042', 42],
    'mixed-case suffix' => [substr(PASSWORD_SUFFIX, 0, 10).strtolower(substr(PASSWORD_SUFFIX, 10)).':7', 7],
    'blank lines between' => ["0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\r\n".PASSWORD_SUFFIX.':3', 3],
    'the largest count accepted' => [PASSWORD_SUFFIX.':999999999999999999', 999999999999999999],
    // A hostile mirror could repeat the suffix with 0 to hide a breach; the larger count wins.
    'the suffix twice' => [PASSWORD_SUFFIX.":5\r\n".PASSWORD_SUFFIX.':0', 5],
]);

it('treats lines that are almost right as a broken answer', function (string $body) {
    expect(fn () => hibpAnswering($body)->timesBreached('password'))->toThrow(BreachCheckUnavailable::class);
})->with([
    'space before the colon' => [PASSWORD_SUFFIX.' :42'],
    'negative count' => [PASSWORD_SUFFIX.':-1'],
    'decimal count' => [PASSWORD_SUFFIX.':4.2'],
    'missing count' => [PASSWORD_SUFFIX.':'],
    'suffix with a non-hex letter' => ['G'.substr(PASSWORD_SUFFIX, 1).':1'],
    'JSON instead of text' => ['{"count": 42}'],
    // 309 nines once overflowed through float INF to a count of 0, "not breached".
    'a count of 19 digits or more' => [PASSWORD_SUFFIX.':'.str_repeat('9', 19)],
    'a count of 309 digits' => [PASSWORD_SUFFIX.':'.str_repeat('9', 309)],
    // Round 4 tester report, 2026-12-03: these used to read as "not breached".
    'a trailing NUL' => [OTHER_LINES."\0"],
    'a line of only a NUL' => [OTHER_LINES."\r\n\0\r\n"],
    'byte 0x85 between lines' => ["0018A45C4D1DEF81644B54AB7F969B88D65:1\x850018A45C4D1DEF81644B54AB7F969B88D65:1"],
    'a UTF-8 byte order mark' => ["\u{FEFF}".OTHER_LINES],
    'gzip bytes the client did not decode' => [gzencode(OTHER_LINES)],
]);

it('treats a body shorter than its declared length as unavailable', function () {
    $full = OTHER_LINES."\r\n".PASSWORD_SUFFIX.':3';
    $response = new Response(200, ['Content-Length' => (string) strlen($full)], OTHER_LINES);

    hibpWith(FakeHttpClient::answering($response))->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'shorter than its declared length');

it('reads the body from the start even if something already read it', function () {
    $response = new Response(200, [], OTHER_LINES."\r\n".PASSWORD_SUFFIX.':3');
    $response->getBody()->getContents(); // the cursor is now at the end

    expect(hibpWith(FakeHttpClient::answering($response))->timesBreached('password'))->toBe(3);
});

it('finds the suffix on the last line of a full-size padded reply', function () {
    $padding = implode("\r\n", array_map(fn (int $i) => sprintf('%035X:0', $i), range(1, 999)));

    expect(hibpAnswering($padding."\r\n".PASSWORD_SUFFIX.':3')->timesBreached('password'))->toBe(3)
        ->and(hibpAnswering($padding)->timesBreached('password'))->toBe(0);
});

it('refuses an endpoint with a query or fragment, which would swallow the prefix', function (string $endpoint) {
    hibpWith(FakeHttpClient::failing(), $endpoint);
})->with(['https://mirror.example/range?x=1', 'https://mirror.example/range#part'])
    ->throws(InvalidConfiguration::class, 'must not have a query or fragment');

it('sends the prefix in the path of a mirror with a port and an upper-case scheme', function () {
    $client = FakeHttpClient::answering(new Response(200, [], OTHER_LINES));

    hibpWith($client, 'HTTPS://mirror.example:8443/api/range')->timesBreached('password');

    expect($client->requests[0]->getUri()->getPath())->toBe('/api/range/5BAA6')
        ->and($client->requests[0]->getUri()->getPort())->toBe(8443);
});

it('throws BreachCheckUnavailable when the client fails', function () {
    hibpWith(FakeHttpClient::failing())->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'could not be reached');

it('throws BreachCheckUnavailable on a non-200 answer', function () {
    hibpWith(FakeHttpClient::answering(new Response(503)))->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'HTTP 503');

it('treats a 200 that is not a range response as unavailable, never as safe', function (string $body) {
    expect(fn () => hibpAnswering($body)->timesBreached('password'))->toThrow(BreachCheckUnavailable::class);
})->with([
    'empty body' => [''],
    'only blank lines' => ["\r\n\r\n"],
    'captive portal page' => ['<html><body>Please log in to the Wi-Fi</body></html>'],
    'line without a count' => [PASSWORD_SUFFIX],
    'valid lines then junk' => [OTHER_LINES."\r\n<html>"],
    'suffix one character short' => [substr(PASSWORD_SUFFIX, 1).':5'],
]);

it('treats a huge body as unavailable', function () {
    hibpAnswering(str_repeat(PASSWORD_SUFFIX.":1\r\n", 30_000))->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'far larger');

it('rejects the password under OnUnavailable::Reject when the answer is malformed', function () {
    $policy = PasswordPolicy::recommended()->withBreachCheck(hibpAnswering('<html>'), OnUnavailable::Reject);

    expect($policy->check('correct horse battery staple')->codes())->toBe(['breach_check_unavailable']);
});

it('treats a stream that stops sending before its end as unavailable', function () {
    // A body that returns one valid line, then nothing, without ever reaching EOF.
    $stalled = new class(OTHER_LINES) extends \Nyholm\Psr7\Stream
    {
        private bool $sent = false;

        public function __construct(private readonly string $first)
        {
            parent::__construct(fopen('php://memory', 'r+'));
        }

        public function eof(): bool
        {
            return false;
        }

        public function read($length): string
        {
            if ($this->sent) {
                return '';
            }

            $this->sent = true;

            return $this->first;
        }
    };

    hibpWith(FakeHttpClient::answering((new Response(200))->withBody($stalled)))->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'stopped before its end');

it('adds the trailing slash to a custom endpoint', function () {
    $client = FakeHttpClient::answering(new Response(200, [], OTHER_LINES));

    hibpWith($client, 'https://mirror.example/range')->timesBreached('password');

    expect((string) $client->requests[0]->getUri())->toBe('https://mirror.example/range/5BAA6');
});

it('refuses an endpoint that is not https', function () {
    hibpWith(FakeHttpClient::failing(), 'http://api.pwnedpasswords.com/range/');
})->throws(InvalidConfiguration::class, 'must use https');

it('treats a stream that fails while it is read as unavailable, never as safe', function () {
    $broken = new class extends \Nyholm\Psr7\Stream
    {
        public function __construct()
        {
            parent::__construct(fopen('php://memory', 'r+'));
        }

        public function eof(): bool
        {
            return false;
        }

        public function read($length): string
        {
            throw new RuntimeException('Connection reset by peer');
        }
    };

    hibpWith(FakeHttpClient::answering((new Response(200))->withBody($broken)))->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'could not be read');

it('treats a stream that ends before the size it reports as unavailable', function () {
    // Valid lines, then EOF, but getSize() promised more: a cut-off answer, not "not breached".
    $short = new class(OTHER_LINES) extends \Nyholm\Psr7\Stream
    {
        public function __construct(string $body)
        {
            $resource = fopen('php://memory', 'r+');
            fwrite($resource, $body);
            rewind($resource);
            parent::__construct($resource);
        }

        public function getSize(): ?int
        {
            return parent::getSize() + 100;
        }
    };

    hibpWith(FakeHttpClient::answering((new Response(200))->withBody($short)))->timesBreached('password');
})->throws(BreachCheckUnavailable::class, 'stopped before its end');
