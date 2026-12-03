<?php

/*
 * Research area J: performance and DoS. Timing tests carry ->group('perf')
 * and generous limits; call counts are preferred where they work.
 */

use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Rules\NotRecentlyUsed;
use CompertMe\PasswordPolicy\UserContext;

require_once __DIR__.'/fixtures.php';

/** A stream wrapper over real files that counts how often a file is opened. */
final class ResearchCountingStream
{
    public static int $opens = 0;

    /** @var resource|null */
    public $context;

    /** @var resource */
    private $handle;

    private static function real(string $path): string
    {
        return substr($path, strlen('research-count://'));
    }

    public function stream_open(string $path, string $mode): bool
    {
        self::$opens++;
        $handle = fopen(self::real($path), $mode);

        if ($handle === false) {
            return false;
        }

        $this->handle = $handle;

        return true;
    }

    public function stream_read(int $count): string|false
    {
        return fread($this->handle, $count);
    }

    public function stream_eof(): bool
    {
        return feof($this->handle);
    }

    public function stream_close(): void
    {
        fclose($this->handle);
    }

    public function stream_stat(): array|false
    {
        return fstat($this->handle);
    }

    public function url_stat(string $path, int $flags): array|false
    {
        return @stat(self::real($path));
    }
}

test('a 1 MB input is rejected as too long, alone and fast [J1, MaxLength::exceedsRawBudget()]', function () {
    $huge = str_repeat("e\u{0301}", 350_000); // about 1 MB, and expensive to normalize
    $policy = researchFullPolicy();
    $policy->check('warm up the policy');

    $start = hrtime(true);
    $codes = $policy->check($huge)->codes();
    $seconds = (hrtime(true) - $start) / 1e9;

    expect($codes)->toBe(['too_long'])
        ->and($seconds)->toBeLessThan(0.05);
})->group('research', 'perf');

test('trimming long runs of spaces grows linearly [J2, Text::trim()]', function () {
    $policy = unscreened()->withMaxLength(100_000);
    $time = function (int $spaces) use ($policy) {
        $input = str_repeat(' ', $spaces).'hi'.str_repeat(' ', $spaces);
        $best = INF;

        foreach (range(1, 3) as $_) {
            $start = hrtime(true);
            $codes = $policy->check($input)->codes();
            $best = min($best, hrtime(true) - $start);
        }

        expect($codes)->toBe(['too_short']);

        return $best;
    };

    $small = $time(4_995);  // 10k characters
    $large = $time(49_995); // 100k characters

    expect($large / $small)->toBeLessThan(15);
})->group('research', 'perf');

test('a 100,000-line blocklist file is read once per object [J3, README performance note]', function () {
    $path = tempnam(sys_get_temp_dir(), 'research');
    $handle = fopen($path, 'wb');
    for ($i = 0; $i < 100_000; $i++) {
        fwrite($handle, "generated entry number {$i}\n");
    }
    fclose($handle);
    stream_wrapper_register('research-count', ResearchCountingStream::class);
    ResearchCountingStream::$opens = 0;

    try {
        $list = new FileBlocklist('research-count://'.$path);
        $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist($list);

        $first = $policy->check('generated entry number 99999')->codes();
        foreach (range(1, 50) as $i) {
            $policy->check("another long passphrase {$i}");
        }
        $opensForOneObject = ResearchCountingStream::$opens;

        (new FileBlocklist('research-count://'.$path))->contains('x');

        expect($first)->toBe(['blocklisted'])
            ->and($list->count())->toBe(100_000)
            ->and($opensForOneObject)->toBe(1)
            ->and(ResearchCountingStream::$opens)->toBe(2);
    } finally {
        stream_wrapper_unregister('research-count');
        unlink($path);
    }
})->group('research', 'perf');

test('hash verifications in one check never exceed the limit times the forms tried [J4, Keycloak CPU spike, OWASP]', function () {
    $verifier = new class implements HashVerifier
    {
        public int $calls = 0;

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            $this->calls++;

            return false;
        }
    };
    // One precomposed and one decomposed accent: typed, NFC and NFD all differ.
    $mixed = "r\u{00E9}sume\u{0301} of a long walk";

    unscreened()->withHashVerifier($verifier)->check($mixed, new UserContext(hashes: array_fill(0, 50, 'h')));

    $policy = unscreened()->withHashVerifier($verifier);

    expect($verifier->calls)->toBe(NotRecentlyUsed::DEFAULT_LIMIT * 3)
        ->and($verifier->calls)->toBe($policy->maxHistoryVerifications());
})->group('research');
