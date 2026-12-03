<?php

use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Rules\MaxLength;
use CompertMe\PasswordPolicy\Rules\NotRecentlyUsed;
use CompertMe\PasswordPolicy\UserContext;

// ----------------------------------------------------------------------
// Which problem is reported when several apply at once
// ----------------------------------------------------------------------

it('reports only the first input problem, in a fixed order', function (string $password, string $code) {
    $policy = PasswordPolicy::recommended()->withoutScreening()->withMaxBytes(72);

    expect($policy->check($password)->codes())->toBe([$code]);
})->with([
    'over the raw budget and invalid UTF-8' => [str_repeat("\xFF", 128 * MaxLength::RAW_BYTES_PER_CHARACTER + 1), 'too_long'],
    'invalid UTF-8 and a NUL' => ["\xFF\0abcdefghijklmnop", 'invalid_encoding'],
    'a NUL and too many characters' => ["\0".str_repeat('a', 200), 'nul_character'],
    'too many characters and too many bytes' => [str_repeat('ك', 129), 'too_long'],
    'too many bytes only' => [str_repeat('ك', 40), 'too_many_bytes'],
]);

it('accepts exactly the maximum and rejects one more', function (string $password, bool $passes) {
    expect(unscreened()->check($password)->passed())->toBe($passes);
})->with([
    '128 characters' => [str_repeat('ab', 64), true],
    '129 characters' => [str_repeat('ab', 64).'c', false],
]);

it('accepts exactly the minimum and rejects one less', function (string $password, bool $passes) {
    expect(PasswordPolicy::recommended()->withoutScreening()->check($password)->passed())->toBe($passes);
})->with([
    '15 characters' => ['fifteen chars!!', true],
    '14 characters' => ['fourteen chars', false],
    '15 Arabic characters' => ['كلمة سر طويلة ج', true],
]);

it('accepts exactly the byte limit and rejects one byte more', function () {
    $policy = PasswordPolicy::recommended()->withoutScreening()->withMaxBytes(72);

    expect($policy->check(str_repeat('ab', 36))->passed())->toBeTrue()
        ->and($policy->check(str_repeat('ab', 36).'c')->codes())->toBe(['too_many_bytes']);
});

// ----------------------------------------------------------------------
// Every with…() leaves the original alone
// ----------------------------------------------------------------------

it('never changes the policy it was called on', function (Closure $change) {
    $original = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['blocked phrase here']));
    $before = [$original->minLength(), $original->maxLength(), $original->maxBytes()];
    $verdicts = fn (PasswordPolicy $p) => [
        $p->check('blocked phrase here')->codes(),
        $p->check('mona hassan', new UserContext(words: ['Mona Hassan']))->codes(),
        $p->check('correct horse battery staple')->codes(),
    ];
    $expected = $verdicts($original);

    $change($original);

    expect([$original->minLength(), $original->maxLength(), $original->maxBytes()])->toBe($before)
        ->and($verdicts($original))->toBe($expected);
})->with([
    'withMinLength' => fn (PasswordPolicy $p) => $p->withMinLength(30),
    'withMaxLength' => fn (PasswordPolicy $p) => $p->withMaxLength(20),
    'withMaxBytes' => fn (PasswordPolicy $p) => $p->withMaxBytes(15),
    'withHashAlgorithm' => fn (PasswordPolicy $p) => $p->withHashAlgorithm('bcrypt'),
    'withoutLeetSpeak' => fn (PasswordPolicy $p) => $p->withoutLeetSpeak(),
    'withLeetSpeak with a map' => fn (PasswordPolicy $p) => $p->withLeetSpeak(['%' => 'y']),
    'withoutHistory' => fn (PasswordPolicy $p) => $p->withoutHistory(),
    'withHistoryLimit' => fn (PasswordPolicy $p) => $p->withHistoryLimit(1),
    'withContextWords' => fn (PasswordPolicy $p) => $p->withContextWords(['correct horse battery staple']),
    'withContextMinWordLength' => fn (PasswordPolicy $p) => $p->withContextMinWordLength(1),
    'withContextSubstrings' => fn (PasswordPolicy $p) => $p->withContextSubstrings(),
    'withBlocklist' => fn (PasswordPolicy $p) => $p->withBlocklist(new InMemoryBlocklist(['correct horse battery staple'])),
    'withoutBlocklist' => fn (PasswordPolicy $p) => $p->withoutBlocklist(),
    'withBreachCheck' => fn (PasswordPolicy $p) => $p->withBreachCheck(spyBreachChecker(times: 9), OnUnavailable::Reject),
    'withoutScreening' => fn (PasswordPolicy $p) => $p->withoutScreening(),
    'withRule' => fn (PasswordPolicy $p) => $p->withRule(spyRule('app_rule')),
    'withSlowRule' => fn (PasswordPolicy $p) => $p->withSlowRule(spyRule('app_rule')),
    'withHashVerifier' => fn (PasswordPolicy $p) => $p->withHashVerifier(new class implements HashVerifier
    {
        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            return true;
        }
    }),
]);

it('keeps app rules added to a copy out of the original', function () {
    $base = PasswordPolicy::recommended()->withoutScreening()->withRule(spyRule('first'));
    $more = $base->withRule(spyRule('second'));

    expect($base->check(GOOD)->codes())->toBe(['first'])
        ->and($more->check(GOOD)->codes())->toBe(['first', 'second']);
});

// ----------------------------------------------------------------------
// fromArray(): every key with values of every type
// ----------------------------------------------------------------------

it('refuses values of the wrong type for every key', function (string $key, mixed $value) {
    expect(fn () => PasswordPolicy::fromArray([$key => $value]))->toThrow(InvalidConfiguration::class, $key);
})->with(function () {
    $numbers = ['min_length', 'max_length', 'max_bytes', 'history_limit', 'context_min_word_length'];
    $flags = ['leet_speak', 'history', 'context_substrings'];
    $rows = [];

    foreach ($numbers as $key) {
        foreach (['a float' => 15.0, 'a numeric float string' => '15.0', 'an exponent' => '1e2', 'a bool' => true, 'an array' => [15], 'an empty string' => '', 'zero' => 0, 'a negative' => -1] as $label => $value) {
            $rows["{$key}: {$label}"] = [$key, $value];
        }
    }

    foreach ($flags as $key) {
        foreach (['yes' => 'yes', 'on' => 'on', 'an integer other than 0 or 1' => 2, 'null' => null, 'an empty string' => '', 'an array' => [true]] as $label => $value) {
            $rows["{$key}: {$label}"] = [$key, $value];
        }
    }

    $rows['context_words: a string'] = ['context_words', 'Acme'];
    $rows['context_words: a number inside'] = ['context_words', ['Acme', 42]];
    $rows['context_words: a keyed map'] = ['context_words', ['service' => 'Acme']];

    return $rows;
});

// ----------------------------------------------------------------------
// UserContext with odd values
// ----------------------------------------------------------------------

it('copes with context values that hold no usable word', function (array $words) {
    expect(unscreened()->check(GOOD, new UserContext(words: $words))->passed())->toBeTrue();
})->with([
    'empty strings' => [['', '']],
    'only spaces' => [['   ']],
    'only punctuation' => [['@', '---', '...']],
    'an email with nothing before the @' => [['@example.com']],
    'several @ signs' => [['a@b@c@example.com']],
    'only invisible characters' => [["\u{200B}\u{200F}"]],
    'only digits shorter than a word' => [['123']],
]);

it('handles a very long context value without trying every order of its words', function () {
    // 200 words: orderings are only built for values of two to four words.
    $value = implode(' ', array_map(fn (int $i) => "word{$i}", range(1, 200)));

    expect(unscreened()->check('word1 word2 word3', new UserContext(words: [$value]))->passed())->toBeTrue()
        // word100 lies within the first UserContext::MAX_WORD_BYTES (1024) bytes that are kept.
        ->and(unscreened()->withMinLength(4)->check('word100', new UserContext(words: [$value]))->codes())->toBe(['context_word']);
});

it('checks many app-wide words quickly, since they are prepared once per policy', function () {
    $words = array_map(fn (int $i) => "Product Name Number {$i}", range(1, 2000));
    $policy = unscreened()->withMinLength(4)->withContextWords($words);
    $policy->checkQuick('warm up');

    $start = microtime(true);
    foreach (range(1, 20) as $_) {
        $policy->checkQuick('a long walk by the quiet river');
    }

    expect(microtime(true) - $start)->toBeLessThan(0.5)
        ->and($policy->check('number name 1999 product')->codes())->toBe(['context_word'])
        ->and($policy->withContextWords(['Globex'])->check('product name number 7')->passed())->toBeTrue();
});

it('calls the hash verifier at most twice per kept hash, whatever is passed', function () {
    $verifier = new class implements HashVerifier
    {
        public int $calls = 0;

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            $this->calls++;

            return false;
        }
    };
    // A decomposed accent makes the typed and NFC forms differ, so both are tried.
    unscreened()->withHashVerifier($verifier)->check("rene\u{0301} likes long walks", new UserContext(hashes: array_fill(0, 100_000, 'h')));

    expect($verifier->calls)->toBe(2 * NotRecentlyUsed::DEFAULT_LIMIT);
});

// ----------------------------------------------------------------------
// Round 3 tester report, 2026-12-03
// ----------------------------------------------------------------------

it('loads every blocklist in warmUp(), so a broken file fails at boot', function () {
    $blank = tempnam(sys_get_temp_dir(), 'blank');
    file_put_contents($blank, "\n\n   \n");

    try {
        $policy = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['password']), new FileBlocklist($blank));
        $policy->assertReady(); // cheap, runs on every check: doesn't read files

        expect(fn () => $policy->warmUp())->toThrow(InvalidConfiguration::class, 'has no entries');
    } finally {
        unlink($blank);
    }
});

it('keeps lists set before or after withoutScreening() running', function () {
    $list = new InMemoryBlocklist(['blocked phrase here']);

    expect(PasswordPolicy::recommended()->withBlocklist($list)->withoutScreening()->check('blocked phrase here')->codes())->toBe(['blocklisted'])
        ->and(unscreened()->withBreachCheck(spyBreachChecker(times: 3), OnUnavailable::Reject)->check(GOOD)->codes())->toBe(['breached'])
        ->and(fn () => PasswordPolicy::recommended()->withBlocklist($list)->withoutScreening()->withoutBlocklist()->check(GOOD))->not->toThrow(InvalidConfiguration::class);
});

it('gives a copy its own context settings even after the original has checked', function () {
    $original = unscreened()->withMinLength(4)->withContextWords(['Acme Widgets']);
    $original->check('warm the cache');

    $copy = $original->withContextWords(['Globex Corp']);

    expect($copy->check('acme widgets')->passed())->toBeTrue()
        ->and($copy->check('globex corp')->codes())->toBe(['context_word'])
        ->and($original->check('acme widgets')->codes())->toBe(['context_word'])
        ->and($original->withoutLeetSpeak()->check('4cme widget$')->passed())->toBeTrue()
        ->and($original->check('4cme widget$')->codes())->toBe(['context_word']);
});

it('forgets one check\'s user words by the next check', function () {
    $policy = unscreened()->withMinLength(4);
    $policy->check('mona hassan', new UserContext(words: ['Mona Hassan']));

    expect($policy->check('mona hassan', new UserContext(words: ['Somebody Else']))->passed())->toBeTrue();
});

it('reads hash_algorithm from an array, with max_bytes winning when both are given', function (array $config, ?int $maxBytes) {
    expect(PasswordPolicy::fromArray($config)->maxBytes())->toBe($maxBytes);
})->with([
    'bcrypt' => [['hash_algorithm' => 'bcrypt'], 72],
    'Laravel argon' => [['hash_algorithm' => 'argon'], null],
    'with spaces and capitals' => [['hash_algorithm' => ' BCRYPT '], 72],
    'explicit max_bytes wins' => [['hash_algorithm' => 'bcrypt', 'max_bytes' => 100], 100],
    'null means PHP\'s default' => [['hash_algorithm' => null], 72],
]);

it('refuses a hash_algorithm it does not know or that is not text', function (mixed $algorithm) {
    expect(fn () => PasswordPolicy::fromArray(['hash_algorithm' => $algorithm]))->toThrow(InvalidConfiguration::class);
})->with(['md5', '2a', '', 72]);

it('accepts the integers 1 and 0 for flags, as JSON and YAML give them', function () {
    $policy = PasswordPolicy::fromArray(['history' => 0, 'leet_speak' => 1])->withoutScreening();

    expect($policy->check(GOOD, new UserContext(hashes: [testHash(GOOD)]))->passed())->toBeTrue();
});

it('names the bad entry in configuration errors', function (Closure $build, string $message) {
    expect($build)->toThrow(InvalidConfiguration::class, $message);
})->with([
    'context_words item' => [fn () => PasswordPolicy::fromArray(['context_words' => ['Acme', 5]]), 'context_words[1] must be a string, int given'],
    'context_words with keys' => [fn () => PasswordPolicy::fromArray(['context_words' => ['a' => 'Acme']]), 'an array with keys given'],
    'withContextWords item' => [fn () => unscreened()->withContextWords(['Acme', 5]), 'Context words must be strings or null, int given'],
    'leet map entry' => [fn () => unscreened()->withLeetSpeak(['4' => 4]), "check the entry for '4' (int given)"],
]);

it('survives serialize() and unserialize() with the same verdicts', function () {
    $policy = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['blocked phrase here']))->withContextWords(['Acme Widgets']);
    $copy = unserialize(serialize($policy));

    expect($copy->check('blocked phrase here')->codes())->toBe(['blocklisted'])
        ->and($copy->withMinLength(4)->check('acme widgets')->codes())->toBe(['context_word']);
});

it('lets exceptions from the app\'s own parts through unchanged', function (Closure $build, string $class) {
    expect(fn () => $build()->check(GOOD))->toThrow($class);
})->with([
    'a quick rule' => [fn () => unscreened()->withRule(new class implements CompertMe\PasswordPolicy\Rule
    {
        public function check(#[SensitiveParameter] string $password, UserContext $context): ?CompertMe\PasswordPolicy\Violation
        {
            throw new LogicException('rule broke');
        }
    }), LogicException::class],
    'a breach checker failing with something other than an outage, even with Allow' => [fn () => unscreened()->withBreachCheck(new class implements CompertMe\PasswordPolicy\BreachChecker
    {
        public function timesBreached(#[SensitiveParameter] string $password): int
        {
            throw new RuntimeException('bug in the checker');
        }
    }, OnUnavailable::Allow), RuntimeException::class],
]);

// ----------------------------------------------------------------------
// Round 4 tester report, 2026-12-03: history, hashing and login
// ----------------------------------------------------------------------

it('refuses at login what sign-up could never have accepted', function (string $password, bool $accepted) {
    $policy = unscreened()->withHashAlgorithm(PASSWORD_BCRYPT);

    expect($policy->acceptsLoginInput($password))->toBe($accepted);
})->with([
    'an ordinary password' => [GOOD, true],
    'exactly 72 bytes' => [str_repeat('k', 72), true],
    // On bcrypt this would match the real 72-byte password: the extra bytes are ignored.
    '72 bytes and more' => [str_repeat('k', 72).'ZZZ', false],
    'bytes that grow past 72 under NFC' => [str_repeat('1', 70)."\u{0344}", false],
    'invalid UTF-8' => [str_repeat('k', 57)."\xFF\xFE", false],
    'a NUL inside' => ["secret passphrase\0anything", false],
    'over the raw byte budget' => [str_repeat('a', 128 * 16 + 1), false],
]);

it('refuses empty and over-long input at login, but not a short legacy password', function () {
    $policy = unscreened();

    expect($policy->acceptsLoginInput(''))->toBeFalse()
        ->and($policy->acceptsLoginInput(str_repeat('a', 129)))->toBeFalse()
        ->and($policy->acceptsLoginInput('old pw'))->toBeTrue();
});

it('loads every list in warmUp() even when an earlier list says yes to anything', function () {
    $blank = tempnam(sys_get_temp_dir(), 'blank');
    file_put_contents($blank, "\n\n");
    $yes = new class implements CompertMe\PasswordPolicy\Blocklist
    {
        public function contains(#[SensitiveParameter] string $password): bool
        {
            return true;
        }
    };

    try {
        expect(fn () => PasswordPolicy::recommended()->withBlocklist($yes, new FileBlocklist($blank))->warmUp())
            ->toThrow(InvalidConfiguration::class, 'has no entries');
    } finally {
        unlink($blank);
    }
});

it('lets long passwords log in when the maximum is raised and there is no byte limit', function () {
    $policy = unscreened()->withHashAlgorithm('argon2id')->withMaxLength(1100);
    $password = str_repeat("\u{1F600}", 1100); // 4,400 bytes

    expect($policy->check($password)->passed())->toBeTrue()
        ->and($policy->acceptsLoginInput($password))->toBeTrue();
});

it('keeps the bcrypt limit when max_bytes is null next to hash_algorithm', function () {
    // The README's own config sample once turned the limit off this way.
    expect(PasswordPolicy::fromArray(['hash_algorithm' => 'bcrypt', 'max_bytes' => null])->maxBytes())->toBe(72);
});

it('finds a reused password whichever Unicode form was hashed and whichever is typed', function (string $hashed, string $typed) {
    expect(unscreened()->check($typed, new UserContext(hashes: [testHash($hashed)]))->codes())->toBe(['recently_used']);
})->with([
    'hashed NFC, typed NFD' => ["ren\u{00E9} likes long walks", "rene\u{0301} likes long walks"],
    'hashed NFD, typed NFC' => ["rene\u{0301} likes long walks", "ren\u{00E9} likes long walks"],
]);

it('trims hashes padded by a CHAR column and skips blank ones without using a slot', function () {
    $context = new UserContext(hashes: ['   ', "\n", testHash(GOOD).'   ']);

    expect(unscreened()->withHistoryLimit(1)->check(GOOD, $context)->codes())->toBe(['recently_used']);
});

it('never hashes anything for input refused up front', function (string $password) {
    $verifier = new class implements HashVerifier
    {
        public int $calls = 0;

        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            $this->calls++;

            return false;
        }
    };
    unscreened()->withHashVerifier($verifier)->withHashAlgorithm('bcrypt')->check($password, new UserContext(hashes: ['h', 'h']));

    expect($verifier->calls)->toBe(0);
})->with([
    'NUL' => ["correct horse\0battery staple"],
    'invalid UTF-8' => ["correct horse battery staple\xFF"],
    'over 72 bytes' => [str_repeat('k', 73)],
    'too short' => ['short'],
]);

it('does not count blank hashes toward the history limit', function () {
    $context = new UserContext(hashes: [null, '', null, testHash(GOOD)]);

    expect(unscreened()->withHistoryLimit(1)->check(GOOD, $context)->codes())->toBe(['recently_used']);
});
