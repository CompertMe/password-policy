<?php

use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\HashVerifier;
use CompertMe\PasswordPolicy\OnUnavailable;
use CompertMe\PasswordPolicy\PasswordPolicy;
use CompertMe\PasswordPolicy\Rule;
use CompertMe\PasswordPolicy\Rules\MaxBytes;
use CompertMe\PasswordPolicy\UserContext;
use CompertMe\PasswordPolicy\Violation;

// Helpers shared with other files (GOOD, testHash, unscreened, spyBreachChecker, spyRule) are in tests/Pest.php.

// ----------------------------------------------------------------------
// recommended()
// ----------------------------------------------------------------------

it('accepts a long, unrelated passphrase with the recommended settings', function () {
    expect(unscreened()->check(GOOD)->passed())->toBeTrue();
});

it('requires 15 to 128 characters by default', function () {
    $policy = unscreened();

    expect($policy->check(str_repeat('x', 14).'y')->passed())->toBeTrue()
        ->and($policy->check('fourteen chars')->codes())->toBe(['too_short'])
        ->and($policy->check(str_repeat('xy', 65))->codes())->toBe(['too_long'])
        ->and($policy->minLength())->toBe(15)
        ->and($policy->maxLength())->toBe(128);
});

it('rejects a password made of the user details, with leet speak', function () {
    $context = new UserContext(words: ['Mona Hassan Elsherif', 'mona@example.com']);

    expect(unscreened()->check('m0na h4$$an el$herif', $context)->codes())->toBe(['context_word'])
        ->and(unscreened()->check('mona walks along the river', $context)->passed())->toBeTrue();
});

it('rejects the current password when the app passes its hash', function () {
    $context = new UserContext(hashes: [testHash(GOOD)]);

    expect(unscreened()->check(GOOD, $context)->codes())->toBe(['recently_used']);
});

it('reports every quick violation at once', function () {
    $policy = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['mona']));

    expect($policy->check('mona', new UserContext(words: ['Mona']))->codes())
        ->toBe(['too_short', 'blocklisted', 'context_word']);
});

// ----------------------------------------------------------------------
// Screening guard
// ----------------------------------------------------------------------

it('refuses to check without a blocklist or a breach check', function (string $method) {
    expect(fn () => PasswordPolicy::recommended()->{$method}('111111111111111'))
        ->toThrow(InvalidConfiguration::class, 'no blocklist and no breach check');
})->with(['check', 'checkQuick', 'assertReady']);

it('is ready with a blocklist, a breach check, or an explicit opt-out', function (PasswordPolicy $policy) {
    $policy->assertReady();

    expect($policy->checkQuick(GOOD)->passed())->toBeTrue();
})->with(fn () => [
    'blocklist' => PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['password'])),
    'breach check with Reject' => PasswordPolicy::recommended()->withBreachCheck(spyBreachChecker(), OnUnavailable::Reject),
    'breach check with Allow' => PasswordPolicy::recommended()->withBreachCheck(spyBreachChecker(), OnUnavailable::Allow),
    'withoutScreening()' => PasswordPolicy::recommended()->withoutScreening(),
]);

it('guards again once the last screen is removed, even after an earlier opt-out', function () {
    $policy = unscreened()->withBlocklist(new InMemoryBlocklist(['password']))->withoutBlocklist();

    expect(fn () => $policy->check(GOOD))->toThrow(InvalidConfiguration::class, 'no blocklist and no breach check')
        ->and(fn () => $policy->withBreachCheck(spyBreachChecker(), OnUnavailable::Reject)->withoutBreachCheck()->check(GOOD))
        ->toThrow(InvalidConfiguration::class, 'no blocklist and no breach check');
});

it('lets fromArray() build a policy before the blocklist is added', function () {
    $policy = PasswordPolicy::fromArray(['min_length' => 12]);

    expect($policy->withBlocklist(new InMemoryBlocklist(['password']))->check('twelve chars')->passed())->toBeTrue();
});

// ----------------------------------------------------------------------
// recommendedWithMfa() and normalize()
// ----------------------------------------------------------------------

it('allows 8 characters when the password is always used with MFA', function () {
    $policy = PasswordPolicy::recommendedWithMfa()->withoutScreening();

    expect($policy->minLength())->toBe(8)
        ->and($policy->check('tea time')->passed())->toBeTrue()
        ->and($policy->check('teatime')->codes())->toBe(['too_short']);
});

it('normalizes to NFC for hashing, and leaves compatibility characters alone', function () {
    expect(PasswordPolicy::normalize("rene\u{0301}"))->toBe("ren\u{00E9}")
        ->and(PasswordPolicy::normalize('ｈａｓｓａｎ'))->toBe('ｈａｓｓａｎ');
});

it('finds a reused password whether or not the app hashed the NFC form', function () {
    $hashedNfc = new UserContext(hashes: [testHash(PasswordPolicy::normalize("ren\u{00E9} likes long walks"))]);

    expect(unscreened()->check("rene\u{0301} likes long walks", $hashedNfc)->codes())->toBe(['recently_used']);
});

// ----------------------------------------------------------------------
// Input checked before anything else
// ----------------------------------------------------------------------

it('reports too_long alone and runs no other rule', function () {
    $rule = spyRule('app_rule');

    expect(unscreened()->withRule($rule)->check(str_repeat('a', 129))->codes())->toBe(['too_long'])
        ->and($rule->calls)->toBe(0);
});

it('rejects input over the raw byte budget before looking at it', function () {
    $rule = spyRule();

    // 128 × 16 bytes is the budget; one more byte is rejected even though it is all one letter.
    expect(unscreened()->withRule($rule)->check(str_repeat('a', 128 * 16 + 1))->codes())->toBe(['too_long'])
        ->and($rule->calls)->toBe(0);
});

it('counts the maximum after NFC, so decomposed text is not penalised', function () {
    // 128 Hangul syllables typed decomposed: 384 code points and 1,152 bytes, but 128 characters after NFC.
    $decomposed = Normalizer::normalize(str_repeat('한', 128), Normalizer::FORM_D);

    expect(strlen($decomposed))->toBe(1152)
        ->and(unscreened()->check($decomposed)->passed())->toBeTrue()
        ->and(unscreened()->check($decomposed.'a')->codes())->toBe(['too_long']);
});

it('rejects bytes that are not valid UTF-8, before any other rule', function () {
    $rule = spyRule();

    expect(unscreened()->withRule($rule)->check(str_repeat("\xFF", 20))->codes())->toBe(['invalid_encoding'])
        ->and($rule->calls)->toBe(0);
});

it('rejects a NUL character, which would otherwise match a shorter bcrypt hash', function () {
    $context = new UserContext(hashes: [testHash('abcdefghijklmnop')]);

    expect(unscreened()->check("abcdefghijklmnop\0xyz", $context)->codes())->toBe(['nul_character']);
});

it('counts a decomposed accent as one character', function () {
    // 14 letters plus a combining accent: 15 code points as typed, 14 after normalization.
    expect(unscreened()->check("rene\u{0301} likes tea")->codes())->toBe(['too_short']);
});

// ----------------------------------------------------------------------
// Byte limit
// ----------------------------------------------------------------------

it('has no byte limit by default', function () {
    expect(unscreened()->maxBytes())->toBeNull()
        ->and(unscreened()->check(str_repeat('كلمة ', 20))->passed())->toBeTrue();
});

it('reports too_many_bytes alone and runs no other rule', function () {
    $rule = spyRule('app_rule');
    $policy = unscreened()->withMaxBytes(MaxBytes::BCRYPT)->withRule($rule);

    // 40 Arabic letters: well under 128 characters, but 80 bytes.
    expect($policy->check(str_repeat('ك', 40))->codes())->toBe(['too_many_bytes'])
        ->and($rule->calls)->toBe(0)
        ->and($policy->maxBytes())->toBe(72)
        ->and($policy->withoutMaxBytes()->check(str_repeat('ك', 40))->codes())->toBe(['app_rule']);
});

it('checks the byte limit on the NFC form too', function () {
    // 72 bytes as typed, 74 after NFC: U+0344 decomposes into two 2-byte marks.
    $password = str_repeat('1', 70)."\u{0344}";

    expect(unscreened()->withMaxBytes(72)->check($password)->codes())->toBe(['too_many_bytes']);
});

it('sets the byte limit from the hash algorithm', function (?string $algorithm, ?int $maxBytes) {
    expect(unscreened()->withMaxBytes(100)->withHashAlgorithm($algorithm)->maxBytes())->toBe($maxBytes);
})->with([
    'PASSWORD_BCRYPT' => [PASSWORD_BCRYPT, 72],
    'PASSWORD_DEFAULT' => [PASSWORD_DEFAULT, 72],
    'null, as password_hash() accepts' => [null, 72],
    'the name bcrypt' => ['bcrypt', 72],
    'the name in capitals' => ['BCRYPT', 72],
    'argon2i' => ['argon2i', null],
    'argon2id' => ['argon2id', null],
]);

it('refuses a hash algorithm it does not know', function () {
    unscreened()->withHashAlgorithm('md5');
})->throws(InvalidConfiguration::class, "Unknown hash algorithm 'md5'");

it('refuses a minimum length that no password could reach within the byte limit', function () {
    unscreened()->withMinLength(80)->withMaxBytes(72)->check(GOOD);
})->throws(InvalidConfiguration::class, 'cannot be greater than max_bytes');

// ----------------------------------------------------------------------
// Breach check
// ----------------------------------------------------------------------

it('does not call the breach checker when a quick rule fails', function () {
    $checker = spyBreachChecker(times: 5);
    $policy = PasswordPolicy::recommended()->withBreachCheck($checker, OnUnavailable::Reject);

    expect($policy->check('short')->codes())->toBe(['too_short'])
        ->and($checker->calls)->toBe(0);
});

it('calls the breach checker once the quick rules pass', function () {
    $checker = spyBreachChecker(times: 5);
    $policy = PasswordPolicy::recommended()->withBreachCheck($checker, OnUnavailable::Reject);

    expect($policy->check(GOOD)->codes())->toBe(['breached'])
        ->and($checker->calls)->toBe(1);
});

it('reports history and breach together when both fail', function () {
    $policy = PasswordPolicy::recommended()->withBreachCheck(spyBreachChecker(times: 5), OnUnavailable::Reject);

    expect($policy->check(GOOD, new UserContext(hashes: [testHash(GOOD)]))->codes())->toBe(['recently_used', 'breached']);
});

it('follows the outage choice the app made', function (OnUnavailable $choice, array $codes) {
    $policy = PasswordPolicy::recommended()->withBreachCheck(spyBreachChecker(down: true), $choice);

    expect($policy->check(GOOD)->codes())->toBe($codes);
})->with([
    'Reject' => [OnUnavailable::Reject, ['breach_check_unavailable']],
    'Allow' => [OnUnavailable::Allow, []],
    'from a config string' => [OnUnavailable::from('reject'), ['breach_check_unavailable']],
]);

it('replacing the breach check resets its minimum count', function () {
    $policy = PasswordPolicy::recommended()
        ->withBreachCheck(spyBreachChecker(times: 2), OnUnavailable::Reject, minOccurrences: 3)
        ->withBreachCheck(spyBreachChecker(times: 2), OnUnavailable::Reject);

    expect($policy->check(GOOD)->codes())->toBe(['breached']);
});

// ----------------------------------------------------------------------
// checkQuick()
// ----------------------------------------------------------------------

it('reports the same quick violations as check()', function () {
    $policy = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['mona']));
    $context = new UserContext(words: ['Mona']);

    expect($policy->checkQuick('mona', $context)->codes())
        ->toBe($policy->check('mona', $context)->codes())
        ->toBe(['too_short', 'blocklisted', 'context_word']);
});

it('never calls the breach checker, even when the quick rules pass', function () {
    $checker = spyBreachChecker(times: 5);
    $policy = PasswordPolicy::recommended()->withBreachCheck($checker, OnUnavailable::Reject);

    expect($policy->checkQuick(GOOD)->passed())->toBeTrue()
        ->and($checker->calls)->toBe(0);
});

it('never checks history', function () {
    $context = new UserContext(hashes: [testHash(GOOD)]);

    expect(unscreened()->checkQuick(GOOD, $context)->passed())->toBeTrue();
});

it('refuses a minimum above the maximum in checkQuick() too', function () {
    unscreened()->withMinLength(200)->checkQuick(GOOD);
})->throws(InvalidConfiguration::class, 'cannot be greater than max_length');

// ----------------------------------------------------------------------
// App rules
// ----------------------------------------------------------------------

it('runs quick app rules in check() and checkQuick(), with the user context', function () {
    $rule = spyRule('app_rule');
    $policy = unscreened()->withRule($rule);
    $context = new UserContext(words: ['Mona']);

    expect($policy->check(GOOD, $context)->codes())->toBe(['app_rule'])
        ->and($policy->checkQuick(GOOD)->codes())->toBe(['app_rule'])
        ->and($rule->calls)->toBe(2);

    $policy->check(GOOD, $context);
    expect($rule->context)->toBe($context);
});

it('runs slow app rules only in check(), after the quick rules pass', function () {
    $rule = spyRule('app_slow_rule');
    $policy = unscreened()->withSlowRule($rule);

    expect($policy->checkQuick(GOOD)->passed())->toBeTrue()
        ->and($policy->check('short')->codes())->toBe(['too_short'])
        ->and($rule->calls)->toBe(0)
        ->and($policy->check(GOOD)->codes())->toBe(['app_slow_rule'])
        ->and($rule->calls)->toBe(1);
});

it('keeps the password out of stack traces', function () {
    $previous = ini_set('zend.exception_ignore_args', '0');
    $throwing = new class implements Rule
    {
        public function check(#[SensitiveParameter] string $password, UserContext $context): ?Violation
        {
            throw new RuntimeException('boom');
        }
    };

    try {
        unscreened()->withRule($throwing)->check('my secret passphrase here');
    } catch (RuntimeException $e) {
        expect(print_r($e->getTrace(), true))->not->toContain('my secret passphrase here');
    } finally {
        ini_set('zend.exception_ignore_args', (string) $previous);
    }
});

// ----------------------------------------------------------------------
// Builder
// ----------------------------------------------------------------------

it('never changes the original policy', function () {
    $base = unscreened();
    $admins = $base->withMinLength(20);

    expect($base->check('sixteen chars ok')->passed())->toBeTrue()
        ->and($admins->check('sixteen chars ok')->codes())->toBe(['too_short'])
        ->and($base->minLength())->toBe(15)
        ->and($admins->minLength())->toBe(20);
});

it('can switch leet speak off', function () {
    $context = new UserContext(words: ['Mona Hassan Elsherif']);

    expect(unscreened()->withoutLeetSpeak()->check('m0na h4$$an el$herif', $context)->passed())->toBeTrue();
});

it('can switch history off', function () {
    $context = new UserContext(hashes: [testHash(GOOD)]);

    expect(unscreened()->withoutHistory()->check(GOOD, $context)->passed())->toBeTrue();
});

it('uses the hash verifier the app gives it for history', function () {
    $verifier = new class implements HashVerifier
    {
        public function verify(#[SensitiveParameter] string $password, string $hash): bool
        {
            return $hash === 'plain:'.$password;
        }
    };
    $policy = unscreened()->withHashVerifier($verifier);

    expect($policy->check(GOOD, new UserContext(hashes: ['plain:'.GOOD]))->codes())->toBe(['recently_used']);
});

it('can change the minimum context word length', function () {
    $policy = unscreened()->withMinLength(3);
    $context = new UserContext(words: ['Ali Omar']);

    expect($policy->check('ali', $context)->passed())->toBeTrue()
        ->and($policy->withContextMinWordLength(3)->check('ali', $context)->codes())->toBe(['context_word']);
});

it('can look for user words inside the password', function () {
    $context = new UserContext(words: ['Mona Hassan']);
    $policy = unscreened()->withContextSubstrings();

    expect($policy->check('mona walks along the river', $context)->codes())->toBe(['context_word'])
        ->and($policy->withoutContextSubstrings()->check('mona walks along the river', $context)->passed())->toBeTrue();
});

it('passes folded candidates to a custom blocklist', function () {
    $blocklist = new class implements CompertMe\PasswordPolicy\Blocklist
    {
        public array $received = [];

        public function contains(#[SensitiveParameter] string $password): bool
        {
            $this->received[] = $password;

            return $password === 'password is a secret';
        }
    };

    $codes = PasswordPolicy::recommended()->withBlocklist($blocklist)->check('ＰＡＳＳＷＯＲＤ is a $ecret')->codes();

    expect($codes)->toBe(['blocklisted'])
        ->and($blocklist->received)->toBe(['password is a $ecret', 'password is a secret']);
});

it('checks every blocklist given, and a new call replaces them', function () {
    $policy = PasswordPolicy::recommended()->withBlocklist(
        new InMemoryBlocklist(['correct horse battery staple']),
        new InMemoryBlocklist(['welcome to acme widgets']),
    );

    expect($policy->check(GOOD)->codes())->toBe(['blocklisted'])
        ->and($policy->check('welcome to acme widgets')->codes())->toBe(['blocklisted'])
        ->and($policy->withBlocklist(new InMemoryBlocklist(['other']))->check(GOOD)->passed())->toBeTrue();
});

it('catches a blocklisted password padded with spaces, without trimming anything else', function () {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['password']));

    expect($policy->check(' password ')->codes())->toBe(['blocklisted'])
        ->and($policy->check("password\u{00A0}")->codes())->toBe(['blocklisted'])
        ->and($policy->check(' my password ')->passed())->toBeTrue();
});

it('reads leet speak with a custom map', function () {
    $policy = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist(['my long and happy day']));

    expect($policy->check('m% long and happ% da%')->passed())->toBeTrue()
        ->and($policy->withLeetSpeak(['%' => 'y'])->check('m% long and happ% da%')->codes())->toBe(['blocklisted'])
        ->and($policy->withLeetSpeak()->check('my long and h@ppy d@y')->codes())->toBe(['blocklisted']);
});

it('matches custom leet keys however they are typed', function (array $map, string $password) {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['password']))->withLeetSpeak($map);

    expect($policy->check($password)->codes())->toBe(['blocklisted']);
})->with([
    'upper-case key' => [['X' => 'a'], 'pXssword'],
    'fullwidth key' => [['％' => 'a'], 'p％ssword'],
    'upper-case replacement' => [['%' => 'A'], 'p%ssword'],
    'longer key wins over a shorter one' => [['%' => 'x', '%%' => 'a'], 'p%%ssword'],
]);

it('hands a custom blocklist each folded form once, exactly as blocklistForm() gives it', function () {
    $list = new class implements CompertMe\PasswordPolicy\Blocklist
    {
        public array $received = [];

        public function contains(#[SensitiveParameter] string $password): bool
        {
            $this->received[] = $password;

            return $password === PasswordPolicy::blocklistForm('Café Noir');
        }
    };
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist($list);

    expect($policy->check('CAFÉ NOIR')->codes())->toBe(['blocklisted']);

    // Upper case once made the trimmed form look new, so every form was asked twice.
    $list->received = [];
    $policy->check('P@SSW0RD');
    expect($list->received)->toBe(['p@ssw0rd', 'password']);
});

it('refuses a leet speak map that is not text to text', function (array $map) {
    expect(fn () => unscreened()->withLeetSpeak($map))->toThrow(InvalidConfiguration::class, 'leet speak map');
})->with([
    'empty replacement' => [['%' => '']],
    'number as replacement' => [['%' => 1]],
    'invisible key' => [["\u{200B}" => 'a']],
    'invisible replacement' => [['%' => "\u{200B}"]],
    'a partial UTF-8 byte as key' => [["\xA9" => 'e']],
]);

it('checks app-wide words for every user, as whole passwords by default', function () {
    $policy = unscreened()->withContextWords(['Acme Widgets']);

    expect($policy->check('Acme Widgets Ltd!')->passed())->toBeTrue()
        ->and(unscreened()->withMinLength(8)->withContextWords(['Acme Widgets'])->check('acme-widgets')->codes())
        ->toBe(['context_word'])
        ->and($policy->check('acmewidgets2026xyz')->passed())->toBeTrue()
        ->and($policy->withContextSubstrings()->check('acmewidgets2026xyz')->codes())->toBe(['context_word'])
        ->and($policy->check('mona hassan elsherif', new UserContext(words: ['Mona Hassan Elsherif']))->codes())
        ->toBe(['context_word']);
});

it('replaces app-wide words on a second call', function () {
    $policy = unscreened()->withMinLength(8)->withContextWords(['Acme Widgets'])->withContextWords(['Globex Corp']);

    expect($policy->check('acme widgets')->passed())->toBeTrue()
        ->and($policy->check('globex corp')->codes())->toBe(['context_word']);
});

it('checks only the most recent hashes, up to the history limit', function () {
    // The match is the twelfth hash: past the default limit of five.
    $hashes = [...array_map(fn (int $i) => testHash("older passphrase number {$i}"), range(1, 11)), testHash(GOOD)];
    $context = new UserContext(hashes: $hashes);

    expect(unscreened()->check(GOOD, $context)->passed())->toBeTrue()
        ->and(unscreened()->withHistoryLimit(12)->check(GOOD, $context)->codes())->toBe(['recently_used']);
});

it('can add and remove a blocklist', function () {
    $listed = PasswordPolicy::recommended()->withBlocklist(new InMemoryBlocklist([GOOD]));

    expect($listed->check(GOOD)->codes())->toBe(['blocklisted'])
        ->and($listed->withoutBlocklist()->withoutScreening()->check(GOOD)->passed())->toBeTrue();
});

it('refuses a length or count below 1', function (Closure $build, string $message) {
    expect($build)->toThrow(InvalidConfiguration::class, $message);
})->with([
    'min length' => [fn () => unscreened()->withMinLength(0), 'min_length must be at least 1'],
    'max length' => [fn () => unscreened()->withMaxLength(0), 'max_length must be at least 1'],
    'min occurrences' => [
        fn () => unscreened()->withBreachCheck(spyBreachChecker(), OnUnavailable::Reject, 0),
        'min_occurrences must be at least 1',
    ],
]);

it('refuses a minimum above the maximum when checking', function () {
    unscreened()->withMinLength(200)->check(GOOD);
})->throws(InvalidConfiguration::class, 'cannot be greater than max_length');

it('allows raising both limits in either order', function () {
    expect(unscreened()->withMinLength(200)->withMaxLength(300)->check(str_repeat('ab', 100))->passed())->toBeTrue();
});

// ----------------------------------------------------------------------
// fromArray()
// ----------------------------------------------------------------------

it('uses recommended values for keys that are missing', function () {
    expect(PasswordPolicy::fromArray([])->withoutScreening()->check('fourteen chars')->codes())->toBe(['too_short']);
});

it('reads every supported setting', function () {
    $policy = PasswordPolicy::fromArray([
        'min_length' => 10,
        'max_length' => 64,
        'max_bytes' => 72,
        'leet_speak' => false,
        'history' => false,
        'context_min_word_length' => 3,
        'context_substrings' => true,
        'history_limit' => 3,
        'context_words' => ['Globex Corp'],
    ])->withoutScreening();

    expect($policy->check('ten chars!')->passed())->toBeTrue()
        ->and($policy->minLength())->toBe(10)
        ->and($policy->maxLength())->toBe(64)
        ->and($policy->maxBytes())->toBe(72)
        ->and(PasswordPolicy::fromArray(['max_bytes' => null])->maxBytes())->toBeNull()
        ->and($policy->check(str_repeat('ab', 33))->codes())->toBe(['too_long'])
        ->and($policy->check('ali likes walks', new UserContext(words: ['Ali']))->codes())->toBe(['context_word'])
        ->and($policy->check('h4ssan likes walks', new UserContext(words: ['Hassan']))->passed())->toBeTrue()
        ->and($policy->check('ten chars!', new UserContext(hashes: [testHash('ten chars!')]))->passed())->toBeTrue()
        ->and($policy->check('globex corporation')->codes())->toBe(['context_word'])
        ->and(fn () => PasswordPolicy::fromArray(['context_words' => 'Globex']))
        ->toThrow(InvalidConfiguration::class, 'context_words must be a list');
});

it('accepts numbers and flags written as strings, with spaces, as env variables arrive', function () {
    $policy = PasswordPolicy::fromArray([
        'min_length' => ' 10 ',
        'history' => 'false',
        'leet_speak' => ' TRUE',
        'context_substrings' => '0',
    ])->withoutScreening();

    expect($policy->minLength())->toBe(10)
        ->and($policy->check('ten chars!', new UserContext(hashes: [testHash('ten chars!')]))->passed())->toBeTrue();
});

it('names an unknown key, including the old breach_check', function (string $key) {
    expect(fn () => PasswordPolicy::fromArray([$key => 10]))
        ->toThrow(InvalidConfiguration::class, "Unknown password policy setting(s): {$key}");
})->with(['min_lenght', 'breach_check']);

it('refuses values of the wrong type', function (array $config, string $message) {
    expect(fn () => PasswordPolicy::fromArray($config))->toThrow(InvalidConfiguration::class, $message);
})->with([
    'text for a number' => [['min_length' => 'abc'], "min_length must be a whole number written like 15 (no sign, no leading zeros), 'abc' given"],
    'negative as text' => [['min_length' => '-5'], 'min_length must be a whole number'],
    'leading zero' => [['min_length' => '015'], "no leading zeros), '015' given"],
    'too big for PHP' => [['min_length' => '99999999999999999999999'], "min_length is too big, '99999999999999999999999' given"],
    'text for a flag' => [['leet_speak' => 'yes'], 'leet_speak must be true or false'],
    'a number other than 0 or 1 for a flag' => [['history' => 2], 'history must be true or false'],
    'text for a flag shows the value' => [['history' => 'yes'], "'yes' given"],
]);

it('refuses a minimum above the maximum', function () {
    PasswordPolicy::fromArray(['min_length' => 50, 'max_length' => 40]);
})->throws(InvalidConfiguration::class, 'cannot be greater than max_length');
