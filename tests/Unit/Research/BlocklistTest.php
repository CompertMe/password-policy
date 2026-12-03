<?php

/*
 * Research area C: the blocklist.
 * Covered elsewhere: C1 (InMemoryBlocklistTest "does not match a part of the
 * password", RealWorldTest "accepts passwords that only contain a blocklisted
 * one"), C7 (PasswordPolicyTest "checks every blocklist given, and a new call
 * replaces them", PolicyEdgeCasesTest warmUp tests).
 */

use CompertMe\PasswordPolicy\Blocklist;
use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\Blocklists\InMemoryBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\PasswordPolicy;

require_once __DIR__.'/fixtures.php';

/** A blocklist that records every value it is asked about and answers with $answer. */
function researchSpyBlocklist(bool $answer): Blocklist
{
    return new class($answer) implements Blocklist
    {
        /** @var list<string> */
        public array $asked = [];

        public function __construct(private readonly bool $answer) {}

        public function contains(#[SensitiveParameter] string $password): bool
        {
            $this->asked[] = $password;

            return $this->answer;
        }
    };
}

test('folded spellings of a blocked entry are all blocked [C2, P001-R10]', function (string $typed, string $entry) {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist([$entry]));

    expect($policy->check($typed)->has('blocklisted'))->toBeTrue();
})->with(function () {
    $rows = [
        'fullwidth' => ["\u{FF50}\u{FF41}\u{FF53}\u{FF53}\u{FF57}\u{FF4F}\u{FF52}\u{FF44}", 'password'],
        'ligature' => ["\u{FB01}le password", 'file password'],
        'Turkish dotless i' => ["p\u{0131}nkfloyd", 'pinkfloyd'],
        'accents' => ['pässwörd', 'password'],
        'upper case' => ['PASSWORD', 'password'],
        'invisible characters' => ["pass\u{200B}wo\u{200F}rd\u{FEFF}", 'password'],
        'leet' => ['p@$$w0rd', 'password'],
        'leet with digits' => ['5un5h1n3', 'sunshine'],
    ];

    foreach (researchArabicVariants() as $name => [$typed, $entry]) {
        $rows["Arabic {$name}"] = [$typed, $entry];
    }

    return $rows;
})->group('research');

test('edge spaces and no-break spaces do not hide a blocked entry [C3, P001-R11]', function (string $password) {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['password']));

    expect($policy->check($password)->codes())->toBe(['blocklisted']);
})->with([' password ', "password\u{00A0}", "\u{00A0}\u{00A0}password", "\u{3000}password\t"])->group('research');

test('an AI-style entry blocks the exact value only, never a passphrase that contains it [C4, research decision: exact match]', function () {
    $policy = PasswordPolicy::recommendedWithMfa()->withBlocklist(new InMemoryBlocklist(['Tr0ub4dor&3Xk9!']));

    expect($policy->check('Tr0ub4dor&3Xk9!')->codes())->toBe(['blocklisted'])
        ->and($policy->check('my vault Tr0ub4dor&3Xk9! for work')->passed())->toBeTrue();
})->group('research');

test('a blocklist file deleted before its first use fails closed [C5, P001-R12]', function () {
    $path = tempnam(sys_get_temp_dir(), 'research');
    file_put_contents($path, "password\n");
    $policy = PasswordPolicy::recommended()->withBlocklist(new FileBlocklist($path));
    unlink($path);

    expect(fn () => $policy->check('password'))->toThrow(InvalidConfiguration::class, 'could not be opened')
        ->and(fn () => $policy->warmUp())->toThrow(InvalidConfiguration::class);
})->group('research');

test('a custom blocklist gets folded forms, each once, and the search stops at the first hit [C6, README "Your own blocklist"]', function () {
    $missing = researchSpyBlocklist(false);
    PasswordPolicy::recommendedWithMfa()->withBlocklist($missing)->check('  P@ssW0rd Long Phrase ');

    $hit = researchSpyBlocklist(true);
    $second = researchSpyBlocklist(false);
    PasswordPolicy::recommendedWithMfa()->withBlocklist($hit, $second)->check('  P@ssW0rd Long Phrase ');

    expect(count($missing->asked))->toBeGreaterThan(1)
        ->and($missing->asked)->toBe(array_values(array_unique($missing->asked)))
        ->and(array_map(PasswordPolicy::blocklistForm(...), $missing->asked))->toBe($missing->asked)
        ->and($hit->asked)->toHaveCount(1)
        ->and($second->asked)->toBe([]);
})->group('research');
