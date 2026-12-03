<?php

use CompertMe\PasswordPolicy\Blocklists\FileBlocklist;
use CompertMe\PasswordPolicy\Exceptions\InvalidConfiguration;
use CompertMe\PasswordPolicy\PasswordPolicy;

beforeEach(function () {
    $this->path = tempnam(sys_get_temp_dir(), 'blocklist');
});

afterEach(function () {
    @unlink($this->path);
});

it('finds an entry, ignoring case', function () {
    file_put_contents($this->path, "password\nSunshine\n");
    $list = new FileBlocklist($this->path);

    expect($list->contains('PASSWORD'))->toBeTrue()
        ->and($list->contains('sunshine'))->toBeTrue()
        ->and($list->contains('something else'))->toBeFalse();
});

it('handles Windows line endings, a byte order mark, blank lines and a missing final newline', function () {
    file_put_contents($this->path, "\u{FEFF}password\r\n\r\n\nsunshine");
    $list = new FileBlocklist($this->path);

    expect($list->contains('password'))->toBeTrue()
        ->and($list->contains('sunshine'))->toBeTrue()
        ->and($list->count())->toBe(2);
});

it('keeps spaces that are part of an entry', function () {
    file_put_contents($this->path, " leading and trailing \n");

    expect((new FileBlocklist($this->path))->contains(' leading and trailing '))->toBeTrue();
});

it('keeps short entries, since folding can turn a long password into one', function () {
    // 8 halfwidth "ｶﾞ" pairs are 16 characters as typed, and fold to the 8-character entry.
    file_put_contents($this->path, str_repeat('ガ', 8)."\n");
    $policy = PasswordPolicy::recommended()->withBlocklist(new FileBlocklist($this->path));

    expect($policy->check(str_repeat('ｶﾞ', 8))->codes())->toBe(['blocklisted']);
});

it('reads the file only once', function () {
    file_put_contents($this->path, "password\n");
    $list = new FileBlocklist($this->path);
    $list->contains('anything');

    file_put_contents($this->path, "sunshine\n");

    expect($list->contains('password'))->toBeTrue()
        ->and($list->contains('sunshine'))->toBeFalse();
});

it('throws when the file is missing, instead of allowing everything', function () {
    new FileBlocklist('/no/such/blocklist.txt');
})->throws(InvalidConfiguration::class, 'Blocklist file not found or not readable: /no/such/blocklist.txt');

it('throws for an empty file as soon as it is built', function () {
    file_put_contents($this->path, '');

    new FileBlocklist($this->path);
})->throws(InvalidConfiguration::class, 'Blocklist file is empty: ');

it('throws on first use for a file with only blank lines or a byte order mark', function (string $contents) {
    file_put_contents($this->path, $contents);
    $list = new FileBlocklist($this->path);

    expect(fn () => $list->contains('password'))->toThrow(InvalidConfiguration::class, 'Blocklist file has no entries: ');
})->with([
    'blank lines' => ["\n\r\n\n"],
    'byte order mark only' => ["\u{FEFF}\n"],
]);

it('splits lines on every kind of line ending', function () {
    // A lone \r (old Mac files) used to merge two entries into one.
    file_put_contents($this->path, "password\rsunshine\r\nmoonlight\n");
    $list = new FileBlocklist($this->path);

    expect($list->count())->toBe(3)
        ->and($list->contains('sunshine'))->toBeTrue();
});

it('skips lines of only spaces or NULs, and refuses a file of nothing else', function () {
    file_put_contents($this->path, "   \n\0\0\n");
    $list = new FileBlocklist($this->path);

    expect(fn () => $list->contains('x'))->toThrow(InvalidConfiguration::class, 'has no entries');
});

it('refuses a UTF-16 file instead of loading garbage', function (string $bom) {
    file_put_contents($this->path, $bom."p\0a\0s\0s\0");
    $list = new FileBlocklist($this->path);

    expect(fn () => $list->contains('pass'))->toThrow(InvalidConfiguration::class, 'UTF-16');
})->with(['little endian' => "\xFF\xFE", 'big endian' => "\xFE\xFF"]);

it('keeps a very long line and the line after it intact', function () {
    file_put_contents($this->path, str_repeat('a', 2 * 1024 * 1024)."\npassword\n");
    $list = new FileBlocklist($this->path);

    expect($list->count())->toBe(2)
        ->and($list->contains('password'))->toBeTrue();
});

it('throws a clear error when the file was replaced by a directory before first use', function () {
    file_put_contents($this->path, "password\n");
    $list = new FileBlocklist($this->path);
    unlink($this->path);
    mkdir($this->path);

    try {
        expect(fn () => $list->contains('password'))->toThrow(InvalidConfiguration::class, 'could not be opened');
    } finally {
        rmdir($this->path);
        touch($this->path);
    }
});

it('keeps using the loaded list after the file is deleted', function () {
    file_put_contents($this->path, "password\n");
    $list = new FileBlocklist($this->path);
    $list->contains('anything');
    unlink($this->path);

    expect($list->contains('password'))->toBeTrue();
    touch($this->path);
});

it('works inside a policy, leet speak included', function () {
    file_put_contents($this->path, "correct horse battery staple\n");
    $policy = PasswordPolicy::recommended()->withBlocklist(new FileBlocklist($this->path));

    expect($policy->check('c0rr3ct h0r$3 batt3ry $tapl3')->codes())->toBe(['blocklisted']);
});
