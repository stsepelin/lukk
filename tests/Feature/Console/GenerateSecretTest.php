<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;

/**
 * Where the fixture `.env` lives for this test file.
 *
 * Derived, not stored. It used to be `$this->envPath`, assigned to the TestCase from inside a Pest
 * closure — a dynamic property declared nowhere, which the analyser cannot see and a future PHP
 * deprecates. Same process, same path, so every hook agrees without holding state.
 */
function secretEnvPath(): string
{
    return sys_get_temp_dir().'/lukk-secret-test-'.getmypid().'.env';
}
beforeEach(function () {
    app()->useEnvironmentPath(dirname(secretEnvPath()));
    app()->loadEnvironmentFrom(basename(secretEnvPath()));
});

afterEach(function () {
    @unlink(secretEnvPath());
});

it('writes a fresh 256-bit secret into the .env file', function () {
    config(['lukk.secret' => null]); // simulate an unconfigured install
    file_put_contents(secretEnvPath(), "APP_NAME=Lukk\n");

    command('lukk:secret')
        ->expectsOutputToContain('Lukk signing secret set successfully.')
        ->assertSuccessful();

    $contents = file_get_contents(secretEnvPath());
    assert($contents !== false);
    expect($contents)->toMatch('/^LUKK_SECRET=[0-9a-f]{64}$/m');
    // The running config reflects the new key immediately.
    expect(strlen((string) config('lukk.secret')))->toBe(64);
});

it('replaces an existing secret in place with --force', function () {
    file_put_contents(secretEnvPath(), "LUKK_SECRET=old\nLUKK_ISSUER=https://api.example.com\n");

    command('lukk:secret', ['--force' => true])->assertSuccessful();

    $contents = file_get_contents(secretEnvPath());
    assert($contents !== false);
    expect($contents)
        ->not()->toContain('LUKK_SECRET=old')
        ->toContain('LUKK_ISSUER=https://api.example.com')
        ->toMatch('/^LUKK_SECRET=[0-9a-f]{64}$/m');
    // No duplicate key appended.
    expect(substr_count($contents, 'LUKK_SECRET='))->toBe(1);
});

it('writes a per-guard secret to LUKK_<GUARD>_SECRET with --guard', function () {
    file_put_contents(secretEnvPath(), "APP_NAME=Lukk\n");

    command('lukk:secret', ['--guard' => 'admin'])->assertSuccessful();

    $contents = file_get_contents(secretEnvPath());
    assert($contents !== false);
    expect($contents)->toMatch('/^LUKK_ADMIN_SECRET=[0-9a-f]{64}$/m')
        ->not()->toContain('LUKK_SECRET=');
    // The running config reflects the new per-guard key.
    expect(strlen((string) config('lukk.guards.admin.secret')))->toBe(64);
});

it('prints the secret without writing when given --show', function () {
    file_put_contents(secretEnvPath(), "LUKK_SECRET=keepme\n");

    command('lukk:secret', ['--show' => true])->assertSuccessful();

    expect(file_get_contents(secretEnvPath()))->toContain('LUKK_SECRET=keepme');
});

it('aborts when no .env file exists', function () {
    command('lukk:secret', ['--force' => true])
        ->expectsOutputToContain('No .env file found.')
        ->assertFailed();
});

it('aborts without writing when the user declines to overwrite', function () {
    config(['lukk.secret' => str_repeat('a', 64)]);
    file_put_contents(secretEnvPath(), 'LUKK_SECRET='.str_repeat('a', 64)."\n");

    command('lukk:secret')
        ->expectsConfirmation('A Lukk secret already exists. Overwrite it?', 'no')
        ->assertFailed();

    expect(file_get_contents(secretEnvPath()))->toContain('LUKK_SECRET='.str_repeat('a', 64));
});

it('appends the secret after one blank line, keeping what the file held', function (string $before) {
    config(['lukk.secret' => null]);
    file_put_contents(secretEnvPath(), $before);

    command('lukk:secret')->assertSuccessful();

    expect(file_get_contents(secretEnvPath()))->toMatch('/\AAPP_NAME=Lukk\n\nLUKK_SECRET=[0-9a-f]{64}\n\z/');
})->with([
    'no trailing newline' => ['APP_NAME=Lukk'],
    'trailing newlines' => ["APP_NAME=Lukk\n\n"],
]);

it('maps a dashed guard name onto an env variable name', function () {
    file_put_contents(secretEnvPath(), "APP_NAME=Lukk\n");

    command('lukk:secret', ['--guard' => 'back-office'])->assertSuccessful();

    expect(file_get_contents(secretEnvPath()))->toMatch('/^LUKK_BACK_OFFICE_SECRET=[0-9a-f]{64}$/m');
});

it('treats LUKK_SECRET=false as no secret, rather than asking to overwrite one', function () {
    // `env()` reads the literal `false` as a boolean, so this is what an unset placeholder looks like.
    config(['lukk.secret' => false]);
    file_put_contents(secretEnvPath(), "LUKK_SECRET=false\n");

    command('lukk:secret')->assertSuccessful();

    expect(file_get_contents(secretEnvPath()))->toMatch('/^LUKK_SECRET=[0-9a-f]{64}$/m');
});

it('prints only the secret with --show', function () {
    expect(Artisan::call('lukk:secret', ['--show' => true]))->toBe(0)
        ->and(Artisan::output())->toMatch('/\A[0-9a-f]{64}\n\z/');
});

it('refuses a guard name that cannot be an env variable, rather than rewriting another line', function (string $guard) {
    // The name went into a regex unescaped: `a.b` maps to `LUKK_A.B_SECRET`, whose `.` matched any
    // character, so `LUKK_AXB_SECRET` — another guard's secret — was the line overwritten.
    file_put_contents(secretEnvPath(), "LUKK_AXB_SECRET=keep-me\n");

    command('lukk:secret', ['--guard' => $guard])
        ->expectsOutputToContain('A guard name may only contain letters, digits')
        ->assertFailed();

    expect(file_get_contents(secretEnvPath()))->toBe("LUKK_AXB_SECRET=keep-me\n");
})->with(['a dot' => ['a.b'], 'a space' => ['a b'], 'a regex quantifier' => ['a+']]);
