<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Lukk\Http\Requests\RegisterRequest;
use Lukk\Support\NormalizedPasswordPolicy;
use Lukk\Tests\Fixtures\Admin;
use Lukk\Tests\Fixtures\User;

uses()->group('registration');

/**
 * The rules that failed for `$field` when registering with `$overrides`.
 *
 * @param  array<string, mixed>  $overrides
 * @return array<string, mixed>
 */
function failedRules(string $field, array $overrides): array
{
    return failedRulesFor((new RegisterRequest)->rules(), array_merge([
        'name' => 'New User',
        'email' => 'new@user.com',
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
    ], $overrides), $field);
}

it('applies each default rule on its own', function (string $field, array $overrides, string $rule) {
    User::factory()->create(['email' => 'taken@user.com']);

    expect(failedRules($field, $overrides))->toHaveKey($rule);
})->with([
    'name required' => ['name', ['name' => null], 'Required'],
    'name a string' => ['name', ['name' => ['x']], 'String'],
    'name bounded' => ['name', ['name' => str_repeat('a', 256)], 'Max'],
    // pdo_pgsql ends a bound string at NUL: the row would hold a different name than was validated.
    'name without a NUL byte' => ['name', ['name' => "New\0Admin"], 'NotRegex'],
    // Whatever sign-in refuses, registration must refuse first, or the account could never sign in.
    'email without an invisible character' => ['email', ['email' => "new\u{200B}@user.com"], 'NotRegex'],
    'email required' => ['email', ['email' => null], 'Required'],
    'email a string' => ['email', ['email' => ['x']], 'String'],
    'email bounded' => ['email', ['email' => str_repeat('a', 250).'@x.com'], 'Max'],
    'email well-formed' => ['email', ['email' => 'not-an-email'], 'Email'],
    'email unique' => ['email', ['email' => 'taken@user.com'], 'Unique'],
    'password required' => ['password', ['password' => null], 'Required'],
    'password confirmed' => ['password', ['password_confirmation' => 'other-password-123'], 'Confirmed'],
    'password bounded' => ['password', ['password' => str_repeat('a', 256), 'password_confirmation' => str_repeat('a', 256)], 'Max'],
    // The NUL-byte and type checks live in `after()`, for every rule set; BcryptLengthTest pins them.
    'password meets the defaults' => ['password', ['password' => 'short', 'password_confirmation' => 'short'], NormalizedPasswordPolicy::class],
]);

it('applies each rule to a username identifier too', function (array $overrides, string $rule) {
    Schema::table('users', fn (Blueprint $table) => $table->string('username')->nullable());
    config(['lukk.username' => 'username']);
    User::factory()->create(['username' => 'taken']);

    expect(failedRules('username', $overrides))->toHaveKey($rule);
})->with([
    'required' => [[], 'Required'],
    'a string' => [['username' => ['x']], 'String'],
    'bounded' => [['username' => str_repeat('a', 256)], 'Max'],
    'unique' => [['username' => 'taken'], 'Unique'],
    'without an invisible character' => [['username' => "new\0user"], 'NotRegex'],
]);

it('keys the identifier on email when lukk.username is null', function () {
    config(['lukk.username' => null]);

    expect((new RegisterRequest)->rules())->toHaveKey('email')->not()->toHaveKey('');
});

it('checks uniqueness against the configured user provider\'s table', function () {
    Schema::create('admins', function (Blueprint $table) {
        $table->id();
        $table->string('email')->unique();
        $table->string('password');
    });
    config([
        'lukk.user_provider' => 'admins',
        'auth.providers.admins' => ['driver' => 'eloquent', 'model' => Admin::class],
    ]);
    Admin::query()->forceCreate(['email' => 'boss@user.com', 'password' => 'x']);

    expect(failedRules('email', ['email' => 'boss@user.com']))->toHaveKey('Unique');
});
