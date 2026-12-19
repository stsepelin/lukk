<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Lukk\Http\Requests\RegisterRequest;
use Lukk\Tests\Fixtures\User;
use Lukk\Tests\UsernameTestCase;

// Outside Feature/ so this file can bind its own base case — one that boots with the identifier
// overridden to `username` and a matching users table — proving login + register by a non-email column.
uses(UsernameTestCase::class)->group('registration');

it('authenticates by username instead of email', function () {
    User::factory()->create(['username' => 'ada']);

    $this->postJson('/auth/login', ['username' => 'ada', 'password' => 'password'])
        ->assertOk()
        ->assertJsonStructure(['access_token', 'refresh_token']);
});

it('keys a failed-login error on the configured identifier, not email', function () {
    User::factory()->create(['username' => 'ada']);

    $this->postJson('/auth/login', ['username' => 'ada', 'password' => 'wrong-pw'])
        ->assertStatus(422)
        ->assertJsonValidationErrors('username');
});

it('registers by username instead of email', function () {
    Notification::fake();

    $this->postJson('/auth/register', [
        'name' => 'New User',
        'username' => 'newbie',
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
    ])->assertOk()->assertJsonStructure(['access_token']);

    $user = User::where('username', 'newbie')->firstOrFail();
    expect($user)->not->toBeNull()->and($user->name)->toBe('New User');
});

it('refuses a username that is not valid UTF-8 before the uniqueness query', function () {
    // The `email` rule refuses such bytes in an address; a username had only `string`, so `\xFF` reached
    // the `unique` lookup — SQLSTATE 22021 and a 500 on PostgreSQL.
    DB::enableQueryLog();

    $this->post('/auth/register', [
        'name' => 'Ada', 'username' => "\xFF", 'password' => 'password-123', 'password_confirmation' => 'password-123',
    ], ['Accept' => 'application/json'])->assertStatus(422)->assertJsonValidationErrors('username');

    expect(collect(DB::getQueryLog())->filter(fn ($q) => str_contains($q['query'], 'users')))->toBeEmpty();

    // Pin the UTF-8 check independently of the invisible-character rule.
    expect(failedRulesFor((new RegisterRequest)->rules(), ['username' => "\xFF"], 'username'))->toHaveKey('Regex');
});
