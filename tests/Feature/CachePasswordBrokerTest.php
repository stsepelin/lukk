<?php

declare(strict_types=1);

use Illuminate\Auth\Passwords\CacheTokenRepository;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Schema;
use Lukk\Actions\ChangePassword;
use Lukk\Actions\DeleteAccount;
use Lukk\Actions\ExportAccount;
use Lukk\Lukk;
use Lukk\Models\RefreshToken;
use Lukk\Tests\Fixtures\User;

beforeEach(function () {
    // The cache driver was added during Laravel 12.
    if (! class_exists(CacheTokenRepository::class)) {
        $this->markTestSkipped('This Laravel version has no cache password broker.');
    }
    config([
        'lukk.features.password_reset' => false,
        'lukk.password_reset.broker' => 'cached',
        'auth.passwords.cached' => ['provider' => 'users', 'driver' => 'cache', 'store' => 'array'],
    ]);
});

it('invalidates only the selected account’s cache reset even after reset routes are disabled', function (bool $erase, bool $table) {
    $user = User::factory()->create();
    $other = User::factory()->create();
    if ($table) {
        Password::createToken($user);
    } else {
        Schema::drop('password_reset_tokens');
    }
    $broker = resetBroker('cached');
    $token = $broker->createToken($user);
    $otherToken = $broker->createToken($other);
    expect($broker->tokenExists($user, $token))->toBeTrue();

    if ($erase) {
        app(DeleteAccount::class)($user);
        expect($user->fresh())->toBeNull();
    } else {
        app(ChangePassword::class)($user, 'password', 'changed-password-1', null);
    }

    expect($broker->tokenExists($user, $token))->toBeFalse()
        ->and($broker->tokenExists($other, $otherToken))->toBeTrue();
    if ($table) {
        expect(DB::table('password_reset_tokens')->value('email'))->toBe($user->email);
    }
    if (! $erase) {
        expect($broker->tokenExists($user, $broker->createToken($user)))->toBeTrue();
    }
})->with(['erasure' => true, 'change' => false])->with(['unmigrated' => false, 'unrelated SQL broker' => true]);

it('ignores a different broker’s SQL metadata when exporting with the cache driver', function () {
    $user = User::factory()->create();
    Password::createToken($user);
    resetBroker('cached')->createToken($user);
    expect(app(ExportAccount::class)($user)['password_reset'])->toBeNull();
});

it('uses the default cache broker without opening a stale SQL connection setting', function () {
    config([
        'lukk.password_reset.broker' => null,
        'auth.defaults.passwords' => 'cached',
        'auth.passwords.cached.connection' => 'unused',
    ]);
    $user = User::factory()->create();
    $broker = resetBroker('cached');
    $token = $broker->createToken($user);
    app(DeleteAccount::class)($user);
    expect($broker->tokenExists($user, $token))->toBeFalse();
});

it('aborts disposal on broker failure and rolls back database changes', function () {
    Schema::drop('password_reset_tokens');
    $user = User::factory()->create();
    $user->startSession();
    Password::shouldReceive('broker')->with('cached')->once()->andThrow(new RuntimeException('cache unavailable'));
    expect(fn () => app(DeleteAccount::class)($user))->toThrow(RuntimeException::class, 'cache unavailable')
        ->and($user->fresh())->not->toBeNull()
        ->and(RefreshToken::where('user_id', $user->id)->whereNotNull('revoked_at')->count())->toBe(1);
});

it('keeps a cache reset invalidated even if subsequent account disposal fails', function () {
    Schema::drop('password_reset_tokens');
    $user = User::factory()->create();
    $broker = resetBroker('cached');
    $token = $broker->createToken($user);
    Lukk::deleteUserUsing(fn () => throw new RuntimeException('disposal failed'));

    expect(fn () => app(DeleteAccount::class)($user))->toThrow(RuntimeException::class, 'disposal failed')
        ->and($user->fresh())->not->toBeNull()
        ->and($broker->tokenExists($user, $token))->toBeFalse()
        ->and($broker->tokenExists($user, $broker->createToken($user)))->toBeTrue();
});
