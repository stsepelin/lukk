<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Schema;
use Lukk\Actions\ExportAccount;
use Lukk\Auth\LoginRateLimiter;
use Lukk\Contracts\LockoutRepository;
use Lukk\Contracts\PasskeyRepository;
use Lukk\Contracts\RefreshTokenRepository;
use Lukk\Support\NewPasskey;
use Lukk\Tests\Fixtures\InMemoryPasskeyRepository;
use Lukk\Tests\Fixtures\RecordingLockoutRepository;
use Lukk\Tests\Fixtures\User;

uses()->group('account-deletion');

it('exports the sessions, passkeys and two-factor state lukk holds', function () {
    config(['lukk.features.two_factor' => true]);
    $user = User::factory()->create(['email' => 'subject@example.test']);
    $user->startSession();
    $user->forceFill([
        'two_factor_secret' => Crypt::encryptString('JBSWY3DPEHPK3PXP'),
        'two_factor_confirmed_at' => now(),
    ])->save();

    $export = app(ExportAccount::class)($user->refresh());

    expect($export['account']['identifier'])->toBe('subject@example.test')
        ->and($export['sessions'])->toHaveCount(1)
        ->and($export['sessions'][0])->toHaveKeys(['session', 'created_at', 'expires_at'])
        ->and($export['two_factor']['enabled'])->toBeTrue();

    // VALUES, not just keys. `toHaveKeys` passes on `null`, so every timestamp could be null and
    // this test stayed green — while `RefreshTokenRecord::$createdAt` exists specifically to feed
    // this export. An export of nulls is a technically-complete Art. 15 answer that tells the
    // subject nothing.
    expect($export['sessions'][0]['session'])->toBeString()->not()->toBeEmpty()
        ->and($export['sessions'][0]['created_at'])->toBeString()
        ->and($export['sessions'][0]['expires_at'])->toBeString()
        ->and($export['generated_at'])->toBeString();

    // ISO-8601, and actually parseable — the format the whole file claims to emit.
    expect(Carbon::parse($export['sessions'][0]['created_at'])->toIso8601String())
        ->toBe($export['sessions'][0]['created_at']);
});

it('never exports credential material', function () {
    // A TOTP secret, recovery codes and a refresh-token hash are not personal data the subject is
    // entitled to receive in any useful sense — they are secrets whose only use is authenticating AS
    // them. Art. 15(4): the right of access must not adversely affect others, and handing a live
    // second factor to whoever intercepts the export is exactly that.
    config(['lukk.features.two_factor' => true]);
    $user = User::factory()->create();
    $pair = $user->startSession();
    $user->forceFill([
        'two_factor_secret' => Crypt::encryptString('JBSWY3DPEHPK3PXP'),
        'two_factor_recovery_codes' => Crypt::encryptString(json_encode(['code-one'], JSON_THROW_ON_ERROR)),
        'two_factor_confirmed_at' => now(),
    ])->save();

    $serialized = json_encode(app(ExportAccount::class)($user->refresh()));

    expect($serialized)->not()->toContain('JBSWY3DPEHPK3PXP')
        ->and($serialized)->not()->toContain('code-one')
        ->and($serialized)->not()->toContain(hash('sha256', $pair->refreshToken))
        ->and($serialized)->not()->toContain($pair->refreshToken);
});

it('exports over HTTP behind step-up, and refuses without it', function () {
    $user = User::factory()->create();
    $pair = $user->startSession();

    $this->withToken($pair->accessToken)->getJson('/auth/account/export')->assertStatus(423);

    app('auth')->forgetGuards();
    $headers = confirmedHeaders($pair->accessToken);
    app('auth')->forgetGuards();

    $this->withToken($pair->accessToken)->getJson('/auth/account/export', $headers)
        ->assertOk()
        ->assertJsonStructure(['generated_at', 'account', 'sessions', 'passkeys', 'two_factor'])
        ->assertHeader('Cache-Control', 'no-store, private');
});

it('reports two-factor as off when the feature is not in use', function () {
    $user = User::factory()->create();

    expect(app(ExportAccount::class)($user)['two_factor']['enabled'])->toBeFalse();
});

it('formats the two-factor timestamp whether the model casts it or not', function () {
    // `two_factor_confirmed_at` is a column on the CONSUMER's users table, and whether it is cast to
    // a date is their decision. Assuming Carbon turned a data-subject export into a 500.
    config(['lukk.features.two_factor' => true]);
    $user = User::factory()->create();
    $export = app(ExportAccount::class);

    $user->setAttribute('two_factor_confirmed_at', new DateTimeImmutable('2026-03-04T05:06:07+00:00'));
    expect($export($user)['two_factor']['confirmed_at'])->toStartWith('2026-03-04T05:06:07');

    // An uncast model hands over a raw string.
    $uncast = new GenericUser(['id' => $user->getKey(), 'two_factor_confirmed_at' => '2026-03-04 05:06:07']);
    expect($export($uncast)['two_factor']['confirmed_at'])->toStartWith('2026-03-04T05:06:07');

    $user->two_factor_confirmed_at = null;
    expect($export($user)['two_factor']['confirmed_at'])->toBeNull();
});

it('exports the lockout counters erasure would delete, in all three key spaces', function () {
    // Art. 15 completeness: `DeleteAccount` erases lukk_lockouts rows as personal data, so the export
    // has to disclose the same rows — an erasure that destroys what an access request never showed is
    // the "half-answer that looks whole" this action warns about.
    $user = User::factory()->create(['email' => 'Locked@Example.test']);
    $lockouts = app(LockoutRepository::class);

    $lockouts->recordFailure('login', LoginRateLimiter::lockoutSubject($user, ''), 'api');          // id:<id>
    $lockouts->recordFailure('login', LoginRateLimiter::lockoutSubject($user, ''), 'api');
    $lockouts->recordFailure('confirm', (string) $user->getKey(), 'api');                          // <id>
    $lockouts->recordFailure('login', LoginRateLimiter::lockoutSubject(null, $user->email), 'api'); // idn:<normalized>

    // Someone else's counter, which must not appear.
    $other = User::factory()->create();
    $lockouts->recordFailure('login', LoginRateLimiter::lockoutSubject($other, ''), 'api');

    $export = app(ExportAccount::class)($user);

    expect($export['lockouts'])->toHaveCount(3)
        ->and(collect((array) $export['lockouts'])->pluck('purpose')->sort()->values()->all())->toBe(['confirm', 'login', 'login'])
        ->and(collect((array) $export['lockouts'])->pluck('attempts')->sort()->values()->all())->toBe([1, 1, 2])
        ->and($export['lockouts'][0])->toHaveKeys(['purpose', 'attempts', 'locked_at', 'first_failed_at', 'last_failed_at'])
        ->and($export['lockouts'][0]['last_failed_at'])->toBeString()
        // lukk's internal key format is not the subject's data; the purpose and counts are.
        ->and(json_encode($export['lockouts']))->not()->toContain('idn:')->not()->toContain('id:');
});

it('exports a non-account counter stored in plain text by an older release', function () {
    // Erasure deletes it, so an access request has to show it.
    $user = User::factory()->create(['email' => 'legacy@example.test']);
    app(LockoutRepository::class)->recordFailure('login', 'idn:legacy@example.test', 'api');

    expect(app(ExportAccount::class)($user)['lockouts'])->toHaveCount(1);
});

it('exports no lockouts when the lockout table was never published', function () {
    Schema::drop('lukk_lockouts');

    expect(app(ExportAccount::class)(User::factory()->create())['lockouts'])->toBe([]);
});

it('exports no lockouts for a construction that passes none, with the table published', function () {
    // The OTHER half of that guard. The provider always supplies the repository, so this half is only
    // reachable through a direct construction written against 0.6 — which the nullable parameter exists
    // to keep working. Unreached, turning the `||` into an `&&` is invisible, and that one character
    // puts a method call on null: a 500 on a GDPR export route for exactly those consumers.
    $export = new ExportAccount(
        app(RefreshTokenRepository::class),
        app(PasskeyRepository::class),
        'email',
    );

    expect(Schema::hasTable('lukk_lockouts'))->toBeTrue()
        ->and($export(User::factory()->create())['lockouts'])->toBe([]);
});

function exporter(string $identifierColumn = 'email', ?LockoutRepository $lockouts = null): ExportAccount
{
    return new ExportAccount(app(RefreshTokenRepository::class), app(PasskeyRepository::class), $identifierColumn, $lockouts, 'api');
}

it('exports every session field and the account id', function () {
    $user = User::factory()->create();
    $user->startSession();

    $export = app(ExportAccount::class)($user);

    expect($export['account']['id'])->toBe($user->getKey())
        ->and(array_keys($export['sessions'][0]))->toBe(['session', 'created_at', 'last_rotated_at', 'revoked_at', 'expires_at', 'amr', 'authenticated_at']);
});

it('formats a raw string timestamp from a model that does not cast it, and reads an empty one as none', function () {
    // The fixture model casts the column, so a string set on it arrives as a Carbon. A model that
    // does not cast hands over the raw value.
    $export = exporter()(new GenericUser(['id' => 5, 'two_factor_confirmed_at' => '2026-03-04 05:06:07']));
    expect($export['two_factor']['confirmed_at'])->toBe('2026-03-04T05:06:07+00:00');

    expect(exporter()(new GenericUser(['id' => 5, 'two_factor_confirmed_at' => '']))['two_factor']['confirmed_at'])->toBeNull();
});

it('exports a numeric identifier as a string', function () {
    expect(exporter('phone')(new GenericUser(['id' => 5, 'phone' => 5551234]))['account']['identifier'])->toBe('5551234');
});

it('asks the lockout store about all three key spaces, as strings', function () {
    // The contract hands a replacement repository `array<int, string>`; an int id there is a
    // strict comparison waiting to miss.
    $spy = new RecordingLockoutRepository;
    exporter('email', $spy)(new GenericUser(['id' => 5, 'email' => 'Ada@Example.test']));
    expect($spy->summarised)->toBe(['id:5', '5', 'idn:sha256:'.hash('sha256', 'ada@example.test'), 'idn:ada@example.test']);

    // No identifier: the third key space is empty, which the repository skips.
    exporter('email', $spy)(new GenericUser(['id' => 5]));
    expect($spy->summarised)->toBe(['id:5', '5', '', '']);
});

it('exports the passkeys of a store that is not the passkeys table', function () {
    // A rebound PasskeyRepository has no `passkeys` table; gating on that table exported nothing.
    Schema::drop('passkeys');
    $store = new InMemoryPasskeyRepository;
    app()->instance(PasskeyRepository::class, $store);
    $user = User::factory()->create();
    $store->store($user->id, new NewPasskey('elsewhere', 'PUB', 0));

    expect(collect((array) app(ExportAccount::class)($user)['passkeys'])->pluck('credential_id')->all())->toBe(['elsewhere']);
});

it('exports the counters of a lockout store that is not the lockout table', function () {
    // A rebound LockoutRepository (Redis, say) has no `lukk_lockouts` table; gating on it exported nothing.
    Schema::drop('lukk_lockouts');
    $spy = new RecordingLockoutRepository;

    exporter('email', $spy)(new GenericUser(['id' => 5, 'email' => 'ada@example.test']));

    expect($spy->summarised)->not->toBe([]);
});

it('discloses every passkey field erasure destroys, in ISO-8601, and never the public key', function () {
    // Art. 15 should disclose what Art. 17 destroys. The export carried the id, the name and a last-used
    // time — as a unix integer, the one timestamp in the file that was not ISO-8601 — while erasure also
    // destroyed when the passkey was added, the authenticator model (AAGUID) and its transports.
    // Pinned by hand: `travel()->days($callback)` unfreezes the clock when the callback returns.
    $now = now()->startOfSecond();
    $user = User::factory()->create();
    Carbon::setTestNow($now->copy()->subDays(3));
    app(PasskeyRepository::class)->store(
        $user->id, new NewPasskey('cred-1', 'COSE-PUBLIC-KEY', 7, ['usb', 'nfc'], 'adce0002-35bc-c60a-648b-0b25f1f05503'), 'YubiKey',
    );
    Carbon::setTestNow($now);
    app(PasskeyRepository::class)->updateSignCount('cred-1', 8);

    $export = app(ExportAccount::class)($user);

    expect($export['passkeys'])->toBe([[
        'credential_id' => 'cred-1',
        'name' => 'YubiKey',
        'created_at' => now()->subDays(3)->toIso8601String(),
        'last_used_at' => now()->toIso8601String(),
        'aaguid' => 'adce0002-35bc-c60a-648b-0b25f1f05503',
        'transports' => ['usb', 'nfc'],
    ]])->and(json_encode($export))->not()->toContain('COSE-PUBLIC-KEY');
});

it('exports only the allowlisted passkey fields a rebound store hands back, typed', function () {
    // A rebound PasskeyRepository is a swap seam: whatever it returns must not pass through verbatim —
    // a store that returns its whole row would publish the public key in an export.
    Schema::drop('passkeys');
    // Simulate an implementation that violates the repository's declared return type.
    $repository = Mockery::mock(PasskeyRepository::class);
    $repository->shouldReceive('summariesForUser')->andReturn([[
        'credential_id' => 42, 'name' => 'phone', 'last_used_at' => 1_700_000_000,
        'public_key' => 'COSE-PUBLIC-KEY', 'sign_count' => 9,
        'created_at' => 'not a time', 'aaguid' => ['x'], 'transports' => ['usb', 3, ['n'], 'nfc'],
    ]]);
    app()->instance(PasskeyRepository::class, $repository);

    expect(app(ExportAccount::class)(User::factory()->create())['passkeys'])->toBe([[
        'credential_id' => '42',
        'name' => 'phone',
        'created_at' => null,
        'last_used_at' => Carbon::createFromTimestamp(1_700_000_000)->toIso8601String(),
        'aaguid' => null,
        'transports' => ['usb', 'nfc'],
    ]]);
});

// ---------------------------------------------------------------------------
// Art. 15 must disclose what Art. 17 destroys. Erasure deletes a pending password-reset row (it holds the
// address in plain text), the two-factor columns — including an enrolment never confirmed — and every
// session with how it was signed in; the export left all three out. The facts, never the secrets: no
// reset token, no TOTP secret, no recovery-code hash.
// ---------------------------------------------------------------------------

it('exports when a pending password reset was requested, never its token', function () {
    $this->freezeSecond();
    $user = User::factory()->create(['email' => 'reset@example.test']);
    $token = Password::createToken($user);

    $export = app(ExportAccount::class)($user);

    expect($export['password_reset'])->toBe(['requested_at' => now()->toIso8601String()])
        ->and(json_encode($export))->not()->toContain($token)
        ->and(app(ExportAccount::class)(User::factory()->create())['password_reset'])->toBeNull();
});

it('exports the configured broker\'s pending reset, on that broker\'s connection', function () {
    Schema::create('lukk_password_resets', function (Blueprint $table) {
        $table->string('email')->primary();
        $table->string('token');
        $table->timestamp('created_at')->nullable();
    });
    config([
        'auth.passwords.lukkbroker' => ['provider' => 'users', 'table' => 'lukk_password_resets', 'expire' => 60],
        'lukk.password_reset.broker' => 'lukkbroker',
    ]);
    Schema::drop('password_reset_tokens');
    $user = User::factory()->create();
    resetBroker('lukkbroker')->createToken($user);

    expect(app(ExportAccount::class)($user)['password_reset'])->not->toBeNull();
});

it('exports no pending reset when the broker has no table', function () {
    Schema::drop('password_reset_tokens');

    expect(app(ExportAccount::class)(User::factory()->create())['password_reset'])->toBeNull();
});

it('exports an unconfirmed two-factor enrolment and the recovery codes left, never the codes', function () {
    $user = User::factory()->create();
    $user->forceFill([
        'two_factor_secret' => Crypt::encryptString('JBSWY3DPEHPK3PXP'),
        'two_factor_recovery_codes' => json_encode([Hash::make('code-one'), Hash::make('code-two')]),
        'two_factor_confirmed_at' => null,
    ])->save();

    $export = app(ExportAccount::class)($user->refresh());

    expect($export['two_factor'])->toMatchArray(['enabled' => false, 'pending' => true, 'recovery_codes_remaining' => 2])
        ->and(json_encode($export))->not()->toContain('JBSWY3DPEHPK3PXP');

    $user->forceFill(['two_factor_confirmed_at' => now()])->save();
    expect(app(ExportAccount::class)($user->refresh())['two_factor'])->toMatchArray(['enabled' => true, 'pending' => false]);

    expect(app(ExportAccount::class)(User::factory()->create())['two_factor'])->toMatchArray(['pending' => false, 'recovery_codes_remaining' => 0]);
});

it('exports two-factor as not pending, with no count, for a model without two-factor support', function () {
    $user = new GenericUser(['id' => 1, 'email' => 'generic@example.test']);

    expect(app(ExportAccount::class)($user)['two_factor'])->toMatchArray(['pending' => false, 'recovery_codes_remaining' => null]);
});

it('exports how, and when, each session was signed in', function () {
    $this->freezeSecond();
    $user = User::factory()->create();
    start()($user->getKey(), ['amr' => ['pwd', 'otp', 'mfa']]);

    $session = app(ExportAccount::class)($user)['sessions'][0];

    expect($session['amr'])->toBe(['pwd', 'otp', 'mfa'])
        ->and($session['authenticated_at'])->toBe(now()->toIso8601String());
});
