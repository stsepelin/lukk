<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Support\Timebox;
use Illuminate\Testing\TestResponse;
use Lukk\Actions\ConfirmPasswordUnchanged;
use Lukk\Auth\ChallengeToken;
use Lukk\Auth\LoginRateLimiter;
use Lukk\Contracts\LockoutRepository;
use Lukk\Contracts\TwoFactorProvider;
use Lukk\Events\AccountLocked;
use Lukk\Events\AccountReleased;
use Lukk\Lockout\DatabaseLockoutRepository;
use Lukk\Models\Lockout;
use Lukk\Tests\Fixtures\User;
use PragmaRX\Google2FA\Google2FA;
use Symfony\Component\HttpFoundation\Response;

beforeEach(function () {
    // The cap is what's under test, so keep the decaying throttles out of the way.
    config([
        'lukk.features.lockout' => true,
        'lukk.lockout.max_attempts' => 3,
        'lukk.lockout.release_after' => 0,
        'lukk.rate_limits.login.max_attempts' => 500,
        'lukk.rate_limits.login.ip_max_attempts' => 500,
        'lukk.rate_limits.login.account_max_attempts' => 500,
    ]);
});

/**
 * One failed login, with guards forgotten so each attempt is a fresh request (see CLAUDE.md).
 *
 * @return TestResponse<Response>
 */
function failLogin(string $email = 'victim@y.com'): TestResponse
{
    app('auth')->forgetGuards();

    return test()->postJson('/auth/login', ['email' => $email, 'password' => 'wrong']);
}

it('locks an account after the configured run of consecutive failures', function () {
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    failLogin()->assertStatus(422);
    failLogin()->assertStatus(422);
    failLogin()->assertStatus(422); // hits the cap

    // 423 rather than 429: with release_after at 0 "retry later" would be a lie.
    failLogin()->assertStatus(423);

    // And the lock holds even against the RIGHT password — that's what a lockout means.
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertStatus(423);
});

it('counts consecutive failures, so a success in between clears the run', function () {
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    failLogin();
    failLogin();

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();

    // The run restarted, so two more failures don't reach the cap of three.
    failLogin()->assertStatus(422);
    failLogin()->assertStatus(422);
    expect(Lockout::query()->where('subject', 'id:'.User::firstOrFail()->getKey())->value('attempts'))->toBe(2);
});

it('locks one account without touching another', function () {
    User::factory()->create(['email' => 'victim@y.com']);
    User::factory()->create(['email' => 'bystander@y.com', 'password' => bcrypt('correct')]);

    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'bystander@y.com', 'password' => 'correct'])->assertOk();
});

it('fires AccountLocked once, on the transition', function () {
    Event::fake([AccountLocked::class]);
    User::factory()->create(['email' => 'victim@y.com']);

    for ($i = 0; $i < 5; $i++) { // two past the cap
        failLogin();
    }

    // A locked-out user gets no other signal, so an app needs exactly one notification to hang off: one
    // for the account. The identifier's fold counter locks alongside it, and announces itself with a
    // digest subject, which is what a non-account lock always looked like and names no one to notify.
    $id = 'id:'.User::firstOrFail()->getKey();
    Event::assertDispatchedTimes(AccountLocked::class, 2);
    Event::assertDispatched(AccountLocked::class, fn ($e) => $e->purpose === 'login' && $e->subject === $id);
    Event::assertDispatched(AccountLocked::class, fn ($e) => $e->subject === LoginRateLimiter::lockoutSubject(null, 'victim@y.com'));
});

it('auto-releases once release_after has elapsed', function () {
    config(['lukk.lockout.release_after' => 300]);
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }
    failLogin()->assertStatus(423);

    // Bounding the denial is the point: a hard lockout is also a DoS primitive.
    $this->travel(301)->seconds();
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();
});

it('releases a lock from the console', function () {
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }
    failLogin()->assertStatus(423);

    command('lukk:release', ['subject' => 'victim@y.com'])->assertSuccessful();

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();
});

it('stays completely inert while the feature is off', function () {
    config(['lukk.features.lockout' => false]);
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    for ($i = 0; $i < 10; $i++) {
        failLogin()->assertStatus(422); // never 423
    }

    expect(Lockout::query()->count())->toBe(0);
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();
});

it('never locks on an empty subject, which would lock the whole application', function () {
    // `Lukk::authenticateUsing` can authenticate on a field lukk never sees, and then EVERY login
    // keys on ''. Unlike a decaying limiter that bucket never heals, so 100 failures anywhere would
    // lock every account permanently. Refusing to count an empty subject is what stops that.
    for ($i = 0; $i < 5; $i++) {
        app('auth')->forgetGuards();
        $this->postJson('/auth/login', ['password' => 'no-identifier-at-all'])->assertStatus(422);
    }

    expect(Lockout::query()->count())->toBe(0);
});

it('does not even resolve the subject while the feature is off', function () {
    // The subject costs a provider lookup — that is the documented price of the feature, and an
    // install that has not bought it must not be charged anyway. Resolving it unconditionally puts
    // a second `users` SELECT on every login of every verify-only app, on the one route that takes
    // unauthenticated traffic.
    config(['lukk.features.lockout' => false]);
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    $lookups = 0;
    DB::listen(function ($query) use (&$lookups) {
        if (str_contains($query->sql, 'from "users" where "email"')) {
            $lookups++;
        }
    });

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();

    // One, and it is the credential check itself.
    expect($lookups)->toBe(1);
});

it('does not break login when the feature is on but the table was never published', function () {
    // The flag is one config line; the migration is a separate publish group. Without a guard this
    // 500s EVERY login, including with the correct password — a total auth outage from a typo.
    Schema::drop('lukk_lockouts');
    $user = User::factory()->create(['email' => 'ok@y.com', 'password' => bcrypt('correct')]);

    failLogin('ok@y.com')->assertStatus(422);
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'ok@y.com', 'password' => 'correct'])->assertOk();
});

it('refuses a max_attempts of 0, which would lock every account on its owner\'s first typo', function () {
    // A non-numeric env value casts to 0 and `attempts >= 0` locks immediately. Same footgun class
    // as a missing rate-limit key resolving to Limit(0).
    config(['lukk.lockout.max_attempts' => 'one hundred']);
    $user = User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    failLogin()->assertStatus(422);
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();
});

it('lets a password reset release the lock — the only self-service way out', function () {
    $user = User::factory()->create(['email' => 'victim@y.com']);

    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }
    failLogin()->assertStatus(423);

    $token = Password::createToken($user);
    app('auth')->forgetGuards();
    $this->postJson('/auth/reset-password', [
        'token' => $token, 'email' => 'victim@y.com',
        'password' => 'new-password-123', 'password_confirmation' => 'new-password-123',
    ])->assertOk();

    // Proving control of the address is stronger evidence than the password — being still locked
    // after it would leave a support ticket as the user's only option.
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'new-password-123'])->assertOk();
});

it('reports honestly when lukk:release finds nothing, and matches a differently-cased subject', function () {
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);
    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }

    // Nothing to release must not report success — during an incident the operator would move on.
    command('lukk:release', ['subject' => 'never-locked@y.com'])->assertFailed();

    // The realistic flow: paste the address as the user wrote it.
    command('lukk:release', ['subject' => '  Victim@Y.com '])->assertSuccessful();
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();
});

it('prunes spent counters but never a lock that is still held', function () {
    User::factory()->create(['email' => 'victim@y.com']);
    failLogin('probe-a@y.com');
    failLogin('probe-b@y.com');
    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }

    // Two probe counters, and the victim's two: its account and its identifier's fold.
    expect(Lockout::query()->count())->toBe(4);

    $this->travel(31)->days();
    command('lukk:prune')->assertSuccessful();

    // The two stale probe counters go; the held locks stay, or pruning would be a release path.
    expect(Lockout::query()->pluck('subject')->sort()->values()->all())
        ->toBe(collect(['id:'.User::firstOrFail()->getKey(), LoginRateLimiter::lockoutSubject(null, 'victim@y.com')])->sort()->values()->all());
});

it('rejects an unknown --purpose rather than releasing something else', function () {
    command('lukk:release', ['subject' => 'x@y.com', '--purpose' => 'nonsense'])->assertFailed();
});

it('restarts the run after an auto-release rather than leaving it one attempt from locking', function () {
    config(['lukk.lockout.release_after' => 60]);
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    for ($i = 0; $i < 3; $i++) {
        failLogin();
    }
    failLogin()->assertStatus(423);

    $this->travel(61)->seconds();

    // A fresh run: the next failure is attempt 1, not attempt 4 re-locking immediately.
    failLogin()->assertStatus(422);
    expect(Lockout::query()->where('subject', 'id:'.User::firstOrFail()->getKey())->value('attempts'))->toBe(1);
});

it('prunes nothing, without erroring, when the table was never published', function () {
    Schema::drop('lukk_lockouts');

    command('lukk:prune')->assertSuccessful();
});

it('recovers when it loses the insert race for a brand-new subject', function () {
    // The real race: two first-failures both miss the row and both INSERT, and the loser hits the
    // unique index. Left uncaught that is a QueryException — a 500 on /auth/login — AND the loser's
    // guess goes uncounted, so deliberate concurrency would be strictly better for an attacker.
    //
    // The row is now created up front, outside the counting transaction (`ensureRow()`), so the insert
    // inside it is reached only when a success RELEASED that row in between. Staged here: the release
    // lands right after the up-front insert, and the winner's row is committed right after the locking
    // lookup misses — the exact instant a real winner would have — so the inner INSERT collides.
    $stage = 'released';
    DB::listen(function ($query) use (&$stage) {
        if ($stage === 'released' && str_starts_with($query->sql, 'insert or ignore into "lukk_lockouts"')) {
            $stage = 'lookup';
            DB::table('lukk_lockouts')->where('subject', 'idn:raced@y.com')->delete();
        } elseif ($stage === 'lookup' && str_starts_with($query->sql, 'select * from "lukk_lockouts" where "purpose"')) {
            $stage = 'done';
            DB::table('lukk_lockouts')->insert([
                'id' => (string) Str::ulid(), 'purpose' => 'login', 'subject' => 'idn:raced@y.com',
                'guard' => 'api', 'attempts' => 4, 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
    });

    // The loser re-reads the winner's row and increments it, rather than throwing.
    expect(app(LockoutRepository::class)->recordFailure('login', 'idn:raced@y.com', 'api'))->toBe(5)
        ->and($stage)->toBe('done');
});

it('creates a first-failure counter before the counting transaction opens', function () {
    // MySQL REPEATABLE READ: a locking read of an ABSENT row takes a gap lock, and concurrent first
    // failures each holding it while inserting into it deadlocked (1213) — a 500 per loser. Pinned on the
    // real engine in tests/Concurrency/LockoutRaceTest.php; here, the order that avoids it.
    $levels = [];
    DB::listen(function ($query) use (&$levels) {
        if (str_starts_with($query->sql, 'insert') && str_contains($query->sql, 'lukk_lockouts')) {
            $levels[] = DB::transactionLevel();
        }
    });

    // Relative to the test's own wrapping transaction (`RefreshDatabase`).
    $outer = DB::transactionLevel();
    app(LockoutRepository::class)->recordFailure('login', 'idn:first@y.com', 'api');

    expect($levels)->toBe([$outer]);
});

// ---------------------------------------------------------------------------
// Step-up confirmation. Same secret as login, so it counts toward the same
// §5.2.2 cap — keyed on the user id, since the caller is already authenticated.
// ---------------------------------------------------------------------------

/**
 * One failed step-up confirmation.
 *
 * @return TestResponse<Response>
 */
function failStepUp(string $access): TestResponse
{
    app('auth')->forgetGuards();

    return test()->withToken($access)->postJson('/auth/confirm-password', ['password' => 'wrong-pw']);
}

it('locks step-up confirmation after a run of consecutive failures', function () {
    config(['lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;

    failStepUp($access)->assertStatus(422);
    failStepUp($access)->assertStatus(422);
    failStepUp($access)->assertStatus(422); // hits the cap of three

    failStepUp($access)->assertStatus(423);

    // The lock holds against the right password too — otherwise it isn't a lock.
    app('auth')->forgetGuards();
    $this->withToken($access)->postJson('/auth/confirm-password', ['password' => 'correct'])
        ->assertStatus(423);

    expect(Lockout::where('purpose', 'confirm')->where('subject', (string) $user->getKey())->exists())->toBeTrue();
});

it('returns the reserved slot when a step-up confirmation succeeds', function () {
    // Every attempt reserves a failure before the password is checked. Without the release on
    // success, each ordinary confirmation left one behind, and the user was locked out of step-up
    // after `max_attempts` correct passwords.
    config(['lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;

    foreach (range(1, 4) as $ignored) {
        app('auth')->forgetGuards();
        $this->withToken($access)->postJson('/auth/confirm-password', ['password' => 'correct'])->assertSuccessful();
    }

    expect(Lockout::where('purpose', 'confirm')->exists())->toBeFalse();
});

it('keeps the confirm and login counters separate, so burning one does not spend the other', function () {
    config(['lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;

    failStepUp($access);
    failStepUp($access);
    failStepUp($access);
    failStepUp($access)->assertStatus(423);

    // Step-up is locked; login is untouched and still takes its own full run.
    failLogin()->assertStatus(422);
});

it('clears a step-up lock on a successful login, the self-service way out', function () {
    // An attacker with a stolen access token can lock step-up; they cannot log in without the
    // password, so letting a successful login clear it hands them nothing.
    config(['lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;

    failStepUp($access);
    failStepUp($access);
    failStepUp($access);
    failStepUp($access)->assertStatus(423);

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();

    app('auth')->forgetGuards();
    $this->withToken($access)->postJson('/auth/confirm-password', ['password' => 'correct'])->assertOk();
});

it('clears a step-up lock on a password reset, since those failures are now meaningless', function () {
    config(['lukk.features.password_reset' => true, 'lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;

    failStepUp($access);
    failStepUp($access);
    failStepUp($access);
    failStepUp($access)->assertStatus(423);

    app('auth')->forgetGuards();
    $this->postJson('/auth/reset-password', [
        'email' => 'victim@y.com',
        'token' => Password::createToken($user),
        'password' => 'new-password-1',
        'password_confirmation' => 'new-password-1',
    ])->assertOk();

    expect(Lockout::where('purpose', 'confirm')->exists())->toBeFalse();
});

it('releases a confirm lock from the console', function () {
    config(['lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;

    failStepUp($access);
    failStepUp($access);
    failStepUp($access);
    failStepUp($access)->assertStatus(423);

    command('lukk:release', ['subject' => (string) $user->getKey(), '--purpose' => 'confirm'])
        ->assertSuccessful();

    app('auth')->forgetGuards();
    $this->withToken($access)->postJson('/auth/confirm-password', ['password' => 'correct'])->assertOk();
});

it('bounds the subject in bytes, so a transliteration blow-up cannot 500 the login route', function () {
    // `LoginRequest` caps the identifier at 255 CHARACTERS, but transliteration expands up to ~6x:
    // 43 copies of `㈱` pass validation and come out at 258 bytes. That overflows the `subject`
    // column (varchar 255) and the database cache store's `key` column — MySQL 1406 / PG 22001,
    // both a 500 on an unauthenticated endpoint. SQLite doesn't enforce the length, so this asserts
    // on the stored value rather than relying on the engine to catch it.
    $long = str_repeat('㈱', 43);

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => $long, 'password' => 'wrong'])->assertStatus(422);

    $subject = (string) Lockout::where('purpose', 'login')->value('subject');

    expect(strlen($subject))->toBeLessThanOrEqual(255)
        ->and($subject)->toStartWith('idn:sha256:');
});

it('releases a user-id lock whose case matters, like a ULID', function () {
    // Only the `login` subject is a normalized identifier. Lower-casing a `two_factor`/`confirm`
    // subject breaks a ULID (uppercase Crockford base32) everywhere comparison is binary, so the
    // documented operator escape hatch would silently no-op.
    $ulid = (string) Str::ulid();
    app(LockoutRepository::class)->recordFailure('two_factor', $ulid, 'api');

    command('lukk:release', ['subject' => $ulid, '--purpose' => 'two_factor'])->assertSuccessful();

    expect(Lockout::where('subject', $ulid)->exists())->toBeFalse();
});

it('does not let a look-alike account share, or clear, another account\'s lock', function () {
    // The subject used to be `transliterate(lower(trim(...)))`, which is many-to-one across real
    // accounts: `аdmin@y.com` (Cyrillic а) folds onto `admin@y.com`. Both shared one lock row, and
    // since a password reset releases on that subject, whoever controlled the look-alike could lock
    // the victim, reset their OWN password, clear the victim's lock, and repeat — reducing the
    // §5.2.2 cap back to the decaying throttle it exists to replace.
    config(['lukk.features.password_reset' => true]);
    $victim = User::factory()->create(['email' => 'admin@y.com', 'password' => bcrypt('correct')]);
    $lookalike = User::factory()->create(['email' => "\u{0430}dmin@y.com", 'password' => bcrypt('correct')]);

    // Same normalization, different accounts — the premise of the attack.
    expect(LoginRateLimiter::normalize($lookalike->email))
        ->toBe(LoginRateLimiter::normalize($victim->email));

    foreach (range(1, 3) as $i) {
        failLogin('admin@y.com');
    }
    failLogin('admin@y.com')->assertStatus(423);

    // The look-alike shares the identifier's fold, which the victim's failures locked — the price of
    // keeping a non-resolving spelling from answering whether an account exists. It is a different
    // ACCOUNT, though, so its own success or reset cannot release the victim's account counter.
    failLogin("\u{0430}dmin@y.com")->assertStatus(423);

    // And resetting the look-alike's password must not release the victim's lock.
    app('auth')->forgetGuards();
    $this->postJson('/auth/reset-password', [
        'email' => $lookalike->email,
        'token' => Password::createToken($lookalike),
        'password' => 'new-password-1',
        'password_confirmation' => 'new-password-1',
    ])->assertOk();

    failLogin('admin@y.com')->assertStatus(423);
});

it('still counts an identifier that names no account, so being locked is not an existence oracle', function () {
    foreach (range(1, 3) as $i) {
        failLogin('ghost@y.com');
    }

    // A non-existent address locks exactly like a real one — otherwise 423-vs-422 would answer
    // "does this account exist?" for free.
    failLogin('ghost@y.com')->assertStatus(423);
    expect(Lockout::where('subject', 'idn:sha256:'.hash('sha256', 'ghost@y.com'))->exists())->toBeTrue();
});

it('consumes the attempt before verifying, so concurrency cannot overrun the cap', function () {
    // Check-then-act: reading `locked()` and counting AFTER the credential check let N concurrent
    // requests all pass the gate and all reach Hash::check — realized verifications were
    // `max_attempts + concurrency`. The count is now taken first, transactionally, so a request
    // that loses the race is refused without a verification.
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    // Exactly `max_attempts` (3) failures are allowed to reach the password check...
    failLogin()->assertStatus(422);
    failLogin()->assertStatus(422);
    failLogin()->assertStatus(422);

    // ...and the counter is spent, so nothing further is verified.
    failLogin()->assertStatus(423);
    expect(Lockout::where('purpose', 'login')->value('attempts'))->toBe(3);

    // A request arriving while the cap is already spent is refused without incrementing further,
    // so the count cannot drift above the cap under load.
    failLogin()->assertStatus(423);
    expect(Lockout::where('purpose', 'login')->value('attempts'))->toBe(3);
});

it('does not charge a successful login an attempt', function () {
    // The reservation is released on success, so the counter still means "consecutive failures"
    // from the outside — it is only held for the duration of the credential check.
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertOk();

    expect(Lockout::where('purpose', 'login')->exists())->toBeFalse();
});

it('refuses a request that lost the reservation race, without verifying the credential', function () {
    // The state a concurrent overrun leaves behind: several requests passed the "not locked" gate
    // together and incremented past the cap before any of them locked the row. Seeded directly,
    // because it is by definition not reachable one request at a time.
    $user = User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);
    Lockout::create([
        'purpose' => 'login', 'subject' => 'id:'.$user->getKey(), 'guard' => 'api',
        'attempts' => 3, 'locked_at' => null,
    ]);

    // `locked_at` is null, so the gate lets it through — the reservation is what stops it. Even the
    // CORRECT password is refused, which is what "no verification happened" looks like from outside.
    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertStatus(423);
});

it('refuses a confirm request that lost the reservation race', function () {
    config(['lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;
    Lockout::create([
        'purpose' => 'confirm', 'subject' => (string) $user->getKey(), 'guard' => 'api',
        'attempts' => 3, 'locked_at' => null,
    ]);

    app('auth')->forgetGuards();
    $this->withToken($access)->postJson('/auth/confirm-password', ['password' => 'correct'])->assertStatus(423);
});

it('summarises nothing for an empty subject list or an unpublished table, like forget()', function () {
    // The export read must refuse exactly what the erasure sweep refuses: an empty subject is never a
    // key (it would name every unkeyable caller's shared bucket), and a missing table is no data.
    $lockouts = app(LockoutRepository::class);
    $lockouts->recordFailure('confirm', '1', 'api');
    // A row that IS keyed on the empty sentinel, written PAST the repository — `recordFailure` refuses
    // one, which is exactly why the read-side filter is defence in depth against a row some other
    // writer (or an older release) left behind. Without such a row in the table the filter matches
    // nothing whether it is there or not, and deleting it leaves the suite green.
    Lockout::create(['purpose' => 'confirm', 'subject' => '', 'guard' => 'api', 'attempts' => 3]);

    expect($lockouts->summariesForSubjects(['', ''], 'api'))->toBe([])
        ->and($lockouts->summariesForSubjects(['1'], 'api'))->toHaveCount(1);

    Schema::drop('lukk_lockouts');

    expect($lockouts->summariesForSubjects(['1'], 'api'))->toBe([]);
});

it('answers a held step-up lock with its auto-release wait, and counts nothing more', function () {
    // Checked before a failure is reserved, and read on the guard the lock was recorded under.
    $this->freezeSecond();
    app('translator')->addLines(['auth.throttle' => 'Wait :seconds s.'], 'en');
    config(['lukk.lockout.release_after' => 600, 'lukk.rate_limits.confirm.max_attempts' => 500]);
    $user = User::factory()->create(['password' => bcrypt('correct')]);
    $access = $user->startSession()->accessToken;
    Lockout::create(['purpose' => 'confirm', 'subject' => (string) $user->getKey(), 'guard' => 'api', 'attempts' => 3, 'locked_at' => now()]);

    $this->withToken($access)->postJson('/auth/confirm-password', ['password' => 'correct'])
        ->assertStatus(423)
        ->assertJsonValidationErrors(['password' => 'Wait 600 s.']);

    expect(Lockout::query()->value('attempts'))->toBe(3);
});

it('stores no readable identifier for an address that names no account', function () {
    // A lock on a non-account is keyed by what was typed — often someone's real address, a typo of
    // it, or a stranger's. `prune()` never removes a held lock and `release_after` defaults to 0, so
    // that address sat in plain text indefinitely, with no account through which its owner could
    // ever have it erased (GDPR Art. 5(1)(c), data minimisation). The counter only has to compare
    // equal, so a digest does the job.
    foreach (range(1, 4) as $i) {
        failLogin('Stranger@Y.com');
    }

    $subjects = Lockout::pluck('subject')->all();

    expect($subjects)->toHaveCount(1)
        ->and($subjects[0])->toStartWith('idn:sha256:')
        ->and(strtolower($subjects[0]))->not->toContain('stranger')
        // Still one bucket for every spelling of it, and still locked.
        ->and(failLogin('  stranger@y.COM ')->status())->toBe(423);
});

it('locks a spelling that names no row the same whether or not the account exists', function () {
    // The subject was the account for a resolving spelling and the fold for any other, so failures on a
    // spelling the database never resolves (a Cyrillic look-alike; another case on a binary collation)
    // locked the fold for a non-account but nothing a real account's canonical spelling checked: the
    // canonical probe then answered 423 for a non-account and 422 for a real one. Failures now count
    // against the fold always, and against the account too when one resolves; either locks.
    User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);

    $probe = function (string $email) {
        $variant = str_replace('i', "\u{0456}", $email); // Cyrillic і, never resolves
        foreach (range(1, 4) as $i) {
            failLogin($variant);
        }

        return failLogin($email)->status();
    };

    expect($probe('victim@y.com'))->toBe($probe('ghost@y.com'))->toBe(423);
});

it('lets the account\'s own success, or its own reset, release both of its counters', function () {
    User::factory()->create(['email' => 'mine@y.com', 'password' => bcrypt('correct')]);
    foreach (range(1, 2) as $i) {
        failLogin('mine@y.com');
    }

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'mine@y.com', 'password' => 'correct'])->assertOk();

    expect(Lockout::count())->toBe(0);
});

it('does every lockout read and write inside the sign-in timebox', function () {
    // A real account has two counters and a non-account one, so a wrong password cost 15 queries against
    // 7 — outside the box, where the difference was measurable and could be averaged. Inside it, the box
    // pads both to the same wall-clock budget.
    $inside = false;
    $outside = 0;
    app()->instance(Timebox::class, new class($inside) extends Timebox
    {
        public function __construct(public bool &$inside) {}

        public function call(callable $callback, int $microseconds)
        {
            $this->inside = true;
            try {
                return $callback($this);
            } finally {
                $this->inside = false;
            }
        }
    });
    DB::listen(function ($query) use (&$inside, &$outside) {
        if (! $inside && str_contains($query->sql, 'lukk_lockouts')) {
            $outside++;
        }
    });
    User::factory()->create(['email' => 'boxed@y.com']);

    failLogin('boxed@y.com');
    failLogin('nobody@y.com');

    expect($outside)->toBe(0);
});

it('still answers a locked account 423 without counting it toward the throttle', function () {
    config(['lukk.rate_limits.login.max_attempts' => 4]);
    User::factory()->create(['email' => 'held@y.com']);
    foreach (range(1, 3) as $i) {
        failLogin('held@y.com');
    }

    // Locked now; these must not fill the decaying throttle and turn the answer into 429.
    foreach (range(1, 3) as $i) {
        failLogin('held@y.com')->assertStatus(423);
    }
});

// ---------------------------------------------------------------------------
// The reservation is not the verdict. Every path counts an attempt BEFORE verifying it, which is what
// keeps concurrency from overrunning the cap — but the counter used to LOCK at the reservation too, so
// the attempt that reached the cap with the RIGHT credential stamped `locked_at` and announced
// `AccountLocked`, then its own success released it and announced `AccountReleased`. An app notifying
// on those told the owner "someone is breaking into your account" for their own correct sign-in.
// ---------------------------------------------------------------------------

dataset('reserving paths', [
    'login' => [fn (User $u, bool $right) => test()->postJson('/auth/login', ['email' => $u->email, 'password' => $right ? 'correct' : 'wrong'])],
    'step-up confirmation' => [fn (User $u, bool $right) => test()->withToken($u->startSession()->accessToken)
        ->postJson('/auth/confirm-password', ['password' => $right ? 'correct' : 'wrong'])],
    'password change' => [fn (User $u, bool $right) => test()->withToken($u->startSession()->accessToken)
        ->postJson('/auth/password', ['current_password' => $right ? 'correct' : 'wrong', 'password' => 'new-password-1', 'password_confirmation' => 'new-password-1'])],
    'two-factor challenge' => [function (User $u, bool $right) {
        $secret = app(TwoFactorProvider::class)->generateSecret();
        $u->forceFill(['two_factor_secret' => Crypt::encryptString($secret), 'two_factor_confirmed_at' => now()])->save();
        $challenge = app(ChallengeToken::class)->issue('2fa', $u->getKey(), 300, passwordFingerprint: app(ConfirmPasswordUnchanged::class)->baseline($u));

        return test()->postJson('/auth/two-factor-challenge', [
            'challenge_token' => $challenge, 'code' => $right ? app(Google2FA::class)->getCurrentOtp($secret) : '000000',
        ]);
    }],
]);

function lockoutUser(): User
{
    config(['lukk.rate_limits.confirm.max_attempts' => 500, 'lukk.rate_limits.two_factor.max_attempts' => 500]);

    return User::factory()->create(['password' => bcrypt('correct')]);
}

it('does not lock, or announce a lock, when the attempt that reaches the cap is right', function (Closure $attempt) {
    Event::fake([AccountLocked::class, AccountReleased::class]);
    $user = lockoutUser();

    foreach (range(1, 2) as $ignored) {   // one short of the cap of three
        app('auth')->forgetGuards();
        $attempt($user, false)->assertStatus(422);
    }

    app('auth')->forgetGuards();
    $attempt($user, true)->assertSuccessful();

    Event::assertNotDispatched(AccountLocked::class);
    Event::assertNotDispatched(AccountReleased::class);
})->with('reserving paths');

it('still locks, and announces it, when the attempt that reaches the cap is wrong', function (Closure $attempt) {
    Event::fake([AccountLocked::class]);
    $user = lockoutUser();

    foreach (range(1, 3) as $ignored) {
        app('auth')->forgetGuards();
        $attempt($user, false)->assertStatus(422);
    }

    Event::assertDispatched(AccountLocked::class);
    app('auth')->forgetGuards();
    $attempt($user, true)->assertStatus(423);
})->with('reserving paths');

it('keeps a repository written against the base contract working, locking at the reservation', function () {
    // `ReservesLockoutAttempts` is optional, so a custom `LockoutRepository` from before it existed is
    // still counted through `recordFailure()` — which locks at the cap itself — and is asked nothing
    // after a failed check.
    $inner = new DatabaseLockoutRepository(3, 0);
    $legacy = new class($inner) implements LockoutRepository
    {
        /** @var list<string> */
        public array $calls = [];

        public function __construct(private LockoutRepository $inner) {}

        public function locked(string $purpose, string $subject, ?string $guard): bool
        {
            return $this->inner->locked($purpose, $subject, $guard);
        }

        public function recordFailure(string $purpose, string $subject, ?string $guard): int
        {
            $this->calls[] = 'recordFailure';

            return $this->inner->recordFailure($purpose, $subject, $guard);
        }

        public function maxAttempts(): int
        {
            return $this->inner->maxAttempts();
        }

        public function release(string $purpose, string $subject, ?string $guard): int
        {
            return $this->inner->release($purpose, $subject, $guard);
        }

        public function availableIn(string $purpose, string $subject, ?string $guard): ?int
        {
            return $this->inner->availableIn($purpose, $subject, $guard);
        }

        public function prune(int $staleAfterDays): int
        {
            return $this->inner->prune($staleAfterDays);
        }

        public function forget(array $subjects, ?string $guard): int
        {
            return $this->inner->forget($subjects, $guard);
        }

        public function summariesForSubjects(array $subjects, ?string $guard): array
        {
            return $this->inner->summariesForSubjects($subjects, $guard);
        }
    };
    app()->instance(LockoutRepository::class, $legacy);
    $user = User::factory()->create(['email' => 'victim@y.com']);

    foreach (range(1, 3) as $ignored) {
        failLogin()->assertStatus(422);
    }

    failLogin()->assertStatus(423);
    expect($legacy->calls)->toBe(array_fill(0, 6, 'recordFailure'))   // two counters per attempt, three attempts
        ->and(Lockout::where('subject', 'id:'.$user->getKey())->whereNotNull('locked_at')->exists())->toBeTrue();
});

it('locks, and announces it, when a count runs past the cap with no verdict recorded', function () {
    // A crash between the reservation and the verdict leaves the row AT the cap and unlocked; the next
    // reservation runs past it. Locked there, so `release_after` — timed from `locked_at` — can lift it.
    Event::fake([AccountLocked::class]);
    $user = User::factory()->create(['email' => 'victim@y.com', 'password' => bcrypt('correct')]);
    Lockout::create(['purpose' => 'login', 'subject' => 'id:'.$user->getKey(), 'guard' => 'api', 'attempts' => 3, 'locked_at' => null]);

    app('auth')->forgetGuards();
    $this->postJson('/auth/login', ['email' => 'victim@y.com', 'password' => 'correct'])->assertStatus(423);

    expect(Lockout::where('subject', 'id:'.$user->getKey())->whereNotNull('locked_at')->exists())->toBeTrue();
    Event::assertDispatched(AccountLocked::class, fn ($e) => $e->subject === 'id:'.$user->getKey());
});

it('creates a first-failure counter whole, on any guard, before the transaction', function (?string $guard) {
    $this->freezeSecond();
    $levels = [];
    DB::listen(function ($query) use (&$levels) {
        if (str_starts_with($query->sql, 'insert') && str_contains($query->sql, 'lukk_lockouts')) {
            $levels[] = DB::transactionLevel();
        }
    });
    $outer = DB::transactionLevel();

    app(LockoutRepository::class)->recordFailure('login', 'idn:whole@y.com', $guard);

    $row = Lockout::query()->where('subject', 'idn:whole@y.com')->firstOrFail();
    expect($levels)->toBe([$outer])
        ->and($row->created_at?->getTimestamp())->toBe(now()->getTimestamp())
        ->and($row->guard)->toBe((string) $guard);
})->with(['a named guard' => ['api'], 'no guard' => [null]]);

it('starts a counter released in between at one, on any guard', function (?string $guard) {
    // The row created up front can be released by a concurrent success before the counting transaction
    // locks it; the counter is then created inside, from zero.
    $released = false;
    DB::listen(function ($query) use (&$released) {
        if (! $released && str_starts_with($query->sql, 'insert or ignore into "lukk_lockouts"')) {
            $released = true;
            DB::table('lukk_lockouts')->where('subject', 'idn:released@y.com')->delete();
        }
    });

    expect(app(LockoutRepository::class)->recordFailure('login', 'idn:released@y.com', $guard))->toBe(1)
        ->and($released)->toBeTrue();
})->with(['a named guard' => ['api'], 'no guard' => [null]]);
