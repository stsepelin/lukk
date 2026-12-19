<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Lukk\Actions\AttemptLogin;
use Lukk\Auth\LoginRateLimiter;
use Lukk\Events\AccountLocked;
use Lukk\Events\AccountReleased;
use Lukk\Lockout\DatabaseLockoutRepository;
use Lukk\Models\Lockout;
use Lukk\Tests\Fixtures\User;

uses()->group('lockout');

beforeEach(fn () => $this->freezeSecond());

function lockouts(int $max = 2, int $after = 30): DatabaseLockoutRepository
{
    return new DatabaseLockoutRepository($max, $after);
}

function lockSubject(DatabaseLockoutRepository $repo, string $subject = 'ada', ?string $guard = null): void
{
    for ($i = 0; $i < $repo->maxAttempts(); $i++) {
        $repo->recordFailure('login', $subject, $guard);
    }
}

it('counts nothing, releases nothing and reports nothing for an empty subject', function () {
    // One empty subject would be ONE bucket for every caller — a lock on the whole application.
    $repo = lockouts();

    expect($repo->recordFailure('login', '', null))->toBe(0)
        ->and($repo->release('login', '', null))->toBe(0)
        ->and($repo->availableIn('login', '', null))->toBeNull()
        ->and(DB::table('lukk_lockouts')->count())->toBe(0);
});

it('keeps one counter per guard, and finds it again', function () {
    $repo = lockouts(5);
    $repo->recordFailure('login', 'ada', 'admin');

    expect($repo->recordFailure('login', 'ada', 'admin'))->toBe(2)
        ->and(DB::table('lukk_lockouts')->where('guard', 'admin')->value('attempts'))->toBe(2);
});

it('reserves the identifier and account together or rolls both back without announcing a lock', function () {
    Event::fake([AccountLocked::class]);
    $repo = lockouts(max: 1, after: 0);
    config(['lukk.features.lockout' => true, 'lukk.lockout.max_attempts' => 1, 'lukk.lockout.release_after' => 0]);
    $email = 'ada@example.com';
    $user = User::factory()->create(['email' => $email]);
    $identifier = LoginRateLimiter::lockoutSubject(null, $email);
    $account = 'id:'.$user->getKey();
    $request = Request::create('/auth/login', 'POST', ['email' => $email, 'password' => 'wrong']);
    expect($repo->reserve('login', $identifier, 'api'))->toBe(1);

    $writes = 0;
    DB::listen(function ($query) use (&$writes) {
        if (str_starts_with($query->sql, 'update "lukk_lockouts"') && ++$writes === 2) {
            throw new RuntimeException('account write failed');
        }
    });

    expect(fn () => app(AttemptLogin::class)($request))->toThrow(RuntimeException::class, 'account write failed');
    Event::assertNotDispatched(AccountLocked::class);
    expect($repo->locked('login', $identifier, 'api'))->toBeFalse()
        ->and($repo->reserveMany('login', [$identifier, $account], 'api'))->toBe([2, 1])
        ->and($repo->locked('login', $identifier, 'api'))->toBeTrue()
        ->and($repo->locked('login', $account, 'api'))->toBeFalse();
    Event::assertDispatchedTimes(AccountLocked::class, 1);
    Event::assertDispatched(AccountLocked::class, fn ($event) => $event->subject === $identifier
        && $event->purpose === 'login' && $event->guard === 'api');
});

it('reads an existing counter without trying to insert another', function () {
    $repo = lockouts(5);
    $repo->recordFailure('login', 'ada', null);
    // `beforeExecuting`, not `listen`: an INSERT that fails on the unique index never reaches a listener.
    $inserts = 0;
    DB::beforeExecuting(function (string $sql) use (&$inserts) {
        $inserts += (int) str_starts_with(strtolower($sql), 'insert');
    });

    $repo->recordFailure('login', 'ada', null);

    expect($inserts)->toBe(0);
});

it('releases only what is there, and announces only a real release', function () {
    Event::fake([AccountReleased::class]);
    $repo = lockouts();
    $queries = 0;
    DB::listen(function () use (&$queries) {
        $queries++;
    });

    expect($repo->release('login', 'nobody', null))->toBe(0);
    // One existence check on the hot path — no DELETE, which gap-locks under InnoDB.
    expect($queries)->toBeLessThanOrEqual(2);
    Event::assertNotDispatched(AccountReleased::class);

    lockSubject($repo);
    expect($repo->release('login', 'ada', null))->toBe(1);
    Event::assertDispatchedTimes(AccountReleased::class, 1);
});

it('counts down to the release, and never below zero', function () {
    $repo = lockouts(2, 30);
    lockSubject($repo);

    expect($repo->availableIn('login', 'ada', null))->toBe(30);
    $this->travel(10)->seconds();
    expect($repo->availableIn('login', 'ada', null))->toBe(20);
    $this->travel(60)->seconds();
    expect($repo->availableIn('login', 'ada', null))->toBe(0);
});

it('counts a lock stamped ahead of this clock by its distance, not as extra time', function () {
    // Database and application clocks disagree; the distance is what matters, in either direction.
    $repo = lockouts(2, 30);
    lockSubject($repo);
    DB::table('lukk_lockouts')->update(['locked_at' => Carbon::now()->addSeconds(10)]);

    expect($repo->availableIn('login', 'ada', null))->toBe(20);
});

it('reports nothing for a subject that never failed, and for one that failed but is not locked', function () {
    $repo = lockouts(5, 30);
    expect($repo->availableIn('login', 'never', null))->toBeNull();

    $repo->recordFailure('login', 'once', null);
    expect($repo->availableIn('login', 'once', null))->toBeNull();
});

it('lets a one-second release actually release', function () {
    $repo = lockouts(2, 1);
    lockSubject($repo);
    expect($repo->locked('login', 'ada', null))->toBeTrue();

    $this->travel(2)->seconds();
    expect($repo->locked('login', 'ada', null))->toBeFalse();
});

it('forgets and summarises only the named guard, reading no guard as the default one', function () {
    $repo = lockouts(5);
    $repo->recordFailure('login', 'ada', null);
    $repo->recordFailure('login', 'ada', 'admin');

    expect($repo->summariesForSubjects(['ada'], null))->toHaveCount(1)
        ->and($repo->forget(['ada'], null))->toBe(1)
        ->and(DB::table('lukk_lockouts')->where('guard', 'admin')->count())->toBe(1);
});

it('never reaches a row with an empty subject, whatever is asked for', function () {
    DB::table('lukk_lockouts')->insert(['id' => (string) Str::ulid(), 'purpose' => 'login', 'subject' => '', 'guard' => '', 'attempts' => 3, 'created_at' => now(), 'updated_at' => now()]);
    $repo = lockouts();

    expect($repo->summariesForSubjects(['', 'x'], null))->toBe([])
        ->and($repo->forget(['', 'x'], null))->toBe(0)
        ->and($repo->forget([], null))->toBe(0)
        ->and(DB::table('lukk_lockouts')->count())->toBe(1);
});

it('summarises a row whose timestamps were never written', function () {
    DB::table('lukk_lockouts')->insert(['id' => (string) Str::ulid(), 'purpose' => 'login', 'subject' => 'ada', 'guard' => '', 'attempts' => 1]);

    expect(lockouts()->summariesForSubjects(['ada'], null))->toBe([
        ['purpose' => 'login', 'attempts' => 1, 'locked_at' => null, 'first_failed_at' => null, 'last_failed_at' => null],
    ]);
});

it('prunes stale counters and spent locks, never a held one, and never anything younger than a day', function () {
    $repo = lockouts(5, 30);
    $repo->recordFailure('login', 'stale', null);
    $repo->recordFailure('login', 'fresh', null);
    DB::table('lukk_lockouts')->where('subject', 'stale')->update(['updated_at' => Carbon::now()->subDays(40)]);
    DB::table('lukk_lockouts')->where('subject', 'fresh')->update(['updated_at' => Carbon::now()->subDays(2)]);

    expect($repo->prune(30))->toBe(1)
        ->and(DB::table('lukk_lockouts')->pluck('subject')->all())->toBe(['fresh']);

    // A floor of one day: `0` does not mean "everything".
    DB::table('lukk_lockouts')->where('subject', 'fresh')->update(['updated_at' => Carbon::now()->subHours(12)]);
    expect($repo->prune(0))->toBe(0);
});

it('prunes a lock once a one-second release has passed, and not a fresh one', function () {
    $repo = lockouts(2, 1);
    lockSubject($repo, 'old');
    $this->travel(5)->seconds();
    lockSubject($repo, 'recent');

    expect($repo->prune(30))->toBe(1)
        ->and(DB::table('lukk_lockouts')->pluck('subject')->all())->toBe(['recent']);
});

it('never prunes a held lock when release is manual-only', function () {
    $repo = lockouts(2, 0);
    lockSubject($repo);
    $this->travel(400)->days();

    expect($repo->prune(30))->toBe(0);
});

it('answers every call without the table, instead of a SQL error', function () {
    Schema::drop('lukk_lockouts');
    $repo = lockouts();

    expect($repo->recordFailure('login', 'ada', null))->toBe(0)
        ->and($repo->release('login', 'ada', null))->toBe(0)
        ->and($repo->forget(['ada'], null))->toBe(0)
        ->and($repo->summariesForSubjects(['ada'], null))->toBe([])
        ->and($repo->prune(30))->toBe(0);
});

it('does not announce a release another request already made', function () {
    // The row is there when this release checks, and gone by the time it deletes — a concurrent release
    // won. Only the one that deleted it announces it.
    Event::fake([AccountReleased::class]);
    $repo = lockouts();
    lockSubject($repo);
    DB::listen(function ($query) {
        // The row-existence check, not the table check `usable()` runs first.
        if (str_contains($query->sql, 'exists(select * from "lukk_lockouts"')) {
            DB::table('lukk_lockouts')->delete();
        }
    });

    expect($repo->release('login', 'ada', null))->toBe(0);
    Event::assertNotDispatched(AccountReleased::class);
});

it('forgets an empty list without touching the table', function () {
    $deletes = 0;
    DB::beforeExecuting(function (string $sql) use (&$deletes) {
        $deletes += (int) str_starts_with(strtolower($sql), 'delete');
    });

    expect(lockouts()->forget([], null))->toBe(0)
        ->and($deletes)->toBe(0);
});

it('prunes a counter older than the one-day minimum', function () {
    $repo = lockouts(5, 30);
    $repo->recordFailure('login', 'ada', null);
    DB::table('lukk_lockouts')->update(['updated_at' => Carbon::now()->subHours(36)]);

    expect($repo->prune(1))->toBe(1);
});

it('reads the attempt count as an integer whatever the driver hands back', function () {
    // Some PDO drivers return integer columns as strings, and the cap is compared with `>=`.
    expect((new Lockout)->forceFill(['attempts' => '3'])->attempts)->toBe(3);
});

it('announces a release only where a lock was held', function () {
    // `AccountReleased` is the lock→released transition, the mirror of `AccountLocked`. It fired whenever
    // a counter row was deleted — so every successful sign-in after a single typo told an audit log that
    // a locked account had been unlocked, when no lock had ever existed.
    Event::fake([AccountReleased::class]);
    $repo = lockouts(max: 3);
    $repo->recordFailure('login', 'ada', null);

    expect($repo->release('login', 'ada', null))->toBe(1);
    Event::assertNotDispatched(AccountReleased::class);

    lockSubject($repo);
    expect($repo->release('login', 'ada', null))->toBe(1);
    Event::assertDispatchedTimes(AccountReleased::class, 1);
});

it('does not announce clearing a lock that had already auto-released', function () {
    // The lock ended when `release_after` elapsed, and that expiry announces nothing (it is read-only);
    // deleting the spent row later is not a second release.
    Event::fake([AccountReleased::class]);
    $repo = lockouts(after: 30);
    lockSubject($repo);
    $this->travel(31)->seconds();

    expect($repo->release('login', 'ada', null))->toBe(1);
    Event::assertNotDispatched(AccountReleased::class);
});

it('never lifts a lock taken between reading the row and deleting it without announcing it', function () {
    // "Held" was read by a separate SELECT before an unconditional DELETE: a concurrent failure that hit
    // the cap in between had its fresh lock deleted with no `AccountReleased`. Decided in the deleting
    // statements now — a lock that arrives late is either announced or left standing.
    Event::fake([AccountReleased::class]);
    $repo = lockouts(max: 3);
    $repo->recordFailure('login', 'ada', null);
    $seen = 0;
    DB::listen(function ($query) use (&$seen) {
        if (str_contains($query->sql, '"lukk_lockouts"') && ! str_contains($query->sql, 'sqlite_master') && ++$seen === 2) {
            DB::table('lukk_lockouts')->update(['locked_at' => now()]);
        }
    });

    $repo->release('login', 'ada', null);

    $stillLocked = $repo->locked('login', 'ada', null);
    expect($stillLocked || Event::dispatched(AccountReleased::class)->isNotEmpty())->toBeTrue();
});

it('tells a held lock from a spent one at the edges of release_after', function (int $after, int $age, bool $announced) {
    // 0 means held until released, however old; any positive value — one second included — lifts it.
    Event::fake([AccountReleased::class]);
    $repo = lockouts(after: $after);
    lockSubject($repo);
    $this->travel($age)->seconds();

    expect($repo->release('login', 'ada', null))->toBe(1);
    expect(Event::dispatched(AccountReleased::class)->isNotEmpty())->toBe($announced);
})->with([
    'held for good, long after' => [0, 3_600, true],
    'a one-second release, past it' => [1, 2, false],
    'a one-second release, within it' => [1, 0, true],
]);

it('leaves standing a lock that arrives mid-release when locks never lapse, however old its stamp', function () {
    // With `release_after` at 0 no lock is ever spent, so the second statement must not take one — even
    // one stamped earlier than this release (a clock behind, a slow transaction committing late).
    Event::fake([AccountReleased::class]);
    $repo = lockouts(max: 3, after: 0);
    $repo->recordFailure('login', 'ada', null);
    $seen = 0;
    DB::listen(function ($query) use (&$seen) {
        if (str_contains($query->sql, '"lukk_lockouts"') && ! str_contains($query->sql, 'sqlite_master') && ++$seen === 2) {
            DB::table('lukk_lockouts')->update(['locked_at' => now()->subMinute()]);
        }
    });

    $repo->release('login', 'ada', null);

    expect($repo->locked('login', 'ada', null))->toBeTrue();
    Event::assertNotDispatched(AccountReleased::class);
});

it('agrees with locked() to the sub-second on whether a lock is still held at release_after', function (float $offset, bool $held) {
    // `locked()` compares with microseconds; the release's SQL bound was bound as `Y-m-d H:i:s`, dropping
    // them. Between L+R and L+R+1 the lock read as lifted while the release still announced it — and
    // `lukk:release` printed "no lock was held" beside the event. Whatever the instant, the two agree.
    Event::fake([AccountReleased::class]);
    $locked = Carbon::parse('2026-10-10 12:00:00');
    Carbon::setTestNow($locked);
    $repo = lockouts(after: 30);
    lockSubject($repo);
    Carbon::setTestNow($locked->copy()->addMicroseconds((int) round((30 + $offset) * 1_000_000)));

    expect($repo->locked('login', 'ada', null))->toBe($held);
    expect($repo->release('login', 'ada', null))->toBe(1);
    expect(Event::dispatched(AccountReleased::class)->isNotEmpty())->toBe($held);
})->with([
    'half a second before release_after' => [-0.5, true],
    'exactly at release_after' => [0.0, true],
    'half a second past it' => [0.5, false],
    'a whole second past it' => [1.0, false],
]);

it('does not sweep as spent a lock that arrives mid-release exactly at its release_after', function () {
    // At exactly L+R the lock is still held (`expired()` wants it PAST), so the second statement, which
    // takes only spent locks, must leave it.
    Event::fake([AccountReleased::class]);
    Carbon::setTestNow(Carbon::parse('2026-10-10 12:00:30'));
    $repo = lockouts(max: 3, after: 30);
    $repo->recordFailure('login', 'ada', null);
    $seen = 0;
    DB::listen(function ($query) use (&$seen) {
        if (str_contains($query->sql, '"lukk_lockouts"') && ! str_contains($query->sql, 'sqlite_master') && ++$seen === 2) {
            DB::table('lukk_lockouts')->update(['locked_at' => Carbon::parse('2026-10-10 12:00:00')]);
        }
    });

    $repo->release('login', 'ada', null);

    expect($repo->locked('login', 'ada', null))->toBeTrue();
});
