<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Lukk\Actions\RevokeAllSessions;
use Lukk\Contracts\Denylist;
use Lukk\Events\RefreshTokenReused;
use Lukk\Http\Middleware\ForceJsonRequest;
use Lukk\Lukk;
use Lukk\Models\RefreshToken;
use Lukk\Tests\Fixtures\User;

uses()->group('refresh');

it('rotates the pair via the refresh endpoint (token in body, BFF mode)', function () {
    $user = User::factory()->create();
    $pair = $user->startSession();

    $this->postJson('/auth/refresh', ['refresh_token' => $pair->refreshToken])
        ->assertOk()
        ->assertJsonStructure(['access_token', 'refresh_token', 'token_type', 'expires_in']);

    // Old token rotated; a successor now exists in the same family.
    expect(RefreshToken::count())->toBe(2);
});

it('returns 401 (not 500) for an unknown refresh token', function () {
    $this->postJson('/auth/refresh', ['refresh_token' => 'not-a-real-token'])
        ->assertUnauthorized()
        ->assertJsonStructure(['message']);
});

it('returns 401 (not 500) when refreshing a revoked session', function () {
    $user = User::factory()->create();
    $pair = $user->startSession();
    $user->revokeAllSessions();

    $this->postJson('/auth/refresh', ['refresh_token' => $pair->refreshToken])->assertUnauthorized();
});

it('reads the refresh token from the __Host- cookie in cookie mode', function () {
    config(['lukk.cookie_mode' => true]);
    $user = User::factory()->create();
    $pair = $user->startSession();

    $this->withCredentials()
        ->withUnencryptedCookie('__Host-refresh', $pair->refreshToken)
        ->postJson('/auth/refresh')
        ->assertOk()
        // cookie mode: access token in the body, refresh back in the cookie
        ->assertJsonStructure(['access_token', 'token_type', 'expires_in'])
        ->assertJsonMissing(['refresh_token'])
        ->assertCookie('__Host-refresh');
});

it('revokes the session via the logout endpoint', function () {
    $user = User::factory()->create();
    $pair = $user->startSession();
    $fid = RefreshToken::query()->value('family_id');

    $this->withToken($pair->accessToken)->postJson('/auth/logout')->assertNoContent();

    expect(RefreshToken::where('family_id', $fid)->whereNull('revoked_at')->count())->toBe(0);
    expect(app(Denylist::class)->has('fid', $fid))->toBeTrue();
});

it('revokes every session via DELETE /sessions', function () {
    $user = User::factory()->create();
    $user->startSession();
    $current = $user->startSession();

    $this->withToken($current->accessToken)->deleteJson('/auth/sessions')->assertNoContent();

    expect(RefreshToken::where('user_id', $user->id)->whereNull('revoked_at')->count())->toBe(0);
});

it('revokes other sessions but keeps the calling one via DELETE /sessions/others', function () {
    $user = User::factory()->create();
    $user->startSession();              // another device
    $current = $user->startSession();   // the caller

    $currentFid = claims($current->accessToken)->fid;

    $this->withToken($current->accessToken)->deleteJson('/auth/sessions/others')->assertNoContent();

    expect(RefreshToken::where('family_id', $currentFid)->whereNull('revoked_at')->exists())->toBeTrue();
    expect(RefreshToken::where('family_id', '!=', $currentFid)->whereNull('revoked_at')->count())->toBe(0);
});

it('requires authentication for the session-collection endpoints', function () {
    // `POST /auth/logout` is deliberately NOT here: it also accepts the refresh token, so a client
    // with an expired access token can still end its session. See LogoutTest.
    $this->deleteJson('/auth/sessions')->assertUnauthorized();
    $this->deleteJson('/auth/sessions/others')->assertUnauthorized();
});

it('refuses a refresh token presented in the query string', function () {
    // `$request->input()` unions the query for every content type, so this used to work — putting a
    // 30-day opaque credential into access logs, proxy logs and Referer headers (RFC 9700 §4.3.2).
    $pair = User::factory()->create()->startSession();

    // Rejected as an absent token, not honoured from the URL.
    $this->postJson('/auth/refresh?refresh_token='.$pair->refreshToken)->assertStatus(401);

    // And the token is unspent — the request never reached rotation, so the body form still works.
    $this->postJson('/auth/refresh', ['refresh_token' => $pair->refreshToken])->assertOk();
});

it('does not report an ordinary post-logout retry as token reuse', function () {
    // `revoked` is the normal path for a client that still held a refresh token across a logout.
    // Apps are told to treat RefreshTokenReused as a theft signal, so a drip of benign events is
    // alert fatigue over the one alarm that matters.
    Event::fake([RefreshTokenReused::class]);
    $pair = User::factory()->create()->startSession();

    revokeSession()((string) DB::table('refresh_tokens')->value('family_id'));

    $this->postJson('/auth/refresh', ['refresh_token' => $pair->refreshToken])->assertStatus(401);

    Event::assertNotDispatched(RefreshTokenReused::class);
});

it('denylists every family before revoking the rows on logout-all', function () {
    // `RevokeSession` documents the ordering and obeys it; the bulk paths did the opposite, so a
    // cache failure partway left families revoked in the DB but still authenticating for up to
    // access_ttl — during the one operation a user performs BECAUSE they think they're compromised.
    $user = User::factory()->create();
    $user->startSession();
    $user->startSession();

    $seen = [];
    app()->instance(Denylist::class, new class($seen) implements Denylist
    {
        /** @param list<int> $seen */
        public function __construct(public array &$seen) {}

        public function revokeJti(string $jti, int $ttlSeconds): void {}

        public function revokeFamily(string $familyId, int $ttlSeconds): void
        {
            // Captured at the moment of the denylist write: the rows must still be live.
            $this->seen[] = DB::table('refresh_tokens')->whereNull('revoked_at')->count();
        }

        public function has(string $type, string $id): bool
        {
            return false;
        }

        public function hasAny(array $types): bool
        {
            return false;
        }
    });

    app(RevokeAllSessions::class)($user->getKey());

    assert($seen !== []);
    expect($seen)->not->toBeEmpty()->and(min($seen))->toBeGreaterThan(0);
});

it('keeps rotation, reuse detection and the denylist on under a stale config that says false', function () {
    // A config published before these keys were removed still carries them, and the deep merge never
    // deletes a key. They must stay inert: nothing may start reading them as an off switch.
    config([
        'lukk.features.rotation' => false,
        'lukk.features.reuse_detection' => false,
        'lukk.features.denylist' => false,
        'lukk.grace_seconds' => 0,
    ]);
    Event::fake([RefreshTokenReused::class]);
    $pair = User::factory()->create()->startSession();

    // Rotation: the token is consumed and a successor minted.
    $this->postJson('/auth/refresh', ['refresh_token' => $pair->refreshToken])->assertOk();
    expect(RefreshToken::whereNotNull('rotated_at')->count())->toBe(1);

    // Reuse detection: replaying the consumed token past grace kills the family.
    $this->travel(5)->seconds();
    $this->postJson('/auth/refresh', ['refresh_token' => $pair->refreshToken])->assertUnauthorized();
    Event::assertDispatched(RefreshTokenReused::class);

    // Denylist: the family's access token no longer verifies.
    expect(verifier()->verify($pair->accessToken))->toBeNull();
});

it('keeps the caller\'s refresh cookie when revoking other sessions in cookie mode', function () {
    // The response was `LogoutResponse`, which in cookie mode clears the refresh cookie — but this
    // route keeps the calling session alive. The client lost the ability to refresh a session the
    // server still considered live, and was logged out ~15 minutes later on its next refresh.
    config(['lukk.cookie_mode' => true]);
    $user = User::factory()->create();
    $other = $user->startSession();
    $current = $user->startSession();

    $response = $this->withToken($current->accessToken)->deleteJson('/auth/sessions/others')
        ->assertNoContent();

    expect($response->getContent())->toBe('')
        ->and($response->headers->getCookies())->toBeEmpty();

    // Other sessions are gone; the caller's cookie still refreshes.
    $this->postJson('/auth/refresh', ['refresh_token' => $other->refreshToken])->assertUnauthorized();
    $this->withCredentials()->withUnencryptedCookie('__Host-refresh', $current->refreshToken)
        ->postJson('/auth/refresh')->assertOk();
});

it('answers a 401 with the WWW-Authenticate challenge RFC 6750 §3 requires', function () {
    // "The resource server MUST include the HTTP `WWW-Authenticate` response header field." lukk
    // emitted it on 403 (`insufficient_scope`, with the scope that would have sufficed) and on nothing
    // else — so a generic OAuth client was told why it was refused at 403 and nothing at 401, unable to
    // tell "expired, refresh and retry" from "wrong audience, give up".
    $user = User::factory()->create();
    $expired = $this->travel(-3600)->seconds(fn () => $user->startSession()->accessToken);

    // No credential at all: there is no token to call invalid, so the bare challenge is right.
    $this->postJson('/auth/session/claim')->assertUnauthorized()
        ->assertHeader('WWW-Authenticate', 'Bearer');

    app('auth')->forgetGuards();
    foreach ([$expired, 'not-a-jwt'] as $bad) {
        app('auth')->forgetGuards();
        $header = $this->withToken($bad)->postJson('/auth/session/claim')
            ->assertUnauthorized()->headers->get('WWW-Authenticate');

        expect($header)->toContain('error="invalid_token"');
    }
});

it('does not call a valid access token invalid when the refresh token is what failed', function () {
    // RFC 6750 §3.1: `invalid_token` describes the access token presented. `/auth/refresh` takes no
    // bearer; a client that sends one anyway alongside a dead refresh token was told the bearer was
    // "expired, revoked, or otherwise invalid" — and a generic OAuth client then discards a good token.
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)->postJson('/auth/refresh', ['refresh_token' => 'not-a-refresh-token'])
        ->assertUnauthorized()
        ->assertHeader('WWW-Authenticate', 'Bearer');
});

it('refuses, rather than answering 204, for a bearer that names no session', function (array $fid) {
    // A co-issuer sharing the secret mints tokens with no `fid`. "Others" is defined relative to THIS
    // session, and with no family to except, the call has no way to spare the caller's own: forcing the
    // guard true hands `RevokeOtherSessions` an empty family id, and every session goes — including the
    // one making the request. So revoking nothing stays right.
    //
    // Answering 204 for it did not: the user asked to log out their other devices, the client read
    // success, and an attacker's session stayed live for the rest of its refresh_ttl with nothing
    // saying otherwise. 409 tells the caller the truth and names the route that can sweep them.
    $user = User::factory()->create();
    $kept = $user->startSession();
    $cfg = Lukk::guardConfig();
    $token = JWT::encode([
        'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) $user->getAuthIdentifier(),
        'jti' => 'co-issued-others', 'iat' => time(), 'nbf' => time(), 'exp' => time() + 600, ...$fid,
    ], $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);

    $this->withToken($token)->deleteJson('/auth/sessions/others')->assertStatus(409);

    expect(RefreshToken::whereNull('revoked_at')->count())->toBe(1);
    app('auth')->forgetGuards();
    $this->postJson('/auth/refresh', ['refresh_token' => $kept->refreshToken])->assertOk();
})->with([
    'no fid' => [[]],
    // An EMPTY `fid` names no session either. `isset()` took it for one, and `family_id != ''` then
    // spared nothing: "log out my other devices" logged out every device, the caller's included in
    // spirit — the exact outcome the 409 exists to prevent. Read as absent, as `VerifiedToken` reads it.
    'an empty fid' => [['fid' => '']],
]);

it('answers revoke-other-sessions with a bare 204 in body mode too', function () {
    $user = User::factory()->create();
    $user->startSession();
    $current = $user->startSession();

    $response = $this->withToken($current->accessToken)->deleteJson('/auth/sessions/others')->assertNoContent();

    expect($response->getContent())->toBe('')
        ->and($response->headers->getCookies())->toBeEmpty();
    $this->postJson('/auth/refresh', ['refresh_token' => $current->refreshToken])->assertOk();
});

it('revokes a family in two statements, closing the PostgreSQL snapshot window', function () {
    // The race itself only reproduces on a real PostgreSQL (tests/Concurrency), which replays both paths'
    // own statements. Pinned structurally here too, so the sqlite suite sees it: one UPDATE per statement
    // snapshot, BOTH limited to the families already read and denylisted — an UPDATE by the user's query
    // would also revoke a session committed after that read, which nothing denylisted or returned.
    $user = User::factory()->create();
    $user->startSession();
    $user->startSession();

    $updates = [];
    DB::listen(function ($query) use (&$updates) {
        if (str_starts_with(strtolower($query->sql), 'update "refresh_tokens"')) {
            $updates[] = $query->sql;
        }
    });

    revokeAll()($user->getKey());
    expect($updates)->toHaveCount(2)
        ->each()->toContain('"family_id" in');

    $updates = [];
    revokeSession()((string) RefreshToken::value('family_id'));
    expect($updates)->toHaveCount(2);
});

it('accepts the refresh token in a form-encoded body', function () {
    // RFC 6749 §6 defines the refresh request as form-encoded; a JSON body is the other shape lukk reads.
    $pair = User::factory()->create()->startSession();

    $this->post('/auth/refresh', ['refresh_token' => $pair->refreshToken])->assertOk();
});

it('carries amr forward across a refresh, rather than dropping it on the first one', function () {
    // `amr` (RFC 8176) records how the SESSION was authenticated, and a refresh does not repeat that
    // — so it has to survive rotation. It used to be stamped only by `StartSession`, so it vanished
    // from the very first refreshed token: a route gated on it stopped working within one
    // access_ttl, fail-closed if the gate was written tightly and fail-OPEN if it was written as
    // `!isset($amr) || in_array(...)`. The docs presented it as durable throughout.
    $user = User::factory()->create();

    $login = $this->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])->assertOk();
    expect(claims($login->json('access_token'))->amr)->toBe(['pwd']);

    app('auth')->forgetGuards();
    $refreshed = $this->postJson('/auth/refresh', ['refresh_token' => $login->json('refresh_token')])->assertOk();
    expect(claims($refreshed->json('access_token'))->amr)->toBe(['pwd']);

    // And again, so it survives a CHAIN rather than just the row the sign-in wrote.
    app('auth')->forgetGuards();
    $again = $this->postJson('/auth/refresh', ['refresh_token' => $refreshed->json('refresh_token')])->assertOk();
    expect(claims($again->json('access_token'))->amr)->toBe(['pwd']);
});

it('does not let a claims hook forge or erase the session amr', function () {
    // Reserved like `scope` and `pin`. Testing this through `/auth/login` proves almost nothing: the
    // per-login `['pwd']` wins `array_merge` there whatever the hook returns, so the assertion passes
    // for a reason unrelated to the guard. The exposed path is `$user->startSession()` — the
    // documented helper behind personal access tokens, impersonation and SSO sign-ins — which passes
    // NO claims, so before the guard the hook's `amr` was minted AND persisted as the family's own
    // authentication record, then re-stamped by every rotation for the family's whole life.
    Lukk::tokenClaimsUsing(fn () => ['amr' => ['webauthn', 'mfa'], 'role' => 'x']);

    $user = User::factory()->create();
    $pair = $user->startSession();

    expect(claims($pair->accessToken)->amr ?? null)->toBeNull()
        ->and(claims($pair->accessToken)->role)->toBe('x');

    $rotated = rotate()($pair->refreshToken);

    expect(claims($rotated->accessToken)->amr ?? null)->toBeNull()
        ->and(claims($rotated->accessToken)->role)->toBe('x');
});

it('keeps the real amr when a hook tries to replace it on the sign-in path', function () {
    Lukk::tokenClaimsUsing(fn () => ['amr' => ['webauthn', 'mfa']]);

    $user = User::factory()->create();
    $login = $this->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])->assertOk();

    app('auth')->forgetGuards();
    $refreshed = $this->postJson('/auth/refresh', ['refresh_token' => $login->json('refresh_token')])->assertOk();

    expect(claims($refreshed->json('access_token'))->amr)->toBe(['pwd']);
});

it('still signs in and rotates against a pre-0.8 schema with no amr column', function () {
    // The back-compat guard is load-bearing, and `amr` needs a STRONGER one than `scope`: `scope` is
    // non-null only for an opt-in pinned grant, so its "write it only when set" check rarely fires,
    // while every single sign-in supplies an `amr`. A conditional write alone therefore names a
    // missing column on every login of an install that upgraded the package but not the schema —
    // migrations here are publish-only, so that is the DEFAULT outcome of `composer update`.
    Schema::table('refresh_tokens', fn (Blueprint $table) => $table->dropColumn('amr'));

    $user = User::factory()->create();
    $login = $this->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])->assertOk();

    app('auth')->forgetGuards();
    $rotated = $this->postJson('/auth/refresh', ['refresh_token' => $login->json('refresh_token')])->assertOk();

    // The claim is ABSENT — the stated property. Asserting only that a token came back left a
    // rotation that forges one (`?? ['forged']`) green, so the comment promised more than the test.
    expect($rotated->json('access_token'))->not->toBeNull()
        ->and(claims($rotated->json('access_token'))->amr ?? null)->toBeNull()
        ->and(claims($login->json('access_token'))->amr)->toBe(['pwd']);
});

it('refuses a malformed or oversized stored amr instead of stamping it into a token', function (string $stored) {
    // The column is written through `RefreshTokenRepository`, a documented swap seam, so the ROTATE
    // path cannot assume its own validation ran — a replacement repository, a hand-edited row or a
    // restored backup can put anything there. Unit-testing `decodeAmr` proves the validator works;
    // it does not prove rotation CALLS it, which is the same gap the `scope`/`pin` seam incidents
    // came through. With a bare `is_array(json_decode(...))` here an object round-trips into the
    // signed claim, and a long list mints a claim big enough to 431 at the proxy — for the family's
    // whole refresh_ttl, since every rotation re-stamps it.
    $user = User::factory()->create();
    $login = $this->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])->assertOk();

    DB::table('refresh_tokens')->update(['amr' => $stored]);

    app('auth')->forgetGuards();
    $rotated = $this->postJson('/auth/refresh', ['refresh_token' => $login->json('refresh_token')])->assertOk();

    expect(claims($rotated->json('access_token'))->amr ?? null)->toBeNull();
})->with([
    'an object' => ['{"role":"admin"}'],
    'a nested list' => ['[["pwd"]]'],
    'a non-string method' => ['["pwd",5]'],
    'oversized' => [json_encode(array_fill(0, 400, 'webauthn'))],
    'not json at all' => ['pwd'],
]);

/** A token another issuer sharing this guard's key minted: valid, but naming no lukk session. */
function sessionlessToken(string $guard, int|string $userId): string
{
    $cfg = Lukk::guardConfig($guard);

    return JWT::encode([
        'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) $userId,
        'jti' => 'co-issued-'.$guard, 'iat' => time(), 'nbf' => time(), 'exp' => time() + 600,
    ], $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);
}

it('names the revoke-all route where this guard actually mounts it', function (string $guard, array $config, string $uri, string $named) {
    // The message hardcoded `DELETE /auth/sessions`, which does not exist on a custom `lukk.path` or on an
    // extra guard's mount — pointing the caller at a 404 as the way out.
    config($config);
    require dirname(__DIR__, 2).'/src/routes/api.php';
    $user = User::factory()->create();

    $this->withToken(sessionlessToken($guard, $user->id))->deleteJson($uri)
        ->assertStatus(409)
        ->assertJsonPath('message', "This token names no session, so there are no other sessions to revoke. Use DELETE /{$named} to revoke every session, including this one.");
})->with([
    'a custom path' => ['api', ['lukk.path' => 'account/auth'], '/account/auth/sessions/others', 'account/auth/sessions'],
    // Laravel stores a group prefix trimmed, so slashes around the configured path never double up.
    'a path written with slashes' => ['api', ['lukk.path' => '/account/auth/'], '/account/auth/sessions/others', 'account/auth/sessions'],
    'a mount at the root' => ['api', ['lukk.path' => ''], '/sessions/others', 'sessions'],
    'an extra guard' => ['admin', [
        'auth.guards.admin' => ['driver' => 'lukk-jwt', 'provider' => 'users'],
        'lukk.guards.admin' => ['audience' => ['https://admin.test'], 'path' => 'staff'],
    ], '/staff/sessions/others', 'staff/sessions'],
]);

it('does not point at a revoke-all route this guard has switched off', function () {
    config(['lukk.features.logout_all' => false, 'lukk.path' => 'account/auth']);
    require dirname(__DIR__, 2).'/src/routes/api.php';
    $user = User::factory()->create();

    $this->withToken(sessionlessToken('api', $user->id))->deleteJson('/account/auth/sessions/others')
        ->assertStatus(409)
        ->assertJsonPath('message', 'This token names no session, so there are no other sessions to revoke.');
});

it('lets the refresh cookie live only as long as the session it carries', function () {
    // A family's expiry is ABSOLUTE — fixed at sign-in, inherited by every successor — but each rotation
    // re-set the cookie for the full `refresh_ttl`. Late in the family's life the browser then held a
    // cookie for weeks past the point the server would accept it.
    $this->freezeSecond();
    config(['lukk.cookie_mode' => true, 'lukk.refresh_ttl' => 30 * 86_400]);
    $pair = User::factory()->create()->startSession();
    $this->travel(30 * 86_400 - 3_600)->seconds();

    $cookie = collect($this->withCredentials()->withUnencryptedCookie('__Host-refresh', $pair->refreshToken)
        ->postJson('/auth/refresh')->assertOk()->headers->getCookies())
        ->firstOrFail(fn ($c) => $c->getName() === '__Host-refresh');

    expect($cookie->getExpiresTime())->toBe(now()->getTimestamp() + 3_600);
});

it('sets a new session\'s refresh cookie for the whole refresh_ttl', function () {
    $this->freezeSecond();
    config(['lukk.cookie_mode' => true, 'lukk.refresh_ttl' => 7_200]);
    $user = User::factory()->create();

    $cookie = collect($this->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])
        ->assertOk()->headers->getCookies())
        ->firstOrFail(fn ($c) => $c->getName() === '__Host-refresh');

    expect($cookie->getExpiresTime())->toBe(now()->getTimestamp() + 7_200);
});

it('names the revoke-all route when a cached config predates logout_all, which then defaults on', function () {
    $lukk = (array) config('lukk');
    unset($lukk['features']['logout_all']);
    config()->set('lukk', $lukk);
    $user = User::factory()->create();

    $this->withToken(sessionlessToken('api', $user->id))->deleteJson('/auth/sessions/others')
        ->assertStatus(409)
        ->assertJsonPath('message', 'This token names no session, so there are no other sessions to revoke. Use DELETE /auth/sessions to revoke every session, including this one.');
});

it('ends the presenting co-issuer bearer on log-out-everywhere, as logout does', function (array $fid) {
    // A co-issuer's token names no lukk family (no `fid`, or one this table never minted), so revoking
    // the account's families left the very token that asked for "log out everywhere" live until it
    // expired — while `POST /auth/logout` with the same token kills it by `jti` (RFC 7009 §2.1: the
    // revoked token is unusable from then on). Now it is ended the same way.
    $user = User::factory()->create();
    $cfg = Lukk::guardConfig();
    $token = JWT::encode([
        'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) $user->getAuthIdentifier(),
        'jti' => 'co-issued-all', 'iat' => time(), 'nbf' => time(), 'exp' => time() + 600, ...$fid,
    ], $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);

    $this->withToken($token)->deleteJson('/auth/sessions')->assertSuccessful();

    expect(verifier()->verify($token))->toBeNull();
})->with([
    'no fid' => [[]],
    'a family lukk never minted' => [['fid' => 'sess_42']],
]);

it('denylists a presented co-issuer token only for the rest of its life', function () {
    $this->freezeSecond();
    $user = User::factory()->create();
    $cfg = Lukk::guardConfig();
    // Stamped from the FROZEN clock, the one the revoke subtracts from. `time()` is the real one, and
    // when the second ticked over between the freeze and this line the entry came out a second longer
    // than expected: seen once in a few thousand runs, under a loaded machine.
    $at = now()->getTimestamp();
    $token = JWT::encode([
        'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) $user->getAuthIdentifier(),
        'jti' => 'co-issued-ttl', 'iat' => $at, 'nbf' => $at, 'exp' => $at + 600,
    ], $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);
    $denylist = new class(app(Denylist::class)) implements Denylist
    {
        /** @var array<string, int> */
        public array $jtis = [];

        public function __construct(private Denylist $inner) {}

        public function revokeJti(string $jti, int $ttlSeconds): void
        {
            $this->jtis[$jti] = $ttlSeconds;
            $this->inner->revokeJti($jti, $ttlSeconds);
        }

        public function revokeFamily(string $familyId, int $ttlSeconds): void
        {
            $this->inner->revokeFamily($familyId, $ttlSeconds);
        }

        public function has(string $type, string $id): bool
        {
            return $this->inner->has($type, $id);
        }

        public function hasAny(array $types): bool
        {
            return $this->inner->hasAny($types);
        }
    };
    app()->instance(Denylist::class, $denylist);

    $this->withToken($token)->deleteJson('/auth/sessions')->assertSuccessful();

    expect($denylist->jtis)->toBe(['co-issued-ttl' => 600 + Lukk::leeway($cfg)]);
});

it('logs a Lukk::actingAs user out everywhere, with no token presented', function () {
    // `actingAs()` authenticates the guard directly, so there is no verified token on the request.
    $user = User::factory()->create();
    $user->startSession();
    Lukk::actingAs($user);

    $this->deleteJson('/auth/sessions')->assertSuccessful();

    expect(RefreshToken::whereNull('revoked_at')->count())->toBe(0);
});

it('adds the bearer challenge to a 401 only, and never replaces one already there', function () {
    // RFC 6750 §3 puts the challenge on a 401. On a 200 it is noise; over an existing header it would
    // overwrite the scheme a host application's own guard had named.
    expect($this->getJson('/auth/jwks')->assertOk()->headers->has('WWW-Authenticate'))->toBeFalse();

    app('router')->get('/auth/teapot', fn () => response()->json([], 401, ['WWW-Authenticate' => 'Basic realm="host"']))
        ->middleware(ForceJsonRequest::class);

    $this->getJson('/auth/teapot')->assertUnauthorized()->assertHeader('WWW-Authenticate', 'Basic realm="host"');
});
