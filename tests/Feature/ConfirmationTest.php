<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Lukk\Auth\ChallengeToken;
use Lukk\Http\Middleware\RequireConfirmation;
use Lukk\Lukk;
use Lukk\Tests\Fixtures\User;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

uses()->group('confirmation');

// A throwaway route gated by step-up confirmation, to exercise the middleware
// in isolation (the 2FA/passkey management routes use the same gate).
beforeEach(function () {
    Route::middleware(['auth:api', 'lukk.confirm'])
        ->post('/_test/sensitive', fn () => response()->json(['ok' => true]));
});

it('earns a confirmation token by re-entering the password', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)
        ->postJson('/auth/confirm-password', ['password' => 'password'])
        ->assertOk()
        ->assertJsonStructure(['confirmation_token']);
});

it('rejects confirmation with a wrong password', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)
        ->postJson('/auth/confirm-password', ['password' => 'wrong-pw'])
        ->assertStatus(422)
        ->assertJsonValidationErrors(['password']);
});

it('locks a gated route (423) when no confirmation is presented', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)->postJson('/_test/sensitive')
        ->assertStatus(423)
        ->assertJson(['message' => 'This action requires confirmation.']);
});

it('locks a gated route (423) when the confirmation token is garbage', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)
        ->withHeaders(['X-Lukk-Confirmation' => 'not-a-real-token'])
        ->postJson('/_test/sensitive')
        ->assertStatus(423)
        ->assertJson(['message' => 'This action requires confirmation.']);
});

it('allows a gated route once a fresh confirmation is presented', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)
        ->withHeaders(confirmedHeaders($access))
        ->postJson('/_test/sensitive')
        ->assertOk()
        ->assertJson(['ok' => true]);
});

it('rejects a confirmation token earned by another user', function () {
    $alice = User::factory()->create()->startSession()->accessToken;
    $bob = User::factory()->create()->startSession()->accessToken;

    // Alice earns a confirmation, Bob tries to spend it.
    $aliceConfirmation = confirmedHeaders($alice);
    app('auth')->forgetGuards(); // model the per-request guard boundary

    $this->withToken($bob)
        ->withHeaders($aliceConfirmation)
        ->postJson('/_test/sensitive')
        ->assertStatus(423);
});

it('expires the confirmation after the configured window', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    // Earn the token at a clock far enough in the past that it is already expired.
    $stale = $this->travel(-(int) config('lukk.confirm.ttl') - 10)
        ->seconds(fn () => confirmedHeaders($access));

    $this->withToken($access)
        ->withHeaders($stale)
        ->postJson('/_test/sensitive')
        ->assertStatus(423);
});

// ---------------------------------------------------------------------------
// Throttling. `/auth/confirm-password` re-verifies the SAME secret as login, so
// leaving it unmetered made the sudo gate an unlimited password oracle for
// anyone already holding an access token.
// ---------------------------------------------------------------------------

/**
 * One failed confirmation, with guards forgotten so each attempt is a fresh request (see CLAUDE.md).
 *
 * @param  array<string, mixed>  $server
 * @return TestResponse<Response>
 */
function failConfirm(string $access, array $server = []): TestResponse
{
    app('auth')->forgetGuards();

    return test()->withToken($access)->withServerVariables($server)
        ->postJson('/auth/confirm-password', ['password' => 'wrong-pw']);
}

it('throttles password confirmation instead of allowing unlimited guesses', function () {
    config(['lukk.rate_limits.confirm.max_attempts' => 3]);
    $access = User::factory()->create()->startSession()->accessToken;

    failConfirm($access)->assertStatus(422);
    failConfirm($access)->assertStatus(422);
    failConfirm($access)->assertStatus(422);

    failConfirm($access)->assertStatus(429);
});

it('buckets confirmation per user, so one account cannot throttle another', function () {
    // Distinct addresses, or the per-IP half of the limit would fire first and prove nothing.
    config(['lukk.rate_limits.confirm.max_attempts' => 2]);
    $victim = User::factory()->create()->startSession()->accessToken;
    $other = User::factory()->create()->startSession()->accessToken;

    failConfirm($victim, ['REMOTE_ADDR' => '203.0.113.1']);
    failConfirm($victim, ['REMOTE_ADDR' => '203.0.113.1']);
    failConfirm($victim, ['REMOTE_ADDR' => '203.0.113.1'])->assertStatus(429);

    failConfirm($other, ['REMOTE_ADDR' => '203.0.113.2'])->assertStatus(422);
});

it('bounds a token thief who rotates addresses, because the bucket is the user', function () {
    // The per-IP limit alone is worthless here: a stolen token is one identity behind as many
    // addresses as the attacker cares to use.
    config(['lukk.rate_limits.confirm.max_attempts' => 2]);
    $access = User::factory()->create()->startSession()->accessToken;

    failConfirm($access, ['REMOTE_ADDR' => '198.51.100.1']);
    failConfirm($access, ['REMOTE_ADDR' => '198.51.100.2']);

    failConfirm($access, ['REMOTE_ADDR' => '198.51.100.3'])->assertStatus(429);
});

it('refuses a confirmation earned by a different session', function () {
    // A step-up asserts "the person at this keyboard re-proved themselves just now". Bound to the
    // SUBJECT alone it was bearer authority across every token that subject holds — so a machine
    // token, one that could never earn a confirmation itself because the earning routes are
    // ability-gated, could present the one the user's browser earned and act with it. Enabling
    // two-factor, registering a passkey, regenerating recovery codes and erasing the account were
    // all reachable that way.
    config(['lukk.features.two_factor' => true]);
    $user = User::factory()->create();
    $browser = $user->startSession();
    $machine = start()($user->getKey(), [], ['ci.deploy']);

    $borrowed = confirmedHeaders($browser->accessToken);
    app('auth')->forgetGuards();

    $this->withToken($machine->accessToken)->postJson('/auth/two-factor', [], $borrowed)
        ->assertStatus(423)
        ->assertExactJson([
            'message' => 'This confirmation belongs to a different session.',
            'reason' => 'confirmation_session_mismatch',
        ]);
    app('auth')->forgetGuards();

    // ...while the session that earned it still works.
    $this->withToken($browser->accessToken)->postJson('/auth/two-factor', [], $borrowed)->assertSuccessful();
});

it('keeps a confirmation valid across a refresh of the same session', function () {
    // `fid` is stable across rotation, which is the whole reason to bind to it rather than to the
    // access token: refreshing mid-window must not invalidate a step-up the user just completed.
    config(['lukk.features.two_factor' => true]);
    $user = User::factory()->create();
    $pair = $user->startSession();

    $headers = confirmedHeaders($pair->accessToken);
    app('auth')->forgetGuards();

    $rotated = rotate()($pair->refreshToken);

    $this->withToken($rotated->accessToken)->postJson('/auth/two-factor', [], $headers)->assertSuccessful();
});

it('refuses a bound confirmation presented without the token that earned it', function () {
    // Authenticated by something that carries no bearer — a session guard, or `Lukk::actingAs`. The
    // subject matches, so the old check passed; there is no presenting family to compare, so the
    // binding cannot be satisfied and this must fail closed rather than wave it through.
    config(['lukk.features.two_factor' => true]);
    $user = User::factory()->create();
    $browser = $user->startSession();

    $borrowed = confirmedHeaders($browser->accessToken);
    app('auth')->forgetGuards();

    // `withToken()` inside `confirmedHeaders()` set a DEFAULT bearer on the test client, so without
    // this the request still carries the earning token and the binding legitimately passes.
    $this->flushHeaders();
    Lukk::actingAs($user, config('lukk.guard'), ['*']);

    $this->postJson('/auth/two-factor', [], $borrowed)->assertStatus(423);
});

/** An access token minted by a co-issuer sharing the secret: valid, but naming no lukk session. */
function coIssuedToken(User $user): string
{
    $cfg = Lukk::guardConfig();

    return JWT::encode([
        'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) $user->getAuthIdentifier(),
        'jti' => 'co-issued-'.$user->getAuthIdentifier(), 'iat' => time(), 'nbf' => time(), 'exp' => time() + 600,
    ], $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);
}

it('refuses a co-issuer bearer that presents no confirmation, or someone else\'s', function () {
    // With no `fid` on either side the session binding compares null with null and passes, so for
    // this topology the subject check is the whole gate.
    $alice = User::factory()->create();
    $bob = User::factory()->create();

    $this->withToken(coIssuedToken($bob))->postJson('/_test/sensitive')->assertStatus(423);
    app('auth')->forgetGuards();

    $forAlice = app(ChallengeToken::class)->issue('reauth', $alice->getKey(), 300);
    $this->withToken(coIssuedToken($bob))->withHeaders(['X-Lukk-Confirmation' => $forAlice])
        ->postJson('/_test/sensitive')
        ->assertStatus(423);
    app('auth')->forgetGuards();

    // ...and the gate still opens for the subject's own unbound confirmation.
    $forBob = app(ChallengeToken::class)->issue('reauth', $bob->getKey(), 300);
    $this->withToken(coIssuedToken($bob))->withHeaders(['X-Lukk-Confirmation' => $forBob])
        ->postJson('/_test/sensitive')
        ->assertOk();
});

it('reads the confirmation from the configured header', function () {
    config(['lukk.confirm.header' => 'X-Step-Up']);
    $access = User::factory()->create()->startSession()->accessToken;
    $token = confirmedHeaders($access)['X-Lukk-Confirmation'];
    app('auth')->forgetGuards();

    $this->withToken($access)->withHeaders(['X-Step-Up' => $token])->postJson('/_test/sensitive')->assertOk();
});

it('answers 423, not a 500, when the gate runs without an authenticated user', function () {
    // The alias can be put on a route without `auth:`; a confirmation for someone is then not a
    // confirmation for nobody.
    $request = Request::create('/', 'POST', server: [
        'HTTP_X_LUKK_CONFIRMATION' => app(ChallengeToken::class)->issue('reauth', 1, 300),
    ]);

    try {
        app(RequireConfirmation::class)->handle($request, fn () => response('passed'));
        $this->fail('The gate let an unauthenticated request through.');
    } catch (HttpException $e) {
        expect($e->getStatusCode())->toBe(423);
    }
});

it('binds to a co-issuer session whose fid arrives as a JSON number', function () {
    // Another issuer sharing the secret may encode `fid` as a number; it names the same session.
    $user = User::factory()->create();
    $cfg = Lukk::guardConfig();
    $bearer = JWT::encode([
        'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) $user->getAuthIdentifier(), 'fid' => 42,
        'jti' => 'co-issued-fid', 'iat' => time(), 'nbf' => time(), 'exp' => time() + 600,
    ], $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);
    $confirmation = app(ChallengeToken::class)->issue('reauth', $user->getKey(), 300, '42');

    $this->withToken($bearer)->withHeaders(['X-Lukk-Confirmation' => $confirmation])
        ->postJson('/_test/sensitive')
        ->assertOk();
});

/** How long a confirmation token is good for, from its own claims. */
function confirmationLifetime(string $token): int
{
    $claims = json_decode((string) base64_decode(strtr(explode('.', $token)[1], '-_', '+/')), true);

    return $claims['exp'] - $claims['iat'];
}

it('lives for confirm.ttl, read from env as a string, and five minutes when unset', function () {
    $access = User::factory()->create()->startSession()->accessToken;

    config(['lukk.confirm.ttl' => '120']);
    expect(confirmationLifetime(confirmedHeaders($access)['X-Lukk-Confirmation']))->toBe(120);
    app('auth')->forgetGuards();

    config(['lukk.confirm.ttl' => null]);
    expect(confirmationLifetime(confirmedHeaders($access)['X-Lukk-Confirmation']))->toBe(300);
});

it('answers a confirmation attempt with no password, or a non-string one, with 422', function (array $payload) {
    // Anything but a string must read as a wrong password. The three cases this started with were
    // all ones a `(string)` cast handles quietly — an ARRAY is the one that does not: it raised
    // "Array to string conversion", which `HandleExceptions` promotes to an ErrorException and
    // renders as a 500. So the test name claimed a property its data never exercised, and this was
    // the only endpoint in the package casting request input with no validation behind it.
    $access = User::factory()->create()->startSession()->accessToken;

    $this->withToken($access)->postJson('/auth/confirm-password', $payload)->assertStatus(422);
})->with([
    'missing' => [[]],
    'null' => [['password' => null]],
    'a number' => [['password' => 1234]],
    'an array' => [['password' => ['x']]],
    'a nested array' => [['password' => ['a' => ['b']]]],
    'over 255 characters' => [['password' => str_repeat('a', 256)]],
]);

it('confirms even when the route lists the gate before the auth middleware', function () {
    // Middleware runs in declaration order unless the class is in the kernel's priority list, and
    // `Authenticate` is. The gate reads the authenticated user and the presenting session, so
    // listed first it saw no user and answered 423 to a request carrying a good confirmation —
    // the same trap the ability gates were already sorted out of.
    Route::middleware(['lukk.confirm', 'auth:api'])
        ->post('/_test/sensitive-reordered', fn () => response()->json(['ok' => true]));
    $access = User::factory()->create()->startSession()->accessToken;
    $headers = confirmedHeaders($access);

    // Earning the confirmation authenticated a request and left that user memoized, with `api` as
    // the default guard. A real request starts from neither.
    app('auth')->forgetGuards();
    config(['auth.defaults.guard' => 'web']);

    $this->withToken($access)->withHeaders($headers)
        ->postJson('/_test/sensitive-reordered')->assertOk();
});
