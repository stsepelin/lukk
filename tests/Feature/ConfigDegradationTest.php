<?php

declare(strict_types=1);

use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;
use Lukk\Contracts\LockoutRepository;
use Lukk\Contracts\PasskeyRepository;
use Lukk\Contracts\TwoFactorProvider;
use Lukk\Contracts\WebAuthnCeremony;
use Lukk\LukkServiceProvider;
use Lukk\Tests\Fixtures\FakeWebAuthnCeremony;
use Lukk\Tests\Fixtures\User;
use PragmaRX\Google2FA\Google2FA;

/**
 * No `lukk` config key is guaranteed at runtime.
 *
 * `mergeConfigDeep` early-returns when the configuration is cached — the production norm — so an app that
 * ran `config:cache` on one version and upgraded to one that adds a key gets no backfill at all. Every
 * read therefore carries a `?? default`.
 *
 * A default that nothing exercises is a comment. These run the FLOW each key sits on with that key
 * missing, in both shapes it goes missing in, so removing any one of the defaults turns one of them red —
 * which is what the defaults were worth before this file existed: removing 25 of the 30, one at a time,
 * left the whole suite green.
 */
uses()->group('config');

/**
 * Keys the twoFactor flow reads.
 *
 * @return list<string>
 */
function twoFactorKeys(): array
{
    return [
        // Fails CLOSED: an unset flag is not a decision to stop challenging an account that enrolled.
        'features.two_factor',
        'two_factor.challenge_ttl',
        'two_factor.window',
        'rate_limits.two_factor.max_attempts',
        'rate_limits.two_factor.decay_seconds',
        'leeway',
        'algorithm',
    ];
}

/**
 * Keys the confirm flow reads.
 *
 * @return list<string>
 */
function confirmKeys(): array
{
    return ['confirm.ttl', 'confirm.header', 'leeway', 'algorithm'];
}

/**
 * Keys the passkey flow reads.
 *
 * @return list<string>
 */
function passkeyKeys(): array
{
    return ['passkeys.challenge_ttl', 'passkeys.user_verification', 'passkeys.rp_name'];
}

/**
 * Keys the ordinary sign-in → authenticate → rotate flow reads.
 *
 * @return list<string>
 */
function coreKeys(): array
{
    return [
        'access_ttl', 'algorithm', 'leeway', 'grace_seconds', 'refresh_ttl', 'claim_seconds',
        'username', 'user_provider', 'guard', 'guards', 'routes', 'denylist_store', 'fork_threshold',
        'rate_limits.login', 'rate_limits.login.max_attempts', 'rate_limits.login.decay_seconds',
        'rate_limits.login.account_max_attempts', 'rate_limits.refresh',
        // Read through sliced variables in the provider's limiters (`$limit[...]`, `$limits[...]`).
        'rate_limits.login.ip_max_attempts', 'rate_limits.refresh.max_attempts', 'rate_limits.refresh.decay_seconds',
        // Unset means the sign-in equalizer falls back to its documented budget, not to none: a
        // Timebox of 0 is off, which is precisely the timing oracle the key exists to close.
        'login_timebox_micros', 'migrate_bcrypt',
    ];
}

/** A key absent entirely, as a config cached before it existed would have it. */
function withoutLukk(string $key): void
{
    $lukk = (array) config('lukk');
    Arr::forget($lukk, $key);
    config()->set('lukk', $lukk);
}

dataset('missing', [
    'null (a per-guard env that is not set)' => [fn (string $key) => config()->set("lukk.$key", null)],
    'absent (a config cached before the key existed)' => [fn (string $key) => withoutLukk($key)],
]);

/** @return array{access_token: string, refresh_token: string} */
function signInFully(User $user): array
{
    return test()->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])
        ->assertOk()->json();
}

/** Put a user into a confirmed-2FA state and hand back the plaintext TOTP secret. */
function withTwoFactor(User $user): string
{
    $secret = app(TwoFactorProvider::class)->generateSecret();

    $user->forceFill([
        'two_factor_secret' => Crypt::encryptString($secret),
        'two_factor_recovery_codes' => json_encode([Hash::make('RECOVERY-CODE-1')]),
        'two_factor_confirmed_at' => now(),
    ])->save();

    return $secret;
}

/**
 * How long a minted token is good for, from its own claims.
 *
 * Asserted instead of "does it still work", because it does: a TTL of 0 makes `exp === iat`, and the
 * verifier's `leeway` then accepts it for another five seconds — long enough for a test to spend it and
 * conclude nothing is wrong, which is exactly what the first version of this file concluded.
 */
function lifetimeOf(string $jwt): int
{
    $claims = json_decode((string) base64_decode(strtr(explode('.', $jwt)[1] ?? '', '-_', '+/'), true), true);

    return (int) $claims['exp'] - (int) $claims['iat'];
}

it('signs in, authenticates and rotates without it', function (Closure $break, string $key) {
    $break($key);
    $user = User::factory()->create();

    $tokens = signInFully($user);

    // The access token it just minted has to actually verify — an `access_ttl` of null makes `exp === iat`,
    // and a null `algorithm` is not a degraded HS256: the key ring answers "asymmetric" and reaches for a
    // keypair this install does not have.
    test()->withToken($tokens['access_token'])->postJson('/auth/session/claim')->assertSuccessful();
    app('auth')->forgetGuards();
    test()->postJson('/auth/refresh', ['refresh_token' => $tokens['refresh_token']])->assertOk();

    if ($key === 'migrate_bcrypt') {
        // A missing flag cannot reopen legacy verification on an Argon2id guard.
        config(['hashing.driver' => 'argon2id', 'hashing.argon.verify' => true]);
        $this->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])->assertStatus(422);
    }
})->with('missing')->with(coreKeys());

it('completes a two-factor sign-in without it', function (Closure $break, string $key) {
    $break($key);
    $user = User::factory()->create();
    $secret = withTwoFactor($user);

    // A `challenge_ttl` of 0 mints a challenge whose `exp` equals its `iat`; 0 attempts on the second
    // factor is the "missing rate-limit key locks everyone out" shape; a null `window` is a TOTP that
    // never matches. Each one ends the same way: nobody with 2FA on can finish signing in.
    $challenge = test()->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])
        ->assertOk()->json('challenge_token');

    expect(lifetimeOf($challenge))->toBe(300);
    test()->postJson('/auth/two-factor-challenge', [
        'challenge_token' => $challenge,
        'code' => app(Google2FA::class)->getCurrentOtp($secret),
    ])->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
})->with('missing')->with(twoFactorKeys());

it('earns and spends a step-up confirmation without it', function (Closure $break, string $key) {
    $break($key);
    $user = User::factory()->create();
    $access = $user->startSession()->accessToken;

    // `confirm.ttl` unguarded is a token expired at birth; `confirm.header` unguarded is an empty header
    // name, so the confirmation the client presents is never found and the step-up never completes.
    $token = test()->withToken($access)->postJson('/auth/confirm-password', ['password' => 'password'])
        ->assertOk()->json('confirmation_token');

    expect(lifetimeOf($token))->toBe(300);
    $header = (string) (config('lukk.confirm.header') ?? 'X-Lukk-Confirmation');
    test()->withToken($access)->withHeaders([$header => $token])
        ->postJson('/auth/two-factor')->assertSuccessful();
})->with('missing')->with(confirmKeys());

it('registers a passkey without it', function (Closure $break, string $key) {
    app()->bind(WebAuthnCeremony::class, FakeWebAuthnCeremony::class);
    $break($key);
    $user = User::factory()->create();
    $access = $user->startSession()->accessToken;
    $headers = confirmedHeaders($access);

    // A `challenge_ttl` of 0 is the sharp one: the cache FORGETS a key written with a non-positive TTL,
    // so the challenge is gone before the authenticator answers and every registration and login fails.
    $challenge = test()->withToken($access)->withHeaders($headers)
        ->postJson('/auth/passkeys/registration-options')->assertOk()->json('challenge');

    test()->withToken($access)->withHeaders($headers)->postJson('/auth/passkeys', [
        'name' => 'My Key',
        'credential' => ['challenge' => $challenge, 'id' => 'cred-1', 'public_key' => 'PUB', 'sign_count' => 0],
    ])->assertNoContent();

    expect(app(PasskeyRepository::class)->findByCredentialId('cred-1'))->not->toBeNull();
})->with('missing')->with(passkeyKeys());

it('hands out the documented number of recovery codes without it', function (Closure $break, string $key) {
    $break($key);
    $user = User::factory()->create();
    $access = $user->startSession()->accessToken;

    $codes = test()->withToken($access)->withHeaders(confirmedHeaders($access))
        ->postJson('/auth/two-factor')->assertOk()->json('recovery_codes');

    // Unguarded this is zero codes: 2FA enables, the user is shown an empty list, and the only way back
    // into a lost-authenticator account is gone.
    expect($codes)->toHaveCount(8);
})->with('missing')->with(['two_factor.recovery_codes']);

it('names the authenticator\'s issuer after the application without it', function (Closure $break) {
    // Read through the provider's `$twoFactor` slice. Unguarded, a missing issuer is an undefined index on
    // enrolment — or, guarded with the wrong fallback, an authenticator entry labelled with nothing.
    config(['app.name' => 'Lukk Test App']);
    $break('two_factor.issuer');
    app()->forgetInstance(TwoFactorProvider::class);
    $user = User::factory()->create();
    $access = $user->startSession()->accessToken;

    $uri = test()->withToken($access)->withHeaders(confirmedHeaders($access))
        ->postJson('/auth/two-factor')->assertOk()->json('otpauth_uri');

    expect(urldecode((string) $uri))->toContain('issuer=Lukk Test App');
})->with('missing');

it('refuses passkeys with the ceremony\'s own message without it', function (Closure $break, string $key, string $message) {
    // `rp_id` and `origins` have no safe default — an empty RP ID breaks the RP-ID hash check, and empty
    // origins would downgrade to suffix matching — so the ceremony refuses loudly. The provider's `??` is
    // what lets it say WHICH setting is missing rather than dying on an undefined index first.
    config(['lukk.passkeys.rp_id' => 'example.com', 'lukk.passkeys.origins' => ['https://app.example.com']]);
    $break($key);
    app()->forgetInstance(WebAuthnCeremony::class);

    expect(fn () => app(WebAuthnCeremony::class))->toThrow(InvalidArgumentException::class, $message);
})->with('missing')->with([
    ['passkeys.rp_id', 'Passkeys require lukk.passkeys.rp_id'],
    ['passkeys.origins', 'Passkeys require lukk.passkeys.origins'],
]);

it('locks at the documented cap and holds until released, without it', function (Closure $break, string $key, Closure $check) {
    // Read through the provider's `$lockout` slice. 100 is NIST SP 800-63B-4 §3.2.2's ceiling; 0 is
    // "held until released".
    config(['lukk.features.lockout' => true, 'lukk.lockout' => ['max_attempts' => 3, 'release_after' => 60]]);
    $break($key);

    $check(app(LockoutRepository::class));
})->with('missing')->with([
    ['lockout.max_attempts', fn ($repo) => expect($repo->maxAttempts())->toBe(100)],
    ['lockout.release_after', function ($repo) {
        foreach (range(1, 3) as $ignored) {
            $repo->recordFailure('login', 'id:1', 'api');
        }

        expect($repo->locked('login', 'id:1', 'api'))->toBeTrue()
            ->and($repo->availableIn('login', 'id:1', 'api'))->toBeNull();
    }],
]);

it('refuses tokens rather than inventing an identity, when the binding claims are missing', function (Closure $break, string $key) {
    // The deliberate exception: `issuer` and `audience` are NOT defaulted. Config's placeholder
    // (`https://api.example.com`) would be the wrong fallback — an admin guard whose `LUKK_ADMIN_AUDIENCE`
    // is unset would collapse onto the default guard's audience, which IS the isolation boundary between
    // them. So both fail closed, and this pins that they do, on both token kinds: the challenge used to
    // pass because `null === null` and `[] === []` both hold, leaving it bound to nothing at all.
    $user = User::factory()->create();
    $access = $user->startSession()->accessToken;
    $secret = withTwoFactor($user);

    // Broken BEFORE anything is minted, which is the state that matters: a token minted while the key was
    // still there carries it and is refused by the plain comparison anyway. The hole was the token minted
    // AND verified without one — `iss` absent, `aud` empty, `null === null` and `[] === []` both true.
    $break($key);
    app('auth')->forgetGuards();

    expect(verifier()->verify($access))->toBeNull();
    test()->withToken($access)->postJson('/auth/session/claim')->assertUnauthorized();

    $challenge = test()->postJson('/auth/login', ['email' => $user->email, 'password' => 'password'])
        ->assertOk()->json('challenge_token');

    test()->postJson('/auth/two-factor-challenge', [
        'challenge_token' => $challenge,
        'code' => app(Google2FA::class)->getCurrentOtp($secret),
    ])->assertStatus(422);
})->with('missing')->with(['issuer', 'audience']);

it('keeps the refresh cookie Secure and __Host- prefixed without it', function (Closure $break) {
    // Fails OPEN if it flips: a missing key would strip Secure and the `__Host-` prefix, and the refresh
    // token would ride plain http in production.
    config(['lukk.cookie_mode' => true]);
    $break('cookie.secure');

    $response = test()->postJson('/auth/login', ['email' => User::factory()->create()->email, 'password' => 'password'])
        ->assertOk();
    $cookie = collect($response->headers->getCookies())->first();

    expect($cookie?->getName())->toBe('__Host-refresh')
        ->and($cookie?->isSecure())->toBeTrue();
})->with('missing');

/**
 * Every guarded read in `src/` is either exercised above, or named here with a reason.
 *
 * The point of this test is the FAILURE mode: adding a `?? default` without covering it turns this red,
 * so a default cannot quietly ship unexercised again. That is how 25 of 30 of them got here.
 *
 * @return list<string>
 */
function guardedConfigKeys(): array
{
    $keys = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(__DIR__.'/../../src')) as $file) {
        if ($file->getExtension() !== 'php') {
            continue;
        }

        $source = (string) file_get_contents($file->getPathname());

        preg_match_all(
            "/(?:guardConfig\([^)]*\)|config(?:\(\))?(?:\('lukk\.([a-z_.]+)'\))?)((?:\['[a-z_]+'\])*)\s*\?\?/",
            $source,
            $matches,
            PREG_SET_ORDER,
        );

        foreach ($matches as $match) {
            preg_match_all("/'([a-z_]+)'/", $match[2], $brackets);
            $path = $match[1] !== '' ? $match[1] : implode('.', $brackets[1]);

            if ($path !== '') {
                $keys[$path] = true;
            }
        }

        foreach (slicedConfigReads($source) as $path) {
            $keys[$path] = true;
        }
    }

    return array_keys($keys);
}

/**
 * Guarded reads through a variable holding a SLICE of the config — `$twoFactor = (array) ($this->config()
 * ['two_factor'] ?? [])`, then `$twoFactor['issuer'] ?? …` — mapped back to the full path they read.
 *
 * The scanner above sees only reads chained straight off `config()`/`guardConfig()`, so a default on a
 * sliced read could be deleted, or a new one shipped, with this file green. Each read resolves through the
 * NEAREST assignment of its variable above it in the same file; a slice taken with a dynamic key
 * (`['rate_limits'][$key]`) names no fixed path, so reads through it are left alone. A whole-config
 * variable (`$config = Lukk::guardConfig()`) is already covered by the pattern above.
 *
 * @return list<string>
 */
function slicedConfigReads(string $source): array
{
    preg_match_all(
        "/\\$(\w+)\s*=\s*(?:\(\w+\)\s*)?\(?\s*(?:\\\$this->config\(\)|(?:Lukk|self)::guardConfig\([^)]*\)|config\(\))((?:\[[^\]]+\])+)/",
        $source,
        $assignments,
        PREG_SET_ORDER | PREG_OFFSET_CAPTURE,
    );

    preg_match_all("/\\$(\w+)((?:\['[a-z_]+'\])+)\s*\?\?/", $source, $reads, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);

    $paths = [];

    foreach ($reads as $read) {
        [$variable, $offset] = $read[1];
        $slice = null;

        foreach ($assignments as $assignment) {
            if ($assignment[1][0] === $variable && $assignment[0][1] < $offset) {
                $slice = preg_match("/^(?:\['[a-z_]+'\])+$/", $assignment[2][0]) === 1 ? $assignment[2][0] : null;
            }
        }

        if ($slice !== null) {
            preg_match_all("/'([a-z_]+)'/", $slice.$read[2][0], $segments);
            $paths[] = implode('.', $segments[1]);
        }
    }

    return $paths;
}

it('leaves no guarded config read unexercised', function () {
    // A slice read (`['passkeys'] ?? []`) counts as covered by any leaf under it, and a leaf read through
    // an already-sliced variable (`$twoFactor['window']`) by the full path it belongs to.
    $covered = [
        ...coreKeys(), ...twoFactorKeys(), ...confirmKeys(), ...passkeyKeys(),
        'two_factor.recovery_codes', 'issuer', 'audience', 'cookie.secure',
        'two_factor.issuer', 'passkeys.rp_id', 'passkeys.origins', 'lockout.max_attempts', 'lockout.release_after',
    ];

    $exempt = [
        // No default is possible: `firebase/php-jwt` ^7 throws on a short or empty HMAC key, which is the
        // documented behaviour — fail loud rather than sign weakly.
        'secret' => 'no default possible; the JWT library throws',
        // Read only on RS256/ES256, where `KeyRing` fails loud by design if the active kid is unusable.
        'keys.active' => 'asymmetric only; KeyRing fails loud',
        'keys.private' => 'asymmetric only; KeyRing fails loud',
        'keys.public' => 'asymmetric only; KeyRing fails loud',
        'keys.passphrase' => 'asymmetric only; optional by nature',
        // Laravel's own guard/provider config arrays, not the `lukk` block.
        'driver' => "Laravel's auth guard config, not lukk's",
        'provider' => "Laravel's auth guard config, not lukk's",
        // The WebAuthn ceremony's constructor array, which the provider fills from `passkeys.challenge_ttl`
        // (itself defaulted) — not a `lukk` key.
        'timeout' => "the ceremony's own array, derived from a defaulted key",
        // Feature flags: absent disables an OPTIONAL feature, which is degradation working as intended.
        // The two that default to true — and so would silently unmount a documented route — are covered
        // by their own feature suites (AccountDeletionTest, ChangePasswordTest).
        'features.account_deletion' => 'defaults true; route mount pinned by AccountDeletionTest',
        'features.change_password' => 'defaults true; route mount pinned by ChangePasswordTest',
        'features.email_verification' => 'defaults false; absent disables an optional feature',
        'features.lockout' => 'defaults false; absent disables an optional feature',
        'confirm.mfa_max_age' => 'defaults to a day; PasswordStepUpLevelTest',
        'features.passkeys' => 'defaults false; absent skips the passkey half of the password step-up check (PasswordStepUpLevelTest)',
        'features.abilities' => 'defaults false; absent disables an optional feature',
        'features.logout_all' => 'defaults true; route mount pinned by LogoutAllDisabledTest',
        // Fails CLOSED if it flips: the gate stays on for a pinned token.
        'features.gate_auth_routes' => 'defaults true; pinned by AbilitiesTest (cached config predates the flag)',
        // Opt-in transport: an install that never set it was never in cookie mode.
        'cookie_mode' => 'defaults false; absent keeps the body transport the install already used',
        'features.password_reset' => 'defaults false; absent disables an optional feature',
        // Optional-feature settings, exercised by those features' own suites.
        'lockout' => 'optional feature; LockoutTest',
        'email_verification.expire' => 'optional feature; EmailVerificationTest',
        'email_verification.block_unverified_login' => 'optional feature; EmailVerificationTest',
        'email_verification.frontend_url' => 'optional feature; absent is covered by the cast as well; see ResponseTest',
        'password_reset.broker' => 'optional feature; PasswordResetTest',
        'password_reset.frontend_url' => 'optional feature; PasswordResetTest',
        'password_reset.revoke_sessions' => 'optional feature; PasswordResetTest',
        'password_reset.revoke_passkeys' => 'defaults false; PasswordResetTest',
        'password_reset.timebox_micros' => 'optional feature; PasswordResetTest (falls back to one second)',
        'registration.login' => 'optional feature; RegistrationTest',
        // Read while the routes register, before any test body can strip it.
        'path' => 'read at boot; pinned pre-boot by Isolated/DegradedIdentityTest',
    ];

    $unexercised = array_values(array_filter(guardedConfigKeys(), function (string $key) use ($covered, $exempt) {
        if (isset($exempt[$key])) {
            return false;
        }

        foreach ($covered as $one) {
            if ($key === $one || str_ends_with($one, ".$key") || str_starts_with($one, "$key.")) {
                return false;
            }
        }

        return true;
    }));

    expect($unexercised)->toBe([]);
});

it('boots with no lukk config block at all, rather than taking the application down', function () {
    // The whole ROOT key missing — install the package into an application that has already run
    // `config:cache`, and `mergeConfigDeep` early-returns, so nothing backfills it. `config()` is
    // declared `array`, so a bare `get('lukk')` returned null into a typed return: a TypeError
    // thrown from `boot()`, which takes the entire application down rather than just the auth
    // routes. `ConfigDegradationTest`'s scanner keys on nested keys and cannot see this case.
    config(['lukk' => null]);

    $provider = new LukkServiceProvider(app());

    expectNoThrow(fn () => $provider->boot());
});
