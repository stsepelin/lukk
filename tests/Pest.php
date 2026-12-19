<?php

declare(strict_types=1);

use Illuminate\Auth\Passwords\PasswordBroker;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Mail\Mailable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Routing\Route;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Validator;
use Illuminate\Testing\PendingCommand;
use Lukk\Actions\RevokeAllSessions;
use Lukk\Actions\RevokeSession;
use Lukk\Actions\RotateRefreshToken;
use Lukk\Actions\StartSession;
use Lukk\Contracts\HasTokenAbilities;
use Lukk\Contracts\TokenIssuer;
use Lukk\Contracts\TokenVerifier;
use Lukk\Support\TokenContext;
use Lukk\Tests\TestCase;

uses(TestCase::class)->in('Unit', 'Feature');

function resetBroker(string $name): PasswordBroker
{
    $broker = Password::broker($name);
    assert($broker instanceof PasswordBroker);

    return $broker;
}

function mailActionUrl(Mailable|MailMessage $message): string
{
    assert($message instanceof MailMessage);
    assert(is_string($message->actionUrl));

    return $message->actionUrl;
}

function start(): StartSession
{
    return app(StartSession::class);
}
function rotate(): RotateRefreshToken
{
    return app(RotateRefreshToken::class);
}
function revokeSession(): RevokeSession
{
    return app(RevokeSession::class);
}
function revokeAll(): RevokeAllSessions
{
    return app(RevokeAllSessions::class);
}
function verifier(): TokenVerifier
{
    return app(TokenVerifier::class);
}
/**
 * Assert a lookup found something, and hand back the non-null value.
 *
 * The repository contracts return `?Record` because "not found" is a real answer. A test that
 * believes the row exists should say so — otherwise a regression reports "property on null" from
 * three frames away instead of naming the row that vanished.
 *
 * @template T
 *
 * @param  T|null  $value
 * @return T
 */
function notNull(mixed $value): mixed
{
    expect($value)->not->toBeNull();
    assert($value !== null);

    return $value;
}

/**
 * The claims of a token the test asserts is VALID.
 *
 * `verify()` is nullable — a rejected token is null — so reading a claim straight off it both hides
 * the failure mode from the analyser and, when a test regresses, reports "property on null" instead
 * of the thing that actually broke. Use `verifier()->verify()` directly when the point of the test
 * IS that verification fails.
 *
 * @return stdClass&object{sub: mixed, jti: mixed, exp: mixed, fid?: mixed, scope?: mixed, pin?: mixed, iss?: mixed, aud?: mixed}
 */
function claims(string $token): object
{
    $claims = verifier()->verify($token);

    expect($claims)->not->toBeNull();
    assert($claims !== null);

    return $claims;
}

/**
 * The authenticated user inside a test route closure, narrowed.
 *
 * `request()->user()` is nullable, but these closures only ever mount behind `auth:{guard}` — the
 * same reason `ResolvesAuthenticatedUser` exists on the controller side.
 *
 * @return Authenticatable&HasTokenAbilities
 */
function actor()
{
    $user = request()->user();

    assert($user instanceof HasTokenAbilities);

    return $user;
}

/**
 * Run a console command and get something assertable.
 *
 * `$this->artisan()` is typed `PendingCommand|int` — it degrades to an exit code when the console
 * kernel is already running one. Every call here chains `assertSuccessful()`/`expectsOutput…`,
 * which exist only on `PendingCommand`, so assert the shape once instead of at each site.
 *
 * @param  array<string, mixed>  $parameters
 */
function command(string $cmd, array $parameters = []): PendingCommand
{
    $pending = test()->artisan($cmd, $parameters);

    expect($pending)->toBeInstanceOf(PendingCommand::class);
    assert($pending instanceof PendingCommand);

    return $pending;
}

function issuer(): TokenIssuer
{
    return app(TokenIssuer::class);
}

/**
 * Earn a step-up confirmation header for the given access token.
 *
 * @return array<string, string>
 */
function confirmedHeaders(string $access): array
{
    $token = test()->withToken($access)
        ->postJson('/auth/confirm-password', ['password' => 'password'])
        ->json('confirmation_token');

    return ['X-Lukk-Confirmation' => $token];
}

/** @return array{private:string, public:string} a fresh RSA-2048 keypair (PEM). */
function rsaKeypair(?string $passphrase = null): array
{
    $res = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    assert($res !== false);
    openssl_pkey_export($res, $private, $passphrase);
    $details = openssl_pkey_get_details($res);
    assert($details !== false);

    return ['private' => (string) $private, 'public' => (string) $details['key']];
}

/** @return array{private:string, public:string} a fresh EC P-256 keypair (PEM). */
function ecKeypair(): array
{
    $res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    assert($res !== false);
    openssl_pkey_export($res, $private);
    $details = openssl_pkey_get_details($res);
    assert($details !== false);

    return ['private' => (string) $private, 'public' => (string) $details['key']];
}

/** A mint-time context for the issuer — subject + family, on the current guard. */
function ctx(int|string $userId, string $familyId = 'fam'): TokenContext
{
    return new TokenContext(Lukk\Lukk::currentGuard(), $userId, $familyId);
}

/**
 * Run `$callback`; anything it throws fails the test.
 *
 * Pest 4's negated `toThrow` cannot say this. It tests the argument with `class_exists()`, which is
 * false for an interface, so `Throwable::class` is read as an expected MESSAGE:
 * `->not->toThrow(Throwable::class)` stayed green over a RuntimeException (and the positive form
 * fails over one). With no argument it fails even when nothing is thrown. A concrete class works,
 * but misses the other half of Throwable (`Exception` lets a TypeError through). So call it, and
 * count the call as the assertion.
 */
function expectNoThrow(Closure $callback): void
{
    $callback();
    test()->addToAssertionCount(1);
}

/**
 * The rules that failed for `$field` when `$data` is validated against `$rules`, keyed by rule name
 * (`Required`, `Max`, or a rule object's class).
 *
 * Asserting on the failed RULE rather than on a 422 pins each rule on its own: most bad inputs trip
 * two rules, so dropping either one still answers 422.
 *
 * @param  array<string, mixed>  $rules
 * @param  array<string, mixed>  $data
 * @return array<string, mixed>
 */
function failedRulesFor(array $rules, array $data, string $field): array
{
    $validator = Validator::make($data, $rules);
    $validator->fails();

    return $validator->failed()[$field] ?? [];
}

/**
 * An access token for a session established with two factors (`amr` carries `mfa`), as a password-plus-TOTP
 * sign-in produces. `startSession()` stamps no `amr`, which reads as single-factor: a password step-up on
 * an account with a second factor is refused there.
 */
function mfaSession(Authenticatable $user): string
{
    return start()($user->getAuthIdentifier(), ['amr' => ['pwd', 'otp', 'mfa']])->accessToken;
}

/**
 * The routes lukk mounted: those served by one of its own controllers.
 *
 * Not every route in the application — the framework adds its own (Laravel 12 mounts `storage/{path}`
 * for the local disk), and a test about what lukk registers must not start failing when it does.
 *
 * @return Collection<int, Route>
 */
function lukkRoutes(): Collection
{
    return collect(app('router')->getRoutes()->getRoutes())
        ->filter(fn (Route $route) => str_starts_with(ltrim($route->getActionName(), '\\'), 'Lukk\\'))
        ->values();
}
