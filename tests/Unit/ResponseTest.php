<?php

declare(strict_types=1);

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Lukk\Http\Responses\EmailVerificationResponse;
use Lukk\Http\Responses\LoginResponse;
use Lukk\Http\Responses\LogoutResponse;
use Lukk\Http\Responses\RefreshResponse;
use Lukk\Lukk;
use Lukk\Support\TokenPair;

function emit(TokenPair $pair): JsonResponse
{
    return (new LoginResponse($pair))->toResponse(Request::create('/auth/login', 'POST'));
}

it('returns both tokens in the JSON body in BFF mode (default)', function () {
    config(['lukk.cookie_mode' => false]);

    $response = emit(new TokenPair('access.jwt', 'opaque-refresh', 900));
    $body = $response->getData(true);

    expect($body)->toMatchArray([
        'access_token' => 'access.jwt',
        'refresh_token' => 'opaque-refresh',
        'token_type' => 'Bearer',
        'expires_in' => 900,
    ]);
    expect($response->headers->getCookies())->toBeEmpty();
});

it('marks token responses as non-cacheable (no-store) in both modes', function () {
    // `Pragma` as well: an HTTP/1.0 cache — or a proxy behaving like one — ignores Cache-Control,
    // and a cached token response hands the next caller someone else's session.
    config(['lukk.cookie_mode' => false]);
    expect(emit(new TokenPair('a', 'b', 900))->headers->get('Cache-Control'))->toContain('no-store');
    expect(emit(new TokenPair('a', 'b', 900))->headers->get('Pragma'))->toBe('no-cache');

    config(['lukk.cookie_mode' => true]);
    expect(emit(new TokenPair('a', 'b', 900))->headers->get('Cache-Control'))->toContain('no-store');
    expect(emit(new TokenPair('a', 'b', 900))->headers->get('Pragma'))->toBe('no-cache');
});

it('puts the refresh token in a __Host- cookie and omits it from the body in cookie mode', function () {
    config(['lukk.cookie_mode' => true]);

    $response = emit(new TokenPair('access.jwt', 'opaque-refresh', 900));
    $body = $response->getData(true);

    expect($body)->not->toHaveKey('refresh_token');
    expect($body['access_token'])->toBe('access.jwt');

    $cookies = $response->headers->getCookies();
    expect($cookies)->toHaveCount(1);

    $cookie = $cookies[0];
    expect($cookie->getName())->toBe('__Host-refresh');
    expect($cookie->getValue())->toBe('opaque-refresh');
    // __Host- prefix requirements: Secure, Path=/, no Domain. Plus HttpOnly.
    expect($cookie->isSecure())->toBeTrue();
    expect($cookie->isHttpOnly())->toBeTrue();
    expect($cookie->getPath())->toBe('/');
    expect($cookie->getDomain())->toBeNull();
});

it('carries no Domain even under SESSION_DOMAIN — a __Host- cookie with one is discarded', function () {
    $this->freezeSecond();
    config(['lukk.cookie_mode' => true, 'session.domain' => '.example.com', 'lukk.refresh_ttl' => 3600]);
    app()->forgetInstance('cookie');

    $set = emit(new TokenPair('access.jwt', 'opaque-refresh', 900))->headers->getCookies()[0];
    $expires = now()->getTimestamp() + 1800;
    $rotated = (new RefreshResponse(new TokenPair('access.jwt', 'next-refresh', 900, $expires)))
        ->toResponse(request())->headers->getCookies()[0];
    $clear = app(LogoutResponse::class)->toResponse(request())->headers->getCookies()[0];

    foreach ([$set, $rotated, $clear] as $cookie) {
        expect($cookie->getName())->toBe('__Host-refresh')
            ->and($cookie->getDomain())->toBeNull()
            ->and((string) $cookie)->not->toContain('domain=')
            ->and($cookie->getPath())->toBe('/')
            ->and($cookie->isSecure())->toBeTrue()
            ->and($cookie->isHttpOnly())->toBeTrue()
            ->and($cookie->getSameSite())->toBe('strict');
    }

    expect($set->getExpiresTime())->toBe(now()->getTimestamp() + 3600)
        ->and($rotated->getValue())->toBe('next-refresh')
        ->and($rotated->getExpiresTime())->toBe($expires)
        // Symfony treats expiry zero as a session cookie. Use the first positive Unix second.
        ->and($clear->getExpiresTime())->toBe(1)
        ->and($clear->isCleared())->toBeTrue()
        ->and(cookie()->make('unrelated', 'value')->getDomain())->toBe('.example.com');
});

it('keeps a zero-minute fallback as a session cookie', function () {
    config(['lukk.cookie_mode' => true, 'lukk.refresh_ttl' => 59]);

    expect(emit(new TokenPair('access.jwt', 'opaque-refresh', 900))->headers->getCookies()[0]->getExpiresTime())->toBe(0);
});

it('drops Secure and the __Host- prefix when lukk.cookie.secure is off (dev over http)', function () {
    config(['lukk.cookie_mode' => true, 'lukk.cookie.secure' => false]);

    $cookie = emit(new TokenPair('access.jwt', 'opaque-refresh', 900))->headers->getCookies()[0];

    // __Host- REQUIRES Secure, so the prefix is stripped when Secure is off — else the browser rejects it.
    expect($cookie->getName())->toBe('refresh');
    expect($cookie->isSecure())->toBeFalse();
    expect($cookie->isHttpOnly())->toBeTrue();
    expect($cookie->getPath())->toBe('/');
});

it('clears the refresh cookie on logout in cookie mode', function () {
    config(['lukk.cookie_mode' => true]);

    $response = (new LogoutResponse)->toResponse(Request::create('/auth/logout', 'POST'));

    expect($response->getStatusCode())->toBe(204);
    $cookies = $response->headers->getCookies();
    expect($cookies)->toHaveCount(1);
    expect($cookies[0]->getName())->toBe('__Host-refresh');
    // A forget cookie carries no value and an expiry in the past.
    expect((string) $cookies[0]->getValue())->toBe('');
    expect($cookies[0]->getExpiresTime())->toBeLessThan(time());
    // Same attributes as the cookie it removes, HttpOnly included.
    expect($cookies[0]->isHttpOnly())->toBeTrue();
});

it('emits no cookie on logout when cookie_mode is unset — body mode is the default', function () {
    $lukk = (array) config('lukk');
    unset($lukk['cookie_mode']);
    config()->set('lukk', $lukk);

    expect((new LogoutResponse)->toResponse(Request::create('/auth/logout', 'POST'))->headers->getCookies())->toBeEmpty();
});

it('emits no cookie on logout in BFF mode', function () {
    config(['lukk.cookie_mode' => false]);

    $response = (new LogoutResponse)->toResponse(Request::create('/auth/logout', 'POST'));

    expect($response->getStatusCode())->toBe(204);
    expect($response->headers->getCookies())->toBeEmpty();
});

it('clears the refresh cookie on logout per the guard\'s own cookie_mode', function () {
    // `EmitsTokens` reads `cookie_mode` through the guard config; logout read the global key. A guard
    // that opted INTO cookie mode set a cookie at login that logout then never cleared, and a guard
    // that opted OUT was sent a stray clear for a cookie it never had.
    config(['lukk.cookie_mode' => false, 'lukk.guards.admin' => ['cookie_mode' => true]]);

    $admin = Lukk::onGuard('admin', fn () => (new LogoutResponse)->toResponse(Request::create('/admin/auth/logout', 'POST')));
    $users = (new LogoutResponse)->toResponse(Request::create('/auth/logout', 'POST'));

    expect($admin->headers->getCookies())->toHaveCount(1)
        ->and($admin->headers->getCookies()[0]->getName())->toBe('__Host-refresh-admin')
        ->and($admin->headers->getCookies()[0]->getExpiresTime())->toBeLessThan(time())
        ->and($users->headers->getCookies())->toBeEmpty();

    config(['lukk.cookie_mode' => true, 'lukk.guards.admin' => ['cookie_mode' => false]]);

    expect(Lukk::onGuard('admin', fn () => (new LogoutResponse)->toResponse(Request::create('/admin/auth/logout', 'POST')))
        ->headers->getCookies())->toBeEmpty();
});

it('answers a sign-in in the body when cookie_mode is unset — body mode is the default', function () {
    $lukk = (array) config('lukk');
    unset($lukk['cookie_mode']);
    config()->set('lukk', $lukk);

    $response = emit(new TokenPair('access.jwt', 'opaque-refresh', 900));

    expect($response->headers->getCookies())->toBeEmpty()
        ->and($response->getData(true)['refresh_token'] ?? null)->toBe('opaque-refresh');
});

it('answers a verified browser with 204 when no frontend URL is configured at all', function () {
    $lukk = (array) config('lukk');
    unset($lukk['email_verification']['frontend_url']);
    config()->set('lukk', $lukk);

    $response = (new EmailVerificationResponse)->toResponse(Request::create('/auth/email/verify/1/h'));

    expect($response->getStatusCode())->toBe(204);
});

it('answers a verified browser with 204 when the frontend URL is set to false', function () {
    // `LUKK_VERIFY_URL=false` in .env reaches config as the boolean false.
    config(['lukk.email_verification.frontend_url' => false]);

    expect((new EmailVerificationResponse)->toResponse(Request::create('/auth/email/verify/1/h'))->getStatusCode())->toBe(204);
});
