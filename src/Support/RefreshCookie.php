<?php

declare(strict_types=1);

namespace Lukk\Support;

use Lukk\Lukk;
use Symfony\Component\HttpFoundation\Cookie;

/**
 * The refresh-token cookie's name + Secure attribute, resolved together so the set
 * (EmitsTokens), clear (LogoutResponse), and read (TokenController) sites can't drift.
 *
 * Secure defaults on and must stay on in production. When it's off (local dev over
 * plain http, where a browser drops a Secure cookie even on localhost) the `__Host-`/
 * `__Secure-` prefix is stripped from the name — those prefixes require the Secure
 * attribute, so the browser would otherwise reject the cookie outright.
 */
class RefreshCookie
{
    public static function forPair(TokenPair $pair): Cookie
    {
        $expires = self::expiresAt($pair->refreshExpiresAt);

        if ($expires === null) {
            $minutes = self::ttlMinutes();
            // Preserve the session sentinel. Only a duration needs conversion to a timestamp.
            $expires = $minutes === 0 ? $minutes : now()->addMinutes($minutes)->getTimestamp();
        }

        return self::make($pair->refreshToken, $expires);
    }

    public static function forget(): Cookie
    {
        // Zero creates a session cookie. Use an absolute date in the past.
        return self::make('', 1);
    }

    private static function make(#[\SensitiveParameter] string $value, int $expires): Cookie
    {
        // Laravel's CookieJar fills a null domain from session.domain. Symfony
        // validates __Host- at construction, before withDomain(null) can run.
        return new Cookie(
            name: self::name(),
            value: $value,
            expire: $expires,
            path: '/',
            domain: null,
            secure: self::secure(),
            httpOnly: true,
            sameSite: Cookie::SAMESITE_STRICT,
        );
    }

    public static function secure(): bool
    {
        return (bool) (Lukk::guardConfig()['cookie']['secure'] ?? true);
    }

    /**
     * The cookie name for the CURRENT guard.
     *
     * Every guard used to set the same `__Host-refresh` at `Path=/`. Guards are allowed to share a
     * host and differ only by path (`assertGuardsIsolated` permits it), so under `cookie_mode`
     * logging into `admin` overwrote the users cookie and vice versa — each login silently
     * destroying the other session. No privilege crossing (the repository is guard-scoped, so a
     * foreign cookie resolves to `unknown` and 401s), but a browser cannot hold both at once.
     *
     * The default guard keeps the unsuffixed name, so a single-guard app is untouched.
     */
    public static function name(): string
    {
        $cfg = Lukk::guardConfig();
        $name = (string) ($cfg['cookie']['refresh_name'] ?? '__Host-refresh'); // @pest-mutate-ignore: RemoveStringCast
        $guard = Lukk::currentGuard();

        if ($guard !== Lukk::defaultGuard()) {
            $name .= '-'.$guard;
        }

        // `preg_replace` returns null only on a regex error, which this constant pattern cannot raise.
        return self::secure() ? $name : (string) preg_replace('/^__(Host|Secure)-/', '', $name); // @pest-mutate-ignore: RemoveStringCast
    }

    /** The refresh TTL in minutes for the CURRENT guard — a per-guard `refresh_ttl` was ignored. */
    public static function ttlMinutes(): int
    {
        // One second more on the default is still 43,200 whole minutes.
        return (int) ((int) (Lukk::guardConfig()['refresh_ttl'] ?? 2592000) / 60); // @pest-mutate-ignore: IncrementInteger
    }

    /**
     * When the cookie must expire, as a unix timestamp: the session's own absolute expiry, or null when
     * the pair does not know it (then `ttlMinutes()` applies).
     *
     * The family's expiry is fixed at sign-in and every successor inherits it, so re-setting the cookie
     * for the full `refresh_ttl` on each rotation left the browser holding it for up to that long past
     * the point the server stops accepting it. At least a second ahead: an expiry of 0 is a SESSION
     * cookie, which would outlive the session instead, and one in the past deletes the cookie the
     * response is delivering.
     */
    public static function expiresAt(?int $familyExpiresAt): ?int
    {
        return $familyExpiresAt === null ? null : max(now()->getTimestamp() + 1, $familyExpiresAt);
    }
}
