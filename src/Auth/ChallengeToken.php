<?php

declare(strict_types=1);

namespace Lukk\Auth;

use Firebase\JWT\JWT;
use Illuminate\Support\Str;
use Lukk\Actions\StartSession;
use Lukk\Contracts\Denylist;
use Lukk\Lukk;
use Lukk\Support\CacheStoreGuard;
use Lukk\Tokens\Jwt\KeyRing;
use Throwable;

/**
 * Pending-auth primitive shared by the second-factor flows (2FA, passkeys): a
 * short-lived signed JWT returned after the first factor, exchanged at a second
 * endpoint for the real token pair. Header `typ={kind}+challenge`; single-use is
 * enforced via the Denylist (by jti) — a stateless API does not get it for free
 * the way a session does on regenerate.
 */
class ChallengeToken
{
    private readonly KeyRing $keys;

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct(
        private readonly array $config,
        private readonly Denylist $denylist,
    ) {
        // Sign/verify through the same KeyRing as the access tokens, so challenges stay alg-pinned
        // and keep working under an asymmetric (RS256/ES256) deployment where `secret` is null.
        $this->keys = new KeyRing($config);
    }

    /**
     * @param  list<string>|null  $firstFactor  How the FIRST factor was proved — `['pwd']`, `['pop','user']`.
     */
    public function issue(string $kind, int|string $userId, int $ttl, ?string $familyId = null, ?string $passwordFingerprint = null, ?array $firstFactor = null): string
    {
        $now = now()->getTimestamp();

        $payload = [
            'iss' => $this->config['issuer'] ?? null,
            'aud' => $this->config['audience'] ?? [],
            'sub' => (string) $userId,
            // Neither mutant below is observable: `JWT::encode()` JSON-encodes the payload and a
            // `UuidInterface` serializes to the same string, and firebase/php-jwt falls back to `iat`
            // for the not-before check when `nbf` is absent — and `iat` is this same `$now`.
            'jti' => (string) Str::uuid(), // @pest-mutate-ignore: RemoveStringCast
            'iat' => $now,
            'nbf' => $now, // @pest-mutate-ignore: RemoveArrayItem
            'exp' => $now + $ttl,
            // The GUARD that minted it. Isolation otherwise rested entirely on the consumer giving
            // each guard a distinct issuer/audience/secret — and under the minimal multi-guard shape
            // (only `provider` and `path` differ) a challenge asserting "admins.1 cleared the first
            // factor" was redeemable as "users.1 cleared the first factor". Not a second-factor
            // bypass, since the attacker still needs that account's second factor, but a FIRST-factor
            // one: a session on a guard whose password was never presented.
            'gid' => Lukk::currentGuard(),
        ];

        // The SESSION that earned this, when there is one. A step-up says "the person at this
        // keyboard re-proved themselves just now" — binding it to the subject alone made it bearer
        // authority for every token that subject holds, so a machine token could present a
        // confirmation the human's browser earned and act with it. `fid` is stable across rotation,
        // so a refresh mid-window does not invalidate it.
        if ($familyId !== null && $familyId !== '') {
            $payload['fid'] = $familyId;
        }

        // How the FIRST factor was proved, so redemption can say so truthfully. Without it the 2FA
        // controller hardcoded `['pwd','otp']` for every redemption — including a passkey login
        // routed here, which asserted a password on an account that may not have one at all.
        $encodedFirstFactor = StartSession::encodeAmr($firstFactor);

        if ($encodedFirstFactor !== null) {
            $payload['amr'] = $firstFactor;
        }

        // The PASSWORD the first factor was checked against (see `PasswordFingerprint`), for a challenge
        // that stands in for a password sign-in. Redeeming it after that password was changed or reset
        // would start a session on a credential the account no longer has.
        if ($passwordFingerprint !== null) {
            $payload['pwf'] = $passwordFingerprint;
        }

        $signing = $this->keys->signingKey();

        return $this->keys->codec()::encode($payload, $signing['key'], (string) ($this->config['algorithm'] ?? 'HS256'), keyId: $signing['kid'], head: ['typ' => $kind.'+challenge']);
    }

    /**
     * Verify WITHOUT consuming — the subject (user id) or null. Lets a wrong
     * second-factor attempt leave the challenge usable for a retry.
     */
    public function verify(string $kind, #[\SensitiveParameter] string $token): ?string
    {
        $claims = $this->decode($kind, $token);

        // `decode()` admits only a string `sub`, so the cast is the declared type, not a conversion.
        return $claims === null ? null : (string) $claims->sub; // @pest-mutate-ignore: RemoveStringCast
    }

    /**
     * The session a challenge was bound to, or null when it carries no binding.
     *
     * Null is the co-issuer shape — a token minted without an `fid` cannot bind one. Callers must
     * decide what that means; `Http\Middleware\RequireConfirmation` compares it STRICTLY against the
     * presenting token's own family, so `null === null` passes (the co-issuer topology keeps working)
     * while an unbound challenge is refused to a bearer that does have a family.
     */
    public function familyOf(string $kind, #[\SensitiveParameter] string $token): ?string
    {
        $claims = $this->decode($kind, $token);

        // `decode()` admits only a string `fid`, so the cast is the declared type, not a conversion.
        return $claims === null ? null : (isset($claims->fid) ? (string) $claims->fid : null); // @pest-mutate-ignore: RemoveStringCast
    }

    /**
     * The password fingerprint a challenge was minted with, or null when it carries none (a co-issuer's,
     * or one from before the claim existed) — which `ConfirmPasswordUnchanged` refuses.
     */
    /**
     * How the first factor was proved, per the challenge itself. Null when it does not say — an
     * older challenge, or a co-issuer's — and the caller then assumes the password path.
     *
     * @return list<string>|null
     */
    public function firstFactorOf(string $kind, #[\SensitiveParameter] string $token): ?array
    {
        $claims = $this->decode($kind, $token);

        if ($claims === null || ! isset($claims->amr)) {
            return null;
        }

        // Re-validated, never trusted: the claim rides a token this process signed, but `decode()`
        // does not type-check it and a co-issuer sharing the secret can mint any shape. `encodeAmr`
        // refuses anything but a non-empty list of short strings — never cast it to an array first,
        // which would promote a bare string to `["pwd"]`.

        return StartSession::decodeAmr(StartSession::encodeAmr($claims->amr));
    }

    public function passwordFingerprintOf(string $kind, #[\SensitiveParameter] string $token): ?string
    {
        $claims = $this->decode($kind, $token);

        // `decode()` admits only a string `pwf`, so the cast is the declared type, not a conversion.
        return $claims === null ? null : (isset($claims->pwf) ? (string) $claims->pwf : null); // @pest-mutate-ignore: RemoveStringCast
    }

    /**
     * Verify and consume (single-use). Returns the subject or null on any failure
     * — bad signature, wrong kind, wrong iss/aud, expired, or already spent.
     */
    public function consume(string $kind, #[\SensitiveParameter] string $token): ?string
    {
        $claims = $this->decode($kind, $token);

        if ($claims === null) {
            return null;
        }

        // Cover the leeway window too: the token still decodes for `leeway`
        // seconds past exp, so the single-use marker must outlive that.
        //
        // `decode()` admits only a string `jti` and `sub` and an int `exp`, so the casts on them are the
        // declared types, not conversions. Pest ignores per line and per mutator name, so the `(int)`
        // annotation also covers the cast on `leeway` — that one is real (an uncast env string "2.5"
        // makes the TTL a float and `revokeJti(int)` a TypeError) and is pinned in `ChallengeTokenTest`.
        $ttl = max(1, (int) $claims->exp - now()->getTimestamp() + Lukk::leeway($this->config)); // @pest-mutate-ignore: RemoveIntegerCast

        // An atomic claim, not the denylist read `decode()` made: two concurrent redemptions could both
        // read "unspent" there and both succeed. `add()` writes only when the key is absent, so exactly
        // one caller gets the subject back — the primitive the passkey challenge and TOTP replay marker use.
        $store = cache()->store($this->config['denylist_store'] ?? null);
        CacheStoreGuard::assertCanHoldRevocations($store, atomic: true);
        if (! $store->add('lukk:challenge-spent:'.$claims->jti, true, $ttl)) {
            return null;
        }

        $this->denylist->revokeJti(
            (string) $claims->jti, // @pest-mutate-ignore: RemoveStringCast
            $ttl,
        );

        return (string) $claims->sub; // @pest-mutate-ignore: RemoveStringCast
    }

    /** @return (\stdClass&object{sub: mixed, jti: mixed, exp: mixed, fid?: mixed, pwf?: mixed, gid?: mixed, iss?: mixed, aud?: mixed})|null */
    private function decode(string $kind, #[\SensitiveParameter] string $token): ?object
    {
        JWT::$leeway = Lukk::leeway($this->config);

        try {
            $claims = $this->keys->codec()::decode($token, $this->keys->verificationKeys());

            // Type-check before anything casts them. A non-scalar `sub` or `fid` — reachable from a
            // co-issuer, a topology this class exists to support — turned `(string)` into an
            // uncaught `Error` and a 500, contradicting this method's own "null on any failure"
            // contract. RFC 8725 §3.10: validate claim types before use.
            // Non-EMPTY, for parity with `FirebaseTokenVerifier`, which requires the same of `sub`.
            // `RequireConfirmation` compares the subject against `(string) $request->user()?->…`,
            // and a null user stringifies to `''` — so an empty `sub` would satisfy that gate on any
            // route where no user resolved. Not reachable through lukk's own routes (they all
            // authenticate first) and minting one needs the signing key; parity, not a live hole.
            if (! is_string($claims->sub ?? null) || $claims->sub === '' || (isset($claims->fid) && ! is_string($claims->fid))
                || (isset($claims->pwf) && ! is_string($claims->pwf))) {
                return null;
            }

            // `exp` is not required by firebase/php-jwt, so a co-issuer could mint a challenge that
            // never expires — against "challenge single-use + short TTL". `consume()` also reads it
            // AFTER the second factor has verified, where an uncaught throw 500s the request and
            // leaves the challenge unburned.
            //
            // And no later than the end of year 9999, the bound the access verifier applies: `consume()` turns
            // the remaining life into a cache TTL, and Redis refuses one near PHP_INT_MAX — another 500 after
            // the second factor has verified.
            if (! is_int($claims->exp ?? null) || $claims->exp > 253402300799 || ! is_string($claims->jti ?? null)) {
                return null;
            }
        } catch (Throwable) {
            return null;
        }

        if ($this->headerType($token) !== $kind.'+challenge') {
            return null;
        }

        // RFC 7515 §4.1.11: critical headers we do not understand MUST be rejected. lukk emits none.
        if ($this->headerCrit($token)) {
            return null;
        }

        // Fails CLOSED when there is nothing to bind to, exactly as the access-token verifier does via its
        // audience intersection. With `issuer` and `audience` both lost from a config cached before they
        // existed, `null === null` and `[] === []` both hold and the challenge was bound to NOTHING — and
        // in a multi-guard install sharing a secret, one guard's challenge then redeemed against another.
        // An absent audience is a broken install, not a degraded one: refuse rather than invent identity.
        $issuer = $this->config['issuer'] ?? null;
        $audience = $this->config['audience'] ?? [];

        if ($issuer === null || array_filter((array) $audience) === []) {
            return null;
        }

        if (($claims->iss ?? null) !== $issuer || ($claims->aud ?? null) !== $audience) {
            return null;
        }

        // STRICT, with `null === null` admitting a co-issuer that predates the claim — the same shape
        // as the `fid` binding. A challenge stamped by another guard is refused even when the two
        // share a crypto identity.
        if (($claims->gid ?? null) !== null && $claims->gid !== Lukk::currentGuard()) {
            return null;
        }

        // Already proven a string above, so neither the fallback nor the cast can change the value.
        $jti = (string) ($claims->jti ?? ''); // @pest-mutate-ignore: RemoveStringCast,EmptyStringToNotEmpty

        if ($jti === '' || $this->denylist->has('jti', $jti)) {
            return null;
        }

        /** @var \stdClass&object{sub: mixed, jti: mixed, exp: mixed, fid?: mixed, gid?: mixed, iss?: mixed, aud?: mixed} $claims */
        return $claims;
    }

    private function headerType(#[\SensitiveParameter] string $token): ?string
    {
        // A string or nothing: a co-issuer's `"typ": 7` made this `?string` return a TypeError, and so a 500
        // where every other malformed challenge is simply not one.
        $typ = $this->header($token)->typ ?? null;

        return is_string($typ) ? $typ : null;
    }

    /** Does the token declare critical headers? We understand none, so any is a refusal. */
    private function headerCrit(#[\SensitiveParameter] string $token): bool
    {
        return isset($this->header($token)->crit);
    }

    /** The JOSE header, read from the signature-covered segment. */
    private function header(#[\SensitiveParameter] string $token): object
    {
        $decoded = json_decode(base64_decode(strtr(explode('.', $token)[0], '-_', '+/')) ?: '{}');

        return is_object($decoded) ? $decoded : new \stdClass;
    }
}
