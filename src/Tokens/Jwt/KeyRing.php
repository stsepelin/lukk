<?php

declare(strict_types=1);

namespace Lukk\Tokens\Jwt;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use OpenSSLAsymmetricKey;

/**
 * Resolves signing / verification material from config, hiding the two cases
 * behind one interface:
 *
 *  - **symmetric** (`HS*`) — one shared secret signs and verifies; no `kid`.
 *  - **asymmetric** (`RS*`/`ES*`/`ML-DSA-*`) — a private key signs (stamping the active
 *    `kid`), and a `kid`-addressed set of public keys verifies, so a retired
 *    key can keep verifying its still-live tokens during a rotation overlap.
 *
 * The algorithm is always taken from config and pinned onto every `Key`; it is
 * never read from a token header — the RS256↔HS256 confusion defense.
 */
class KeyRing
{
    /** @var array<string, string>|null Memoized PEM set (immutable config → load the files once). */
    private ?array $publicKeys = null;

    /** @var Key|array<string, Key>|null Memoized verification material (one Key alloc per instance, not per verify). */
    private Key|array|null $verificationKeys = null;

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct(private readonly array $config) {}

    public function isSymmetric(): bool
    {
        return str_starts_with($this->algorithm(), 'HS');
    }

    /** @return class-string<JWT> */
    public function codec(): string
    {
        return MlDsa::tryFrom($this->algorithm()) !== null ? MlDsaJwt::class : JWT::class;
    }

    /**
     * The configured algorithm, defaulted.
     *
     * Read in one place because every other read pins it onto a `Key` or a JWK, and an unset
     * per-guard `'algorithm' => env('LUKK_ADMIN_ALGORITHM')` survives the config merge as an
     * explicit null. Null here is not a degraded HS256 — `isSymmetric()` would answer false and the
     * install would try to sign with a keypair it does not have.
     */
    private function algorithm(): string
    {
        return (string) ($this->config['algorithm'] ?? 'HS256');
    }

    /**
     * The key to sign with, plus the `kid` to stamp (null when symmetric).
     *
     * @return array{key: string|OpenSSLAsymmetricKey, kid: ?string}
     */
    public function signingKey(): array
    {
        if ($this->isSymmetric()) {
            return ['key' => (string) ($this->config['secret'] ?? ''), 'kid' => null];
        }

        // Fail loud: signing with a kid absent from the public set mints tokens nothing can verify.
        $kid = (string) ($this->config['keys']['active'] ?? '');

        if ($kid === '' || ! array_key_exists($kid, $this->publicKeys())) {
            throw new InvalidArgumentException("lukk.keys.active ('{$kid}') must be non-empty and present in lukk.keys.public to sign {$this->algorithm()} tokens.");
        }

        $key = $this->privateKey();
        if ($ml = MlDsa::tryFrom($this->algorithm())) {
            $key = $ml->signingKey($key, $this->publicKeys()[$kid]);
        }

        return ['key' => $key, 'kid' => $kid];
    }

    /**
     * The key(s) to verify with: a single `Key` when symmetric, or a `kid`-keyed
     * map when asymmetric (the rotation set).
     *
     * @return Key|array<string, Key>
     */
    public function verificationKeys(): Key|array
    {
        if ($this->verificationKeys !== null) {
            return $this->verificationKeys;
        }

        if ($this->isSymmetric()) {
            // With no secret, `new Key('')` throws and any other fallback is a key firebase/php-jwt ^7 rejects as too short:
            // both throw, and both verifiers catch every Throwable as "not verified". There is no working default to pin.
            return $this->verificationKeys = new Key((string) ($this->config['secret'] ?? ''), $this->algorithm()); // @pest-mutate-ignore: EmptyStringToNotEmpty
        }

        $keys = [];

        foreach ($this->publicKeys() as $kid => $pem) {
            MlDsa::tryFrom($this->algorithm())?->publicBytes($pem);
            $keys[$kid] = new Key($pem, $this->algorithm());
        }

        return $this->verificationKeys = $keys;
    }

    /**
     * The public keys (PEM), keyed by `kid` — for verification and the JWKS.
     *
     * @return array<string, string>
     */
    public function publicKeys(): array
    {
        if ($this->publicKeys !== null) {
            return $this->publicKeys;
        }

        $keys = [];

        foreach ((array) ($this->config['keys']['public'] ?? []) as $kid => $value) {
            $pem = $this->load($value);

            if ($pem !== '') {
                // The cast is for the declared `array<string, string>`, not for the runtime: PHP
                // normalizes a numeric-string key straight back to the int it came from.
                $keys[(string) $kid] = $pem; // @pest-mutate-ignore: RemoveStringCast
            }
        }

        return $this->publicKeys = $keys;
    }

    /**
     * The public keys as a JWK Set (RFC 7517) for a JWKS endpoint. Built from the
     * key material with openssl — no extra dependency. Empty when symmetric.
     *
     * @return array{keys: array<int, array<string, string>>}
     */
    public function jwks(): array
    {
        // A symmetric algorithm publishes no public keys. Stated here rather than left to fall out of
        // the loop below — `toJwk()` answers non-null only for an `ES*`/`RS*` algorithm, which no
        // `HS*` one can also be, so the fall-through would build the same empty set the long way.
        if ($this->isSymmetric()) {
            return ['keys' => []]; // @pest-mutate-ignore: RemoveEarlyReturn
        }

        $jwks = [];

        foreach ($this->publicKeys() as $kid => $pem) {
            $jwk = $this->toJwk($pem);

            if ($jwk !== null) {
                $jwks[] = ['kid' => (string) $kid, 'use' => 'sig', 'alg' => $this->algorithm()] + $jwk;
            }
        }

        return ['keys' => $jwks];
    }

    /**
     * One public key → its JWK members. The key type follows the configured
     * algorithm (EC for ES*, RSA otherwise); a malformed key yields null.
     *
     * @return array<string, string>|null
     */
    private function toJwk(string $pem): ?array
    {
        if ($ml = MlDsa::tryFrom($this->algorithm())) {
            try {
                return ['kty' => 'AKP', 'pub' => $this->base64Url($ml->publicBytes($pem))];
            } catch (InvalidArgumentException) {
                return null;
            }
        }

        $public = @openssl_pkey_get_public($pem);

        if ($public === false) {
            return null;
        }

        $details = openssl_pkey_get_details($public);

        // `false` on a key openssl cannot introspect. Not strictly load-bearing — `$type` below is
        // read with `?? null` and `false['type']` is null without a warning, so the old code already
        // reached the `null` return — but stating it up front beats relying on that coincidence.
        // @codeCoverageIgnoreStart
        if ($details === false) {
            return null;
        }
        // @codeCoverageIgnoreEnd

        // Branch on the KEY's type, not on the configured algorithm. Trusting the algorithm meant a
        // mismatched keypair (an RSA PEM under ES256) indexed `$details['ec']` on an RSA key and
        // published a structurally invalid JWK — `{"kty":"EC","crv":"","x":"","y":""}` — instead of
        // failing. Signing is already broken at that point; the JWKS should say so, not paper over
        // it. `null` is this method's existing "malformed key" contract.
        $type = $details['type'] ?? null;

        if ($type === OPENSSL_KEYTYPE_EC && str_starts_with($this->algorithm(), 'ES')) {
            // [JWK curve name, field size in bytes]. openssl strips leading zero bytes
            // from x/y, but RFC 7518 §6.2.1.2 requires each coordinate to be the full
            // field length, left-padded — else a ~1/256 short coordinate breaks strict
            // JWKS consumers.
            $curves = ['prime256v1' => ['P-256', 32], 'secp384r1' => ['P-384', 48], 'secp521r1' => ['P-521', 66]];
            /** @var array{curve_name?: string, x?: string, y?: string} $ec */
            $ec = $details['ec'] ?? [];

            // Defaulting these to `''` would publish `{"kty":"EC","crv":"P-256","x":"AAAA…"}` — the
            // all-zero point, which is not on the curve — i.e. exactly the "structurally invalid JWK
            // instead of failing" the comment above rejects. `null` is the contract.
            // @codeCoverageIgnoreStart
            if (! isset($ec['curve_name'], $ec['x'], $ec['y'])) {
                return null;
            }
            // @codeCoverageIgnoreEnd

            // An UNMAPPED curve has no known field length, so there is nothing to pad to — and the
            // padding silently became the identity function, publishing the very short coordinate
            // §6.2.1.2 forbids. `ES256K` reaches here (php-jwt supports it and nothing validates
            // `lukk.algorithm` against an allowlist) on the same 32-byte field, so roughly 1 key in 200
            // would publish a short `x` or `y`. Omit it instead, exactly as a mismatched key type is
            // omitted above: a JWK we cannot state correctly is one we do not publish.
            if (! isset($curves[$ec['curve_name']])) {
                return null;
            }

            [$crv, $size] = $curves[$ec['curve_name']];
            $pad = fn (string $coord): string => str_pad($coord, $size, "\0", STR_PAD_LEFT);

            return [
                'kty' => 'EC',
                'crv' => $crv,
                'x' => $this->base64Url($pad($ec['x'])),
                'y' => $this->base64Url($pad($ec['y'])),
            ];
        }

        if ($type === OPENSSL_KEYTYPE_RSA && str_starts_with($this->algorithm(), 'RS')) {
            /** @var array{n?: string, e?: string} $rsa */
            $rsa = $details['rsa'] ?? [];

            // @codeCoverageIgnoreStart
            if (! isset($rsa['n'], $rsa['e'])) {
                return null;
            }
            // @codeCoverageIgnoreEnd

            return [
                'kty' => 'RSA',
                'n' => $this->base64Url($rsa['n']),
                'e' => $this->base64Url($rsa['e']),
            ];
        }

        return null;
    }

    /** Memoized signing material; see `privateKey()`. */
    private string|OpenSSLAsymmetricKey|null $privateKey = null;

    private function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Memoized, like the verification keys beside it.
     *
     * Signing now happens inside the refresh transaction's row lock, and this ran `is_file()`,
     * `file_get_contents()` and — with a passphrase — `openssl_pkey_get_private()` on EVERY mint. A
     * disk read and an asymmetric key decrypt while holding `SELECT … FOR UPDATE` is exactly what
     * moving the consumer callbacks out of that transaction was meant to prevent. RS256/ES256 only,
     * so it never bit the default HS256 install.
     */
    private function privateKey(): string|OpenSSLAsymmetricKey
    {
        if ($this->privateKey !== null) {
            return $this->privateKey;
        }

        // Any default that is neither a PEM nor an existing path comes back from `load()` as '', so
        // nothing but '' can be written here without changing what this reads.
        // `?? ''` already turns null into ''; for any other value the cast changes neither `!== ''` below nor the
        // message, so it states the type rather than deciding anything.
        $configured = (string) ($this->config['keys']['private'] ?? ''); // @pest-mutate-ignore: EmptyStringToNotEmpty,RemoveStringCast
        $pem = $this->load($configured);

        // `load()` skips an unreadable file so one bad VERIFICATION key cannot take the rest down. The
        // signing key is not one of many: configured and unreadable, say so — otherwise the failure
        // surfaces as OpenSSL "unable to validate key", or as a passphrase error when one is set,
        // pointing the operator at the wrong cause.
        if ($pem === '' && $configured !== '') {
            throw new InvalidArgumentException("Could not read the private key from \"{$configured}\" — check that the file exists and this process can read it.");
        }

        $passphrase = $this->config['keys']['passphrase'] ?? null;

        if ($passphrase !== null && $passphrase !== '') {
            $key = openssl_pkey_get_private($pem, (string) $passphrase);

            // Fail loud rather than hand an undecryptable PEM to the signer.
            if ($key === false) {
                throw new InvalidArgumentException('Could not decrypt the private key — check lukk.keys.passphrase.');
            }

            return $this->privateKey = $key;
        }

        return $this->privateKey = $pem;
    }

    /**
     * Accept either an inline PEM or a path to one (`@/path` or a bare path), so
     * keys can live in env or in a secrets-mounted file.
     */
    private function load(mixed $value): string
    {
        $value = (string) $value;

        // `is_file('')` is false, so the tail of this method answers '' for the empty string anyway —
        // the fast path saves two calls, it does not decide anything.
        if ($value === '') { // @pest-mutate-ignore: EmptyStringToNotEmpty
            return ''; // @pest-mutate-ignore: RemoveEarlyReturn
        }

        if (str_contains($value, '-----BEGIN')) {
            return $value;
        }

        $path = str_starts_with($value, '@') ? substr($value, 1) : $value;

        // `@` completes the skip this method promises. `is_file()` answers true for a file the process
        // cannot OPEN — a secrets mount with the wrong ownership is the realistic case — and the warning
        // `file_get_contents` then raises becomes an `ErrorException` under Laravel's handler: a 500 on
        // every verify, rather than one kid quietly missing from the set. Skipping is the right answer
        // here for VERIFICATION keys — the others must keep working. The private key reads through here
        // too, and `privateKey()` refuses an empty result for a configured value, naming it.
        return is_file($path) ? (string) @file_get_contents($path) : '';
    }
}
