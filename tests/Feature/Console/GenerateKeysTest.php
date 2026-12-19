<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Artisan;
use Lukk\Auth\ChallengeToken;
use Lukk\Contracts\Denylist;
use Lukk\Tokens\Jwt\FirebaseTokenIssuer;
use Lukk\Tokens\Jwt\FirebaseTokenVerifier;
use Lukk\Tokens\Jwt\KeyRing;
use Lukk\Tokens\Jwt\MlDsa;

/**
 * Run `lukk:keygen` and split what it printed into the parts an operator copies out.
 *
 * @param  array<string, int|string>  $options
 * @return array{lines: list<string>, privatePem: string, publicPem: string, private: OpenSSLAsymmetricKey, public: OpenSSLAsymmetricKey, kid: string}
 */
function keygen(array $options = []): array
{
    expect(Artisan::call('lukk:keygen', $options))->toBe(0);

    $output = Artisan::output();

    preg_match('/-----BEGIN PRIVATE KEY-----.+?-----END PRIVATE KEY-----/s', $output, $private);
    preg_match('/-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----/s', $output, $public);
    preg_match('/^LUKK_ACTIVE_KID=(.*)$/m', $output, $kid);

    assert(isset($private[0], $public[0], $kid[1]));
    $privateKey = openssl_pkey_get_private($private[0]);
    $publicKey = openssl_pkey_get_public($public[0]);
    assert($privateKey !== false && $publicKey !== false);

    return [
        'privatePem' => $private[0],
        'publicPem' => $public[0],
        'lines' => explode("\n", $output),
        'private' => $privateKey,
        'public' => $publicKey,
        'kid' => $kid[1],
    ];
}

/** Whether the two halves are one keypair: sign with the private key, verify with the public one. */
function isOnePair(OpenSSLAsymmetricKey $private, OpenSSLAsymmetricKey $public, int $digest = OPENSSL_ALGO_SHA256): bool
{
    openssl_sign('payload', $signature, $private, $digest);

    return openssl_verify('payload', $signature, $public, $digest) === 1;
}

it('generates an RSA-3072 keypair for RS256 by default', function () {
    $keys = keygen();
    $details = openssl_pkey_get_details($keys['public']);

    assert($details !== false);
    expect($details['type'])->toBe(OPENSSL_KEYTYPE_RSA)
        ->and($details['bits'])->toBe(3072)
        ->and(isOnePair($keys['private'], $keys['public']))->toBeTrue()
        ->and($keys['lines'])->toContain('LUKK_ALGORITHM=RS256');
});

it('generates matching EC keys for ES256 and ES384 regardless of option case', function () {
    foreach (['ES256' => ['prime256v1', OPENSSL_ALGO_SHA256], 'ES384' => ['secp384r1', OPENSSL_ALGO_SHA384]] as $algorithm => [$curve, $digest]) {
        $keys = keygen(['--algorithm' => strtolower($algorithm)]);
        $details = openssl_pkey_get_details($keys['public']);

        assert($details !== false);
        expect($details['type'])->toBe(OPENSSL_KEYTYPE_EC)
            ->and($details['ec']['curve_name'])->toBe($curve)
            ->and(isOnePair($keys['private'], $keys['public'], $digest))->toBeTrue()
            ->and($keys['lines'])->toContain("LUKK_ALGORITHM={$algorithm}");
    }
});

it('labels the key with a random id unless one is chosen', function () {
    $first = keygen()['kid'];

    expect($first)->toMatch('/^k[0-9a-f]{8}$/')
        ->and(keygen()['kid'])->not->toBe($first)
        ->and(keygen(['--kid' => 'my-kid'])['kid'])->toBe('my-kid');
});

it('prints the keys, then exactly the env to set', function () {
    // Compared whole, with only the key material masked: the blank lines framing each PEM are what
    // let an operator copy one out cleanly, and every line after them is copied verbatim into .env.
    Artisan::call('lukk:keygen', ['--kid' => 'my-kid']);
    $output = preg_replace('/-----BEGIN (\w+) KEY-----.+?-----END \1 KEY-----/s', '<$1>', Artisan::output());

    expect($output)->toBe(implode("\n", [
        '',
        '   INFO  Generated an RS256 keypair (kid: my-kid).  ',
        '',
        '',
        '<PRIVATE>',
        '',
        '<PUBLIC>',
        '',
        '',
        'Store the keys, then set in your .env:',
        'LUKK_ALGORITHM=RS256',
        'LUKK_ACTIVE_KID=my-kid',
        'LUKK_PRIVATE_KEY=@/path/to/private.pem   # or paste the PEM inline',
        'LUKK_PUBLIC_KEY=@/path/to/public.pem',
        '',
    ]));
});

it('rejects an unsupported algorithm', function () {
    command('lukk:keygen', ['--algorithm' => 'hs256'])
        ->expectsOutputToContain('Unsupported algorithm [HS256]. Use RS256, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87.')
        ->assertFailed();
});

it('reads a numeric kid', function () {
    expect(keygen(['--kid' => 123])['kid'])->toBe('123');
});

it('signs access and challenge tokens with the selected ML-DSA parameter set and publishes only the public key', function () {
    expect(MlDsa::supported(80500, 0x30500000))->toBeTrue()
        ->and(MlDsa::supported(80499, 0x30500000))->toBeFalse()
        ->and(MlDsa::supported(80500, 0x304FFFFF))->toBeFalse();
    if (PHP_VERSION_ID < 80500 || OPENSSL_VERSION_NUMBER < 0x30500000) {
        expect(Artisan::call('lukk:keygen', ['--algorithm' => 'ML-DSA-44']))->toBe(1);

        return;
    }

    $registry = JWT::$supported_algs;
    $denylist = app(Denylist::class);
    foreach (['ML-DSA-44' => [1312, 2420], 'ML-DSA-65' => [1952, 3309], 'ML-DSA-87' => [2592, 4627]] as $algorithm => [$publicSize, $signatureSize]) {
        $keys = keygen(['--algorithm' => strtolower($algorithm), '--kid' => 'current']);
        $config = [
            'issuer' => 'https://issuer.test', 'audience' => 'api', 'algorithm' => $algorithm,
            'keys' => ['active' => 'current', 'private' => $keys['privatePem'], 'public' => ['current' => $keys['publicPem']]],
        ];
        $token = (new FirebaseTokenIssuer($config))->accessToken(ctx(42, 'family'))['token'];
        $verifier = new FirebaseTokenVerifier($config, $denylist);
        $jwk = (new KeyRing($config))->jwks()['keys'][0];
        $challenges = new ChallengeToken($config, $denylist);
        $ticket = $challenges->issue('2fa', 42, 300);

        expect($keys['lines'])->toContain("LUKK_ALGORITHM={$algorithm}")
            ->and(array_map('strlen', explode("\n", $keys['privatePem'])))->toBe([27, 64, 8, 25])
            ->and(strlen((string) base64_decode(str_replace(['-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----'], '', $keys['privatePem']), true)))->toBe(54)
            ->and(strlen(JWT::urlsafeB64Decode(explode('.', $token)[2])))->toBe($signatureSize)
            ->and($verifier->verify($token)?->sub)->toBe('42')
            ->and($verifier->verify(substr($token, 0, -4)))->toBeNull()
            ->and($verifier->verify($ticket))->toBeNull()
            ->and($challenges->verify('2fa', $ticket))->toBe('42')
            ->and($challenges->verify('2fa', $token))->toBeNull()
            ->and($jwk)->toBe(['kid' => 'current', 'use' => 'sig', 'alg' => $algorithm, 'kty' => 'AKP', 'pub' => $jwk['pub']])
            ->and(strlen(JWT::urlsafeB64Decode($jwk['pub'])))->toBe($publicSize);

        // OpenSSL normalizes PEM on import. Exercise malformed provider output directly.
        $decode = new ReflectionMethod(MlDsa::class, 'decodePublicKey');
        $ml = MlDsa::from($algorithm);
        $der = base64_decode(str_replace(['-----BEGIN PUBLIC KEY-----', '-----END PUBLIC KEY-----'], '', $keys['publicPem']), true);
        assert(is_string($der));
        expect(fn () => $decode->invoke($ml, null))->toThrow(InvalidArgumentException::class, 'Cannot read')
            ->and(fn () => $decode->invoke($ml, '!'.base64_encode($der)))->toThrow(InvalidArgumentException::class, 'parameter set')
            ->and(fn () => $decode->invoke($ml, base64_encode($der."\x00")))->toThrow(InvalidArgumentException::class, 'parameter set')
            ->and(fn () => $decode->invoke($ml, base64_encode("\x00".substr($der, 1))))->toThrow(InvalidArgumentException::class, 'parameter set');

        $config['keys']['private'] = MlDsa::from($algorithm)->generate();
        expect(fn () => (new KeyRing($config))->signingKey())->toThrow(InvalidArgumentException::class, 'does not match');
        $config['algorithm'] = $algorithm === 'ML-DSA-44' ? 'ML-DSA-65' : 'ML-DSA-44';
        expect((new KeyRing($config))->jwks())->toBe(['keys' => []])
            ->and(fn () => (new KeyRing($config))->verificationKeys())->toThrow(InvalidArgumentException::class, 'parameter set')
            ->and(fn () => MlDsa::ML44->publicBytes('invalid'))->toThrow(InvalidArgumentException::class, 'Cannot load');
    }
    expect(JWT::$supported_algs)->toBe($registry);
});
