<?php

declare(strict_types=1);

namespace Lukk\Tokens\Jwt;

use Firebase\JWT\JWT;

/**
 * Isolate the OpenSSL adapter from the application's Firebase registry.
 * RFC 9964 uses pure ML-DSA, digest 0 and an empty context. Only the
 * parameter-checked keys in KeyRing may reach this codec.
 *
 * @internal
 */
final class MlDsaJwt extends JWT
{
    public static $supported_algs = [
        'ML-DSA-44' => ['openssl', 0],
        'ML-DSA-65' => ['openssl', 0],
        'ML-DSA-87' => ['openssl', 0],
    ];
}
