<?php

declare(strict_types=1);

namespace Lukk\Tokens\Jwt;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;

/**
 * RFC 9881 key encodings. OpenSSL reports these keys as type -1 in PHP,
 * so pin the entire SubjectPublicKeyInfo prefix and exact parameter size.
 * The provider derives the key from a fresh seed and performs all signing.
 */
enum MlDsa: string
{
    case ML44 = 'ML-DSA-44';
    case ML65 = 'ML-DSA-65';
    case ML87 = 'ML-DSA-87';

    /** PHP must support digest 0 and OpenSSL must recognize the ML-DSA OIDs. */
    public static function supported(int $php = PHP_VERSION_ID, int $openssl = OPENSSL_VERSION_NUMBER): bool
    {
        return $php >= 80500 && $openssl >= 0x30500000;
    }

    private function identifier(): string
    {
        return "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03".match ($this) {
            self::ML44 => "\x11",
            self::ML65 => "\x12",
            self::ML87 => "\x13",
        };
    }

    /** RFC 9881 section 6, seed-only PKCS #8. Keep this representation for Go interoperability. */
    public function generate(): string
    {
        $der = "\x30\x34\x02\x01\x00".$this->identifier()."\x04\x22\x80\x20".random_bytes(32);

        return "-----BEGIN PRIVATE KEY-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END PRIVATE KEY-----\n";
    }

    public function publicBytes(string $pem): string
    {
        $public = @openssl_pkey_get_public($pem);
        if (! $public) {
            throw new InvalidArgumentException('Cannot load the ML-DSA public key. Check the key and OpenSSL provider.');
        }

        return $this->extract($public);
    }

    /** Require the active key to be the public half of this exact signer. */
    public function signingKey(#[\SensitiveParameter] string|OpenSSLAsymmetricKey $key, string $public): OpenSSLAsymmetricKey
    {
        $private = @openssl_pkey_get_private($key);
        if (! $private || $this->extract($private) !== $this->publicBytes($public)) {
            throw new InvalidArgumentException('ML-DSA private key does not match the active public key.');
        }

        return $private;
    }

    private function extract(OpenSSLAsymmetricKey $key): string
    {
        return $this->decodePublicKey(openssl_pkey_get_details($key)['key'] ?? null);
    }

    /** Validate the provider's SubjectPublicKeyInfo before publishing its raw public key. */
    private function decodePublicKey(?string $pem): string
    {
        if ($pem === null) {
            throw new InvalidArgumentException('Cannot read the ML-DSA public key from OpenSSL.');
        }

        $der = base64_decode(str_replace(['-----BEGIN PUBLIC KEY-----', '-----END PUBLIC KEY-----'], '', $pem), true);
        $size = match ($this) {
            self::ML44 => 1312,
            self::ML65 => 1952,
            self::ML87 => 2592,
        };
        $prefix = "\x30\x82".pack('n', $size + 18).$this->identifier()."\x03\x82".pack('n', $size + 1)."\x00";
        if (! is_string($der) || strlen($der) !== strlen($prefix) + $size || ! str_starts_with($der, $prefix)) {
            throw new InvalidArgumentException('Key does not match the configured ML-DSA parameter set.');
        }

        return substr($der, strlen($prefix));
    }
}
