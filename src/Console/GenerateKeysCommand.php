<?php

declare(strict_types=1);

namespace Lukk\Console;

use Illuminate\Console\Command;
use Lukk\Console\Concerns\ReadsStringInput;
use Lukk\Tokens\Jwt\MlDsa;

/**
 * Generate an asymmetric signing keypair for RS256, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87 — the sibling to
 * `lukk:secret` (which generates the HS256 secret). It prints the PEMs and the
 * env to set rather than touching the filesystem, so you control where the
 * (private) key lands.
 */
class GenerateKeysCommand extends Command
{
    use ReadsStringInput;

    protected $signature = 'lukk:keygen
        {--algorithm=RS256 : RS256 (RSA-3072), ES256 (EC P-256), ES384 (EC P-384) or ML-DSA-44/65/87 (PHP 8.5+ with OpenSSL 3.5+)}
        {--kid= : Key id to label the key (default: a random id)}';

    protected $description = 'Generate an RS256, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87 signing keypair for Lukk access tokens.';

    public function handle(): int
    {
        $algorithm = strtoupper($this->stringOption('algorithm'));

        $ml = MlDsa::supported() ? MlDsa::tryFrom($algorithm) : null;
        $spec = match ($algorithm) {
            // PHP defaults to RSA. OpenSSL 3 rounds 3073 down to 3072.
            'RS256' => [
                'private_key_bits' => 3072, // @pest-mutate-ignore: IncrementInteger
                'private_key_type' => OPENSSL_KEYTYPE_RSA, // @pest-mutate-ignore: RemoveArrayItem
            ],
            'ES384' => ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1'],
            'ES256' => ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'],
            default => null,
        };

        if ($ml === null && $spec === null) {
            $this->components->error("Unsupported algorithm [{$algorithm}]. Use RS256, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87.");

            return self::FAILURE;
        }

        $private = $ml?->generate();
        $resource = $private === null ? openssl_pkey_new($spec) : @openssl_pkey_get_private($private);

        // `openssl_pkey_new()` never returns `true`, so `=== true` would leave the export alone to fail.
        if ($resource === false || ($private === null && ! openssl_pkey_export($resource, $private))) { // @pest-mutate-ignore: FalseToTrue
            // Unreachable from a test: the spec is fixed, so only a broken OpenSSL install gets here.
            $this->components->error('Could not generate a keypair — check that the OpenSSL extension and its configuration are available.'); // @codeCoverageIgnore

            return self::FAILURE; // @codeCoverageIgnore
        }

        $details = openssl_pkey_get_details($resource);

        // `false` on a key openssl cannot introspect. Indexing it would fatal on the line that is
        // supposed to be HANDING the operator their new key.
        // Unreachable from a test for the same reason.
        // @codeCoverageIgnoreStart
        if ($details === false || ! isset($details['key'])) {
            $this->components->error('Could not read the generated key.');

            return self::FAILURE;
        }
        // @codeCoverageIgnoreEnd

        // `key` is always the PEM string; the cast only narrows `array<mixed>` for the analyser.
        $public = (string) $details['key']; // @pest-mutate-ignore: RemoveStringCast
        $kid = $this->stringOption('kid') !== '' ? $this->stringOption('kid') : 'k'.bin2hex(random_bytes(4));

        $this->components->info("Generated an {$algorithm} keypair (kid: {$kid}).");
        $this->newLine();
        $this->line($private);
        $this->line($public);
        $this->newLine();
        $this->line('Store the keys, then set in your .env:');
        $this->line("LUKK_ALGORITHM={$algorithm}");
        $this->line("LUKK_ACTIVE_KID={$kid}");
        $this->line('LUKK_PRIVATE_KEY=@/path/to/private.pem   # or paste the PEM inline');
        $this->line('LUKK_PUBLIC_KEY=@/path/to/public.pem');

        return self::SUCCESS;
    }
}
