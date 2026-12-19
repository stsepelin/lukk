<?php

declare(strict_types=1);

namespace Lukk\Support;

use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Hashing\Argon2IdHasher;
use Illuminate\Hashing\BcryptHasher;
use Illuminate\Hashing\HashManager;
use Lukk\Lukk;

/** A guard's temporary read path during migration to Laravel's Argon2id driver. */
final class LegacyBcrypt
{
    /**
     * Null delegates to the original verifier. False is a final refusal.
     * Recovery codes use the application hasher directly and have no user provider.
     */
    public static function check(#[\SensitiveParameter] string $value, #[\SensitiveParameter] Authenticatable|string $credential, ?UserProvider $provider = null): ?bool
    {
        if ((Lukk::guardConfig()['migrate_bcrypt'] ?? false) !== true
            || config('hashing.driver') !== 'argon2id') {
            return null;
        }

        // A custom provider or hasher might perform additional checks, e.g. a pepper.
        // Match the exact stock types, just as AttemptLogin does for automatic upgrades.
        $manager = app('hash');
        if ($manager::class !== HashManager::class || $manager->driver()::class !== Argon2IdHasher::class
            || ($provider !== null && ($provider::class !== EloquentUserProvider::class || $provider->getHasher() !== $manager))) {
            return null;
        }

        $hash = is_string($credential) ? $credential : (string) $credential->getAuthPassword();
        if (! str_starts_with($hash, '$2')) {
            return null;
        }

        // Bound imported work before the derivation. Laravel's strict bcrypt driver
        // recognises only $2y$, but the Go and other compatible encoders also use
        // $2a$ and $2b$. Limit verification to these three canonical formats.
        // Password callers check for partial matches after verification, so a user
        // with a truncated legacy password gets the reset instructions.
        return preg_match('/\A\$2[aby]\$(?:0[4-9]|1[0-6])\$[.\/A-Za-z0-9]{53}\z/', $hash) === 1
            && ! str_contains($value, "\0")
            && ($provider !== null || strlen($value) <= 72)
            && (new BcryptHasher)->check($value, $hash);
    }
}
