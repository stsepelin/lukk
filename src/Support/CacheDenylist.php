<?php

declare(strict_types=1);

namespace Lukk\Support;

use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Facades\Cache;
use Lukk\Contracts\Denylist as DenylistContract;
use RuntimeException;

/**
 * Cache-backed denylist. Entries self-evict at access_ttl, so size is
 * O(recently-revoked sessions), not O(issued tokens). Revoke by `fid` to kill
 * a whole session in one entry, or by `jti` for a single access token.
 */
class CacheDenylist implements DenylistContract
{
    private readonly Repository $store;

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct(array $config)
    {
        $this->store = Cache::store($config['denylist_store'] ?? null);

        CacheStoreGuard::assertCanHoldRevocations($this->store);
    }

    public function revokeJti(string $jti, int $ttlSeconds): void
    {
        $this->record($this->key('jti', $jti), $ttlSeconds);
    }

    public function revokeFamily(string $familyId, int $ttlSeconds): void
    {
        $this->record($this->key('fid', $familyId), $ttlSeconds);
    }

    private function record(string $key, int $ttlSeconds): void
    {
        if (! $this->store->put($key, true, $ttlSeconds)) {
            throw new RuntimeException('Could not store a Lukk revocation.');
        }
    }

    public function has(string $type, string $id): bool
    {
        // (An empty id is never a stored key, so the placeholder reads the same; and `&&` already
        // yields a bool, so the cast only states the stored marker's own type.)
        return $id !== '' && (bool) $this->store->get($this->key($type, $id)); // @pest-mutate-ignore: EmptyStringToNotEmpty,RemoveBooleanCast
    }

    public function hasAny(array $types): bool
    {
        $keys = [];

        foreach ($types as $type => $id) {
            if ($id !== '') {
                // A denylist id is a string; the cast only states it.
                $keys[] = $this->key($type, (string) $id); // @pest-mutate-ignore: RemoveStringCast
            }
        }

        if ($keys === []) {
            return false;
        }

        foreach ($this->store->many($keys) as $value) {
            if ($value) {
                return true;
            }
        }

        return false;
    }

    private function key(string $type, string $id): string
    {
        return "lukk:dl:{$type}:{$id}";
    }
}
