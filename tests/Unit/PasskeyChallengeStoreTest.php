<?php

declare(strict_types=1);

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use Lukk\Contracts\WebAuthnCeremony;
use Lukk\Passkeys\PasskeyChallengeStore;

uses()->group('passkeys');

function challengeStore(): PasskeyChallengeStore
{
    return app(PasskeyChallengeStore::class);
}

it('generates a base64url challenge of at least 16 bytes', function () {
    $challenge = challengeStore()->generate();

    expect($challenge)->toBeString();
    expect(strlen((string) base64_decode(strtr($challenge, '-_', '+/'))))->toBeGreaterThanOrEqual(16);
});

it('generates exactly 128 bits, unpadded base64url', function () {
    // WebAuthn L3 §13.4.3 asks for at least 16 random bytes; 16 bytes is 22 base64url characters.
    expect(challengeStore()->generate())->toMatch('/\A[A-Za-z0-9_-]{22}\z/');
});

it('claims a redeemed challenge under a key bound to its value', function () {
    $cache = new Repository(new ArrayStore);
    $store = new PasskeyChallengeStore($cache, 300);
    $store->putForUser(7, 'CHALLENGE');

    $store->pullForUser(7);

    expect($cache->get('lukk:pk:claimed:'.hash('sha256', 'CHALLENGE')))->toBeTrue();
});

it('stores and pulls a user registration challenge once (single-use)', function () {
    challengeStore()->putForUser(7, 'CHALLENGE');

    expect(challengeStore()->pullForUser(7))->toBe('CHALLENGE');
    expect(challengeStore()->pullForUser(7))->toBeNull();
});

it('stores a login challenge under an opaque ceremony id (single-use)', function () {
    $id = challengeStore()->putForCeremony('CHALLENGE');

    expect($id)->toBeString()->not()->toBe('');
    expect(challengeStore()->pullForCeremony($id))->toBe('CHALLENGE');
    expect(challengeStore()->pullForCeremony($id))->toBeNull();
});

it('deletes the challenge itself, not only the single-use marker', function () {
    // Single-use is carried by an atomic claim marker, so dropping this `forget()` still refuses a
    // second read — and every test here stayed green. But the challenge then sits in the cache for its
    // whole TTL after the ceremony that consumed it, which is a one-time value outliving its one time.
    $store = challengeStore();
    $store->putForUser(7, 'CHALLENGE');
    $id = $store->putForCeremony('CEREMONY');

    expect(cache()->has('lukk:pk:reg:api:7'))->toBeTrue();
    $store->pullForUser(7);
    $store->pullForCeremony($id);

    expect(cache()->has('lukk:pk:reg:api:7'))->toBeFalse();
});

it('returns null pulling an empty or unknown ceremony id', function () {
    expect(challengeStore()->pullForCeremony(''))->toBeNull();
    expect(challengeStore()->pullForCeremony('unknown'))->toBeNull();
});

/**
 * A cache that lets a second, "concurrent" redemption run at the worst moment: right after the first
 * one has READ the challenge and before it has done anything else. That is the interleaving a
 * get-then-forget `pull()` loses, and the one an atomic claim must win.
 *
 * @return Repository&object{concurrentResult: mixed}
 */
function racingCache(Closure $concurrent): Repository
{
    return new class(new ArrayStore, $concurrent) extends Repository
    {
        private bool $armed = true;

        public mixed $concurrentResult = null;

        public function __construct(ArrayStore $store, private readonly Closure $concurrent)
        {
            parent::__construct($store);
        }

        /** @param string|array<array-key, mixed> $key */
        public function get($key, $default = null): mixed
        {
            $value = parent::get($key, $default);

            if ($this->armed && is_string($key) && str_starts_with($key, 'lukk:pk:') && $value !== null) {
                $this->armed = false;
                $this->concurrentResult = ($this->concurrent)(new PasskeyChallengeStore($this, 120));
            }

            return $value;
        }
    };
}

it('redeems a login challenge at most once when two requests race', function () {
    // `Cache::pull()` is get-then-forget: two requests presenting the same ceremony id can both read
    // the challenge before either deletes it, and both go on to verify an assertion against it.
    $ceremony = '';
    $cache = racingCache(function (PasskeyChallengeStore $store) use (&$ceremony) {
        return $store->pullForCeremony($ceremony);
    });
    $store = new PasskeyChallengeStore($cache, 120);
    $ceremony = $store->putForCeremony('CHALLENGE');

    $first = $store->pullForCeremony($ceremony);
    $results = array_values(array_filter([$first, $cache->concurrentResult]));

    // Exactly one winner — and it got the real challenge.
    expect($results)->toBe(['CHALLENGE']);
});

it('redeems a registration challenge at most once when two requests race', function () {
    $cache = racingCache(function (PasskeyChallengeStore $store) {
        return $store->pullForUser(7);
    });
    $store = new PasskeyChallengeStore($cache, 120);
    $store->putForUser(7, 'CHALLENGE');

    $first = $store->pullForUser(7);

    expect(array_filter([$first, $cache->concurrentResult]))->toHaveCount(1);
});

it('lets the same user start a fresh registration ceremony straight after redeeming one', function () {
    // The claim marker must be tied to the CHALLENGE, not to the user key — otherwise a user who
    // retries registration within the challenge lifetime would find every new challenge "claimed".
    challengeStore()->putForUser(8, 'FIRST');
    expect(challengeStore()->pullForUser(8))->toBe('FIRST');

    challengeStore()->putForUser(8, 'SECOND');
    expect(challengeStore()->pullForUser(8))->toBe('SECOND')
        ->and(challengeStore()->pullForUser(8))->toBeNull();
});

it('defaults the ceremony to five minutes, the WebAuthn L3 recommendation', function () {
    // §15.1 recommends 300 s for a ceremony that verifies the user — a PIN or a biometric, often a
    // phone reached over hybrid transport, which two minutes routinely cut off.
    $lukk = config('lukk');
    unset($lukk['passkeys']['challenge_ttl']);
    $lukk['passkeys']['rp_id'] = 'example.com';
    $lukk['passkeys']['origins'] = ['https://example.com'];
    config(['lukk' => $lukk]);
    app()->forgetInstance(WebAuthnCeremony::class);

    expect((require __DIR__.'/../../config/lukk.php')['passkeys']['challenge_ttl'])->toBe(300);
    expect(app(WebAuthnCeremony::class)->authenticationOptions('c', [])['timeout'])->toBe(300000);

    // And the store, which reads the same key on its own: 300 + the 30 s margin, to the second.
    app()->forgetInstance(PasskeyChallengeStore::class);
    $this->freezeSecond();
    $kept = challengeStore()->putForCeremony('KEPT');
    $gone = challengeStore()->putForCeremony('GONE');
    $this->travel(329)->seconds();
    expect(challengeStore()->pullForCeremony($kept))->toBe('KEPT');
    $this->travel(2)->seconds();
    expect(challengeStore()->pullForCeremony($gone))->toBeNull();
});

it('keeps a challenge past the advertised timeout for the answer still in transit', function () {
    // The prompt may close at exactly `challenge_ttl` (WebAuthn L3 §5.4, §5.5) and the assertion then
    // still has to reach the server; forgetting the challenge at the same instant refused it.
    $this->freezeSecond();
    $ttl = (int) config('lukk.passkeys.challenge_ttl');
    $id = challengeStore()->putForCeremony('LATE');
    $other = challengeStore()->putForCeremony('TOO-LATE');

    $this->travel($ttl + 20)->seconds();
    expect(challengeStore()->pullForCeremony($id))->toBe('LATE');

    $this->travel(15)->seconds();
    expect(challengeStore()->pullForCeremony($other))->toBeNull();
});
