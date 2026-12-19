<?php

declare(strict_types=1);

use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Hashing\BcryptHasher;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Lukk\Contracts\PasskeyRepository;
use Lukk\Contracts\WebAuthnCeremony;
use Lukk\Passkeys\DatabasePasskeyRepository;
use Lukk\Passkeys\PasskeyAssurance;
use Lukk\Support\AuthenticationMethods;
use Lukk\Support\NewPasskey;
use Lukk\Support\VerifiedPasskey;
use Lukk\Tests\Fixtures\FakeWebAuthnCeremony;
use Lukk\Tests\Fixtures\User;

uses()->group('passkeys');

beforeEach(fn () => app()->bind(WebAuthnCeremony::class, FakeWebAuthnCeremony::class));

/** A stored credential; `$multiFactor` models WebAuthn L3's `uvInitialized` via the fake's `+uv` marker. */
function credentialFor(User $user, string $id, bool $multiFactor): void
{
    app(PasskeyRepository::class)->store($user->getAuthIdentifier(), new NewPasskey($id, $multiFactor ? 'PUB+uv' : 'PUB', 0));
}

function assurance(): PasskeyAssurance
{
    return app(PasskeyAssurance::class);
}

describe('the amr values', function () {
    // Every value REGISTERED in the IANA "Authentication Method Reference Values" registry (RFC 8176),
    // so a standard consumer can read them. `webauthn`, which lukk used to emit, is not registered.

    it('names a password', function () {
        expect(AuthenticationMethods::password())->toBe(['pwd']);
    });

    it('names a passkey as possession plus presence, and adds mfa only when it was multi-factor', function () {
        expect(AuthenticationMethods::passkey(false))->toBe(['pop', 'user'])
            ->and(AuthenticationMethods::passkey(true))->toBe(['pop', 'user', 'mfa']);
    });

    it('calls a password plus a one-time code multi-factor', function () {
        // Two different categories — something you know, something you have.
        expect(AuthenticationMethods::withOneTimePassword(['pwd']))->toBe(['pwd', 'otp', 'mfa']);
    });

    it('does not call a single-factor passkey plus a one-time code multi-factor', function () {
        // Both are "something you have" (NIST SP 800-63B-4 §3.1.4, §3.1.6), and §2.2.1 requires a
        // password or biometric comparison for two single-factor authenticators to reach AAL2.
        expect(AuthenticationMethods::withOneTimePassword(['pop', 'user']))->toBe(['pop', 'user', 'otp']);
    });

    it('never carries a stray mfa from the first factor into a combination that is not', function () {
        expect(AuthenticationMethods::withOneTimePassword(['pop', 'user', 'mfa']))->toBe(['pop', 'user', 'otp']);
    });
});

describe('the highest level an account can reach', function () {
    // NIST SP 800-63B-4 §4.1.2.1: a step-up that binds or removes authenticators must authenticate at
    // "the maximum AAL currently available in the subscriber account".

    it('reaches AAL2 with a password, whatever its passkeys are', function () {
        $user = User::factory()->create();
        credentialFor($user, 'k', false);

        expect(assurance()->canReachMultiFactor($user))->toBeTrue()
            ->and(assurance()->requiredUserVerification($user))->toBe('required');
    });

    it('reaches AAL2 without a password through a multi-factor passkey', function () {
        $user = User::factory()->create(['password' => null]);
        credentialFor($user, 'single', false);
        credentialFor($user, 'multi', true);

        expect(assurance()->canReachMultiFactor($user))->toBeTrue();
    });

    it('stays at AAL1 with only single-factor passkeys and no password', function () {
        $user = User::factory()->create(['password' => null]);
        credentialFor($user, 'a', false);
        credentialFor($user, 'b', false);

        expect(assurance()->canReachMultiFactor($user))->toBeFalse()
            ->and(assurance()->requiredUserVerification($user))->toBe('preferred');
    });

    it('treats an empty password the same as none', function () {
        $user = User::factory()->create(['password' => '']);

        expect(assurance()->canReachMultiFactor($user))->toBeFalse();
    });

    it('treats a stored value the hasher cannot read as no password', function (string $placeholder) {
        // An import or SSO placeholder confirms nothing, so it must not raise the bar to a level the
        // account cannot reach.
        $user = User::factory()->create();
        $user->forceFill(['password' => $placeholder]);

        expect(assurance()->canReachMultiFactor($user))->toBeFalse()
            ->and(assurance()->requiredUserVerification($user))->toBe('preferred');
    })->with([
        '!' => ['!'],
        '*' => ['*'],
        'not a hash' => ['imported-not-a-hash'],
        'phpass, which nothing here verifies' => ['$P$BlegacyPhpassHashValue0123456'],
        'a truncated bcrypt hash' => ['$2y$10$truncated'],
        'a sha-crypt value of the wrong length' => ['$6$rounds=5000$salt$x'],
        'a bcrypt-shaped value at the probed cost' => ['$2b$12$tooshort'],
        // Two characters, like the `*0` / `*1` `crypt()` answers a value it cannot parse with: the same
        // LENGTH as the refusal, so only the leading `*` tells them apart.
        'a two-character placeholder' => ['!!'],
        'crypt\'s own failure marker' => ['*0'],
    ]);

    it('treats a placeholder as no password under each of the framework\'s hashers', function (string $driver) {
        // The proof that nothing verifies it rests on `password_verify()`, which all three use. Left out of
        // the list, an argon install's placeholder counted as a password and the account was held to a
        // level it has no way to reach.
        config(['hashing.driver' => $driver]);
        Hash::forgetDrivers();
        $user = User::factory()->create();
        $user->forceFill(['password' => '!']);

        expect(assurance()->canReachMultiFactor($user))->toBeFalse();
    })->with(['bcrypt', 'argon', 'argon2id']);

    it('counts a hash PHP recognises without probing it', function () {
        // An argon2id row on a bcrypt install — the app moved drivers, or is about to. `crypt()` cannot
        // parse it and would call it absent; `Hash::info()` knows it, and that is enough.
        $user = User::factory()->create();
        $user->forceFill(['password' => password_hash('correct horse', PASSWORD_ARGON2ID)]);

        expect(assurance()->canReachMultiFactor($user))->toBeTrue();
    });

    it('counts a value naming more work than the defaults without running it', function (string $stored) {
        // `crypt()` honours the cost a value names: `$2b$31$…` takes hours, an extended-DES count up to
        // 2^24 seconds. Each of these would be REFUSED by the probe, so `true` here proves it never ran.
        $user = User::factory()->create();
        $user->forceFill(['password' => $stored]);

        expect(assurance()->canReachMultiFactor($user))->toBeTrue();
    })->with([
        'bcrypt cost above 12' => ['$2b$13$tooshort'],
        'sha-crypt rounds above 5000' => ['$6$rounds=5001$salt$x'],
        'extended DES' => ['_J9..salt'],
    ]);

    it('counts an unrecognised value as a password when the guard names no configured provider', function () {
        // Nothing then says how the password is checked, so nothing proves it absent.
        config(['lukk.user_provider' => 'nowhere']);
        $user = User::factory()->create();
        $user->forceFill(['password' => '!']);

        expect(assurance()->canReachMultiFactor($user))->toBeTrue();
    });

    it('treats an empty or missing password as none even under a provider of its own', function (?string $none) {
        // A custom provider keeps an unrecognised value counted (it may verify a legacy format); an
        // empty one is no password under any provider.
        Auth::provider('custom', fn ($app, array $config) => new class($app['hash'], $config['model']) extends EloquentUserProvider {});
        config(['auth.providers.users.driver' => 'custom']);
        $user = User::factory()->create();
        $user->forceFill(['password' => $none]);

        expect(assurance()->canReachMultiFactor($user))->toBeFalse();
    })->with(['empty' => [''], 'null' => [null]]);

    it('counts the password when a custom hasher describes it in a shape of its own', function () {
        // `Hasher::info()` promises an array, not `password_get_info()`'s keys. One without
        // `algoName` says nothing about the value, so the stronger bar stands.
        $user = User::factory()->create();
        Hash::extend('opaque', fn () => new class extends BcryptHasher
        {
            /** @return array<string, mixed> */
            public function info($hashedValue): array
            {
                return [];
            }
        });
        config(['hashing.driver' => 'opaque']);
        Hash::forgetDrivers();
        $user->forceFill(['password' => '!']);

        expect(assurance()->canReachMultiFactor($user))->toBeTrue();
    });

    it('lists only the account\'s own credentials for a step-up', function () {
        $user = User::factory()->create();
        credentialFor($user, 'mine', false);
        credentialFor(User::factory()->create(), 'theirs', false);

        expect(assurance()->credentialIdsFor($user))->toBe(['mine']);
    });
});

describe('whether one step-up meets that level', function () {
    it('accepts a multi-factor step-up on any account', function () {
        $user = User::factory()->create();

        expect(assurance()->permitsStepUp($user, new VerifiedPasskey($user->id, 'k', true)))->toBeTrue();
    });

    it('refuses a single-factor step-up on an account that can reach AAL2', function () {
        $user = User::factory()->create();

        expect(assurance()->permitsStepUp($user, new VerifiedPasskey($user->id, 'k', false)))->toBeFalse();
    });

    it('accepts a single-factor step-up on an account with nothing stronger', function () {
        // Refusing would strand it: no password to fall back on, and the passkey routes are the only
        // other way to mint a confirmation.
        $user = User::factory()->create(['password' => null]);
        credentialFor($user, 'k', false);

        expect(assurance()->permitsStepUp($user, new VerifiedPasskey($user->id, 'k', false)))->toBeTrue();
    });
});

it('hands the client a JSON list of credential ids even from a repository that keeps its keys', function () {
    // `PasskeyRepository::credentialIdsFor()` promises `array<int,string>`, not a list. A replacement
    // repository returning `[3 => 'a', 7 => 'b']` JSON-encodes as an OBJECT, and `allowCredentials`
    // stops being the array the WebAuthn client requires.
    $user = User::factory()->create();
    app()->instance(PasskeyRepository::class, new class extends DatabasePasskeyRepository
    {
        public function credentialIdsFor(int|string $userId): array
        {
            return [3 => 'a', 7 => 'b'];
        }
    });

    expect(json_encode(app(PasskeyAssurance::class)->credentialIdsFor($user)))->toBe('["a","b"]');
});
