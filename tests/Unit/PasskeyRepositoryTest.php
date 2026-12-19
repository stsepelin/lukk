<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Lukk\Contracts\PasskeyRepository;
use Lukk\Models\Passkey;
use Lukk\Passkeys\DatabasePasskeyRepository;
use Lukk\Support\NewPasskey;
use Lukk\Tests\Fixtures\Admin;

uses()->group('passkeys');

function passkeys(): PasskeyRepository
{
    return app(PasskeyRepository::class);
}

it('stores and finds a credential, encrypting the public key at rest', function () {
    passkeys()->store(7, new NewPasskey('cred-1', 'COSE-PUBLIC-KEY', 0, ['internal'], 'aaguid-x'), 'My iPhone');

    $record = notNull(passkeys()->findByCredentialId('cred-1'));

    expect($record->credentialId)->toBe('cred-1')
        ->and($record->userId)->toEqual(7)
        ->and($record->publicKey)->toBe('COSE-PUBLIC-KEY')
        ->and($record->transports)->toBe(['internal'])
        ->and($record->aaguid)->toBe('aaguid-x')
        ->and($record->name)->toBe('My iPhone');

    expect(Passkey::findOrFail('cred-1')->public_key)->not->toBe('COSE-PUBLIC-KEY');
});

it('returns null for an unknown credential', function () {
    expect(passkeys()->findByCredentialId('nope'))->toBeNull();
});

it('lists a user’s credential ids and records', function () {
    passkeys()->store(7, new NewPasskey('a', 'k', 0));
    passkeys()->store(7, new NewPasskey('b', 'k', 0));
    passkeys()->store(9, new NewPasskey('c', 'k', 0));

    expect(passkeys()->credentialIdsFor(7))->toEqualCanonicalizing(['a', 'b']);
    expect(passkeys()->summariesForUser(7))->toHaveCount(2)
        ->and(passkeys()->summariesForUser(7)[0])->toHaveKeys(['credential_id', 'name', 'last_used_at']);
});

it('summarises each credential by id, name, use, creation, model and transports — never the key', function () {
    // The account export reads these, and must disclose what erasure destroys (Art. 15 / Art. 17).
    $this->freezeSecond();
    passkeys()->store(7, new NewPasskey('a', 'k', 0, ['internal'], 'aaguid-1'), 'My iPhone');
    passkeys()->updateSignCount('a', 1);

    expect(passkeys()->summariesForUser(7))->toBe([[
        'credential_id' => 'a', 'name' => 'My iPhone', 'last_used_at' => now()->getTimestamp(),
        'created_at' => now()->getTimestamp(), 'aaguid' => 'aaguid-1', 'transports' => ['internal'],
    ]]);
});

it('updates the sign count', function () {
    passkeys()->store(7, new NewPasskey('a', 'k', 5));
    passkeys()->updateSignCount('a', 9);

    expect(notNull(passkeys()->findByCredentialId('a'))->signCount)->toBe(9);
});

it('stamps the last use when the sign count moves', function () {
    $this->freezeSecond();
    passkeys()->store(7, new NewPasskey('a', 'k', 5));
    expect(notNull(passkeys()->findByCredentialId('a'))->lastUsedAt)->toBeNull();

    passkeys()->updateSignCount('a', 6);

    expect(notNull(passkeys()->findByCredentialId('a'))->lastUsedAt)->toBe(now()->getTimestamp());
});

it('prunes nothing, and says so, on an install without the passkeys table', function () {
    Schema::drop('passkeys');

    expect(passkeys()->pruneOrphaned())->toBe(0);
});

it('judges orphans against the configured user provider, not the default users table', function () {
    // A single-guard install whose users live in `admins`: judged against `users`, every one of
    // their passkeys would read as orphaned and be deleted by the daily prune.
    Schema::create('admins', function (Blueprint $table) {
        $table->id();
        $table->string('email')->unique();
        $table->string('password');
    });
    config([
        'lukk.user_provider' => 'admins',
        'auth.providers.admins' => ['driver' => 'eloquent', 'model' => Admin::class],
    ]);
    $admin = Admin::query()->forceCreate(['id' => 500, 'email' => 'a@example.test', 'password' => 'x']);
    passkeys()->store($admin->getKey(), new NewPasskey('admin-cred', 'k', 0));
    passkeys()->store(999, new NewPasskey('ghost', 'k', 0));

    expect(passkeys()->pruneOrphaned())->toBe(1)
        ->and(Passkey::find('admin-cred'))->not->toBeNull();
});

it('enforces global credential-id uniqueness', function () {
    passkeys()->store(7, new NewPasskey('dup', 'k', 0));

    expect(fn () => passkeys()->store(9, new NewPasskey('dup', 'k', 0)))->toThrow(QueryException::class);
});

it('deletes only the owner’s credential', function () {
    passkeys()->store(7, new NewPasskey('mine', 'k', 0));

    expect(passkeys()->delete(9, 'mine'))->toBeFalse();
    expect(passkeys()->findByCredentialId('mine'))->not->toBeNull();

    expect(passkeys()->delete(7, 'mine'))->toBeTrue();
    expect(passkeys()->findByCredentialId('mine'))->toBeNull();
});

it('reads the sign count as an integer whatever the driver hands back', function () {
    // Some PDO drivers return integer columns as strings.
    expect((new Passkey)->forceFill(['sign_count' => '7'])->sign_count)->toBe(7);
});

it('reads an undecryptable credential as no credential, rather than throwing', function () {
    // A rotated APP_KEY without `app.previous_keys`, or a corrupt row. The decrypt was unguarded, so
    // it escaped as a 500 on the UNAUTHENTICATED passkey-login route — and by then
    // `FinishPasskeyLogin` has already burned that ceremony's single-use challenge, so every attempt
    // cost a challenge and returned a server error, hard-locking a passkey-only account out with no
    // usable signal. `ChallengeTwoFactor::secretOf()` already guarded exactly this for the TOTP
    // secret. An unreadable credential now reads as one that does not match — the 422 the caller
    // already handles.
    passkeys()->store(7, new NewPasskey('cred-rotated-key', 'COSE-PUBLIC-KEY', 0));
    Passkey::query()->whereKey('cred-rotated-key')->update(['public_key' => 'not-a-valid-ciphertext']);

    expect(passkeys()->findByCredentialId('cred-rotated-key'))->toBeNull();
});

it('keeps the COSE key and authenticator fingerprint out of a serialized passkey', function () {
    // `RefreshToken` hides `token_hash`/`scope` with a docblock reasoning about an integrator's
    // "active sessions" screen; the sibling model carried no `$hidden` at all, so the same screen
    // for passkeys published the encrypted COSE key and the `aaguid` that identifies the
    // authenticator's make and model. lukk's own list endpoint allowlists columns and was never
    // affected — this is about `$user->passkeys` reaching a JSON response directly.
    passkeys()->store(7, new NewPasskey('cred-hidden', 'COSE-PUBLIC-KEY', 0, ['internal'], 'aaguid-x'));

    $serialized = Passkey::query()->whereKey('cred-hidden')->firstOrFail()->toArray();

    expect($serialized)->not->toHaveKey('public_key')
        ->and($serialized)->not->toHaveKey('aaguid')
        ->and($serialized)->toHaveKey('credential_id');
});

it('never moves a sign count backwards, whatever order concurrent logins write in', function () {
    // Two assertions (counters 6 and 5) both read the stored 4 and each wrote max(4, theirs): if 6
    // landed first, 5 then overwrote it, and a clone presenting 6 later passed the regression check
    // (WebAuthn L3 §7.2). The write is now conditional on the stored count being lower.
    $repo = app(PasskeyRepository::class);
    $repo->store(1, new NewPasskey('cred-race', 'PUB', 4));

    $repo->updateSignCount('cred-race', 6);
    $repo->updateSignCount('cred-race', 5);

    expect($repo->findByCredentialId('cred-race')?->signCount)->toBe(6);
});

it('still stamps last use when the count does not move', function () {
    $repo = app(PasskeyRepository::class);
    $repo->store(1, new NewPasskey('cred-synced', 'PUB', 0));
    $this->freezeSecond();

    $repo->updateSignCount('cred-synced', 0);

    expect($repo->summariesForUser(1)[0]['last_used_at'])->toBe(now()->getTimestamp());
});

it('reads and erases nothing, without throwing, where the passkeys table was never published', function () {
    // The table gate lives here, in the database store, so the actions can call any store unconditionally.
    Schema::drop('passkeys');
    $repo = app(DatabasePasskeyRepository::class);

    expect($repo->summariesForUser(1))->toBe([])
        ->and($repo->deleteForUser(1))->toBe(0);
});

it('summarises a row written without timestamps, as an import or a raw insert leaves it', function () {
    DB::table('passkeys')->insert(['credential_id' => 'raw', 'user_id' => 7, 'public_key' => 'x', 'sign_count' => 0]);

    expect(passkeys()->summariesForUser(7)[0])->toMatchArray(['credential_id' => 'raw', 'created_at' => null, 'last_used_at' => null]);
});
