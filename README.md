# lukk

[![Latest Version](https://img.shields.io/packagist/v/lukk/lukk.svg?style=flat-square)](https://packagist.org/packages/lukk/lukk)
[![Tests](https://img.shields.io/github/actions/workflow/status/stsepelin/lukk/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/stsepelin/lukk/actions/workflows/tests.yml)
[![Coverage](https://img.shields.io/badge/coverage-100%25-brightgreen.svg?style=flat-square)](https://github.com/stsepelin/lukk/actions/workflows/tests.yml)
[![PHP Version](https://img.shields.io/packagist/php-v/lukk/lukk.svg?style=flat-square)](https://packagist.org/packages/lukk/lukk)
[![License](https://img.shields.io/packagist/l/lukk/lukk.svg?style=flat-square)](LICENSE.md)
[![Total Downloads](https://img.shields.io/packagist/dt/lukk/lukk.svg?style=flat-square)](https://packagist.org/packages/lukk/lukk)

Minimal-dependency JWT authentication for **first-party Laravel apps** (Laravel 12/13) — "first-party" meaning *you own both the client and the API*, so there's no third party to delegate to and no OAuth ceremony to perform.

> **Unofficial, independent package.** Not affiliated with, endorsed by, or maintained by the Laravel team. "Laravel", "Sanctum", and "Fortify" are referenced only to describe compatibility and design influence; they are trademarks of their respective owners.

> **Pre-1.0 — expect breaking changes.** lukk is in the `0.x` series. The core is production-minded and fully tested (100% coverage), but per [semantic versioning for initial development](https://semver.org/#spec-item-4), the public API, config, and **database schema may change between minor versions** without a major bump. Pin an exact version and read the [UPGRADE guide](UPGRADE.md) (and the [CHANGELOG](CHANGELOG.md)) before upgrading — a release may require re-running migrations. The 1.0 release will mark API/schema stability.

## Features

- **Short-lived access JWTs** (HS256, 15 min) — stateless, verified on every request with the algorithm pinned and `iss`/`aud` asserted.
- **Opaque rotating refresh tokens** (30 days) — stored only as a `sha256` hash, rotated on every use.
- **Reuse detection** — replaying a consumed token revokes the whole session (token family).
- **Concurrency grace window** — multiple tabs / SSR refresh without false logouts.
- **Instant revocation** — a cache-backed denylist kills an access token or a whole session within one request.
- **Optional [two-factor auth](https://stsepelin.github.io/lukk-docs/two-factor-authentication)** (TOTP + recovery codes) and **[passkeys](https://stsepelin.github.io/lukk-docs/passkeys)** (WebAuthn / FIDO2), each opt-in and feature-gated.
- **Sanctum/Fortify-style design** — a contract per swappable piece, single-purpose Actions, a static `Lukk` config hub, a dedicated guard, and Responsable response contracts.

The single runtime dependency is [`firebase/php-jwt`](https://github.com/firebase/php-jwt), the audited JWS primitive — never hand-roll JWT. Everything else is Laravel core.

## Token model

| | |
|---|---|
| **Access token** | HS256 JWT, 15 min. Claims `iss/aud/sub/fid/jti/iat/nbf/exp`, header `typ=at+jwt`. Verified every request: alg pinned, `iss`/`aud` asserted, denylist checked by `jti` and `fid`. |
| **Refresh token** | Opaque 256-bit secret, 30 days. Returned once; stored only as `sha256`. Rotated on every refresh; reuse after the grace window revokes the whole family. |

HS256 is correct while this app is its own sole verifier. RS256, ES256, ES384 or [ML-DSA](UPGRADE.md#signing-key-generation) + a JWKS endpoint + `kid` key rotation are built in (behind the same contracts) for when an independent service must verify tokens — flip `LUKK_ALGORITHM` and run `php artisan lukk:keygen`. See [Architecture & Security](https://stsepelin.github.io/lukk-docs/architecture).

## Requirements

- PHP `^8.3`
- Laravel `^12.0 | ^13.0`
- `firebase/php-jwt` `^7.0`

## Quick start

```bash
composer require lukk/lukk

php artisan vendor:publish --tag=lukk-config       # config/lukk.php
php artisan vendor:publish --tag=lukk-migrations   # refresh_tokens migration
php artisan migrate
php artisan lukk:secret                            # writes LUKK_SECRET to .env
```

Map a guard to the `lukk-jwt` driver in `config/auth.php`:

```php
'guards' => [
    'api' => ['driver' => 'lukk-jwt', 'provider' => 'users'],
],
```

Then protect routes with `auth:api` as usual:

```php
Route::middleware('auth:api')->get('/me', fn (Request $r) => $r->user());
```

The package registers `login`, `refresh`, `logout`, and session-revocation (`DELETE /sessions`, `DELETE /sessions/others`) routes automatically. See **[Installation](https://stsepelin.github.io/lukk-docs/installation)** and **[Authentication](https://stsepelin.github.io/lukk-docs/authentication)** for the full walkthrough.

## Documentation

📚 **Full documentation: [stsepelin.github.io/lukk-docs](https://stsepelin.github.io/lukk-docs)**

lukk (the Laravel package) and [lukk-js](https://github.com/stsepelin/lukk-js) (the TypeScript/Nuxt client) are documented together on one site — each feature page covers both the server and the client. Start with the [Introduction](https://stsepelin.github.io/lukk-docs/introduction) or jump to [Installation](https://stsepelin.github.io/lukk-docs/installation).

**For AI assistants:** the docs are exposed as [`/llms.txt`](https://stsepelin.github.io/lukk-docs/llms.txt) + [`/llms-full.txt`](https://stsepelin.github.io/lukk-docs/llms-full.txt) ([llms.txt](https://llmstxt.org) convention), and [`AGENTS.md`](AGENTS.md) has integration + contribution rules.

## Password hashing

For new installations, prefer Laravel's [Argon2id driver](https://laravel.com/docs/13.x/hashing) on a PHP build that lists `argon2id` in `password_algos()`. Start with these settings and benchmark concurrent logins and recovery-code checks under your worker memory budget.

```dotenv
HASH_DRIVER=argon2id
HASH_VERIFY=true
ARGON_MEMORY=65536
ARGON_TIME=4
ARGON_THREADS=1
```

Laravel owns the application-wide hashing settings. Lukk keeps the host's configured driver. Existing bcrypt installations should follow the [migration guide](UPGRADE.md#migrating-from-bcrypt-to-argon2id) before changing drivers.

## Testing

```bash
composer install
vendor/bin/pest
composer test:coverage -- --min=100
composer test:mutation -- --path=src/Tokens/Jwt/MlDsa.php,src/Console/GenerateKeysCommand.php tests/Feature/Console/GenerateKeysTest.php
composer test:mutation -- --everything
```

Coverage and mutation testing use the CLI's PCOV or Xdebug. For an isolated installation, put a `90-xdebug.ini` containing `zend_extension="/absolute/path/to/xdebug.so"` and `xdebug.mode=off` on separate lines under `${XDG_DATA_HOME:-$HOME/.local/share}/lukk/coverage/8.6-nts/`. Match the directory to your PHP major, minor and thread safety (`nts` or `zts`). Only the two Composer scripts add this directory and enable coverage. Build the extension with the matching `phpize` and `php-config`.

Use PHP 8.5+ with OpenSSL 3.5+ to exercise ML-DSA. Run `bash .github/scripts/check-ml-dsa.sh` to verify the local provider. For focused mutations, select files with `--path` because Pest's class filter skips enums and route manifests. The full command checks covered code with a 100% minimum and rejects timeouts or worker resource failures. For this run only, it raises worker memory limits below 512 MB to 512 MB so ParaTest can write its coverage reports. CI runs database concurrency tests separately.

## Acknowledgements

lukk stands on the shoulders of the Laravel ecosystem, and its design is a deliberate synthesis of ideas from the first-party packages. Sincere thanks to their authors and maintainers — lukk isn't affiliated with or endorsed by any of them (see the note at the top); these are simply the works that shaped it:

- **[Laravel Sanctum](https://laravel.com/docs/sanctum)** — the architectural model. `HasRefreshTokens` is the `HasApiTokens` analog, the static `Lukk` hub mirrors Sanctum's configuration style, and the publish-only migration convention is borrowed wholesale.
- **[Laravel Fortify](https://laravel.com/docs/fortify)** — the customization philosophy: single-purpose actions + rebindable response contracts, hooks like `Lukk::registerUsing()` (à la `Fortify::createUsersUsing()`), the `Password::defaults()` policy, and the configurable login identifier.
- **[Laravel Passport](https://laravel.com/docs/passport)** — conventions for token issuance, publish-only migrations, and keeping models extensible.
- **[Laravel Jetstream](https://jetstream.laravel.com) & [Breeze](https://laravel.com/docs/starter-kits)** — the reference for two-factor + single-use recovery codes and step-up ("sudo") confirmation, and — with **[Inertia](https://inertiajs.com)** and the Nuxt ecosystem — the first-party client-side patterns that shaped [lukk-js](https://github.com/stsepelin/lukk-js).
- **[tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth)** — the established Laravel JWT package; its `lock_subject` approach to cross-guard isolation directly informed lukk's multi-guard design.

And the libraries lukk is built on: **[firebase/php-jwt](https://github.com/firebase/php-jwt)** (the sole runtime dependency), **[pragmarx/google2fa](https://github.com/antonioribeiro/google2fa)** (TOTP), and **[web-auth/webauthn-lib](https://github.com/web-auth/webauthn-framework)** by Spomky-Labs (passkeys) — plus the [Laravel](https://laravel.com) framework and community that make all of this possible. 🙏

## License

MIT.
