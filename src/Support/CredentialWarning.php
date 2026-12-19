<?php

declare(strict_types=1);

namespace Lukk\Support;

use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Fixed diagnostics only. A QueryException keeps the original bindings even if its message is
 * masked, so neither the exception nor application values belong in the message or context.
 *
 * @internal
 */
enum CredentialWarning: string
{
    case PasswordUpgrade = 'lukk: login password upgrade failed.';
    case ResetCleanup = 'lukk: password changed but pending reset cleanup failed.';
    case SessionRevocation = 'lukk: failed to revoke an unclaimed session.';

    public function log(): void
    {
        try {
            Log::warning($this->value);
        } catch (Throwable) {
            // A broken logging backend must not change the outcome of an authentication decision.
        }
    }
}
