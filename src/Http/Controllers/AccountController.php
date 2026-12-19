<?php

declare(strict_types=1);

namespace Lukk\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Lukk\Actions\DeleteAccount;
use Lukk\Actions\ExportAccount;
use Lukk\Http\Concerns\PreventsCaching;
use Lukk\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * The authenticated user's own account: export it (Art. 15 / 20) or erase it (Art. 17).
 *
 * Behind step-up confirmation, not merely authentication. Erasure is irreversible and a stolen
 * access token alone must not be enough to destroy an account — the same reasoning that puts
 * `confirm-password` in front of changing a password or removing a second factor.
 *
 * Step-up alone still does NOT close this to machine tokens, which is why both routes carry the
 * separate `lukk.account.delete` gate. A confirmation is bound to the refresh-token FAMILY that
 * earned it, so a pinned token can no longer present one the human's session earned — but a pin
 * carrying `lukk.account` can earn its own, and `lukk.account` is deliberately not enough here.
 *
 * `destroy()` returns a flat 204 and `export()` a plain JSON body — neither is a Response contract,
 * because there is nothing for a consumer to swap and nothing branches on the request.
 */
class AccountController
{
    use PreventsCaching;
    use ResolvesAuthenticatedUser;

    /**
     * Export the selected guard's authentication metadata after step-up.
     * The application must also account for other personal data it processes.
     */
    public function export(Request $request, ExportAccount $export): JsonResponse
    {
        return $this->noStore(new JsonResponse($export($this->authenticated($request))));
    }

    public function destroy(Request $request, DeleteAccount $delete): JsonResponse
    {
        $delete($this->authenticated($request));

        return $this->noStore(new JsonResponse(null, 204));
    }
}
