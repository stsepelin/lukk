<?php

declare(strict_types=1);

namespace Lukk\Contracts;

/** Reserve every counter for one attempt in the same transaction, in the supplied lock order. */
interface ReservesLockoutBatch extends ReservesLockoutAttempts
{
    /**
     * @param  list<string>  $subjects  Distinct subjects, identifier before account for login.
     * @return list<int> Post-increment counts in the same order, zero for disabled counters.
     */
    public function reserveMany(string $purpose, array $subjects, ?string $guard): array;
}
