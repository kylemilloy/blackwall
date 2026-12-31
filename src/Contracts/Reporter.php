<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Contracts;

use Blackwall\Blackwall\Events\ClientBlocked;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Events\SuspiciousActivityDetected;
use Throwable;

interface Reporter
{
    /**
     * SignalDetected comes for every sign, so pass it on but do not log it. The other two are made for logs and alerts.
     */
    public function report(SuspiciousActivityDetected|ClientBlocked|SignalDetected $event): void;

    /**
     * Blackwall itself failed, for example because the store is down, so the request was not fully checked. Must not
     * throw, or a full disk could take the application down.
     */
    public function failed(Throwable $throwable): void;
}
