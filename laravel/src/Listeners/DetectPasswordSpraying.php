<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Listeners;

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Laravel\VisitFactory;
use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;

final readonly class DetectPasswordSpraying
{
    public function __construct(
        private Blackwall $blackwall,
        private VisitFactory $visits,
        private Request $request,
    ) {}

    public function handle(Failed $event): void
    {
        $account = Arr::first(
            Arr::only($event->credentials, config()->array('blackwall.failed_logins.account_fields')),
            fn (mixed $value): bool => is_string($value),
        );

        if (is_string($account)) {
            $this->blackwall->signInFailed($this->visits->make($this->request), $account);
        }
    }
}
