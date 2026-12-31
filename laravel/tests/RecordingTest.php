<?php

declare(strict_types=1);

use Blackwall\Blackwall\Enums\Signal;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Laravel\Models\SignalHit;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;

use function Pest\Laravel\get;
use function Pest\Laravel\travel;
use function Pest\Laravel\withServerVariables;

it('counts strong and weak signals by address', function (): void {
    get('/', ['User-Agent' => 'recon-audit'])->assertOk();

    foreach (range(1, 3) as $time) {
        get('/.env')->assertForbidden();
    }

    withServerVariables(['REMOTE_ADDR' => '9.9.9.9'])->get('/.env')->assertForbidden();

    $rows = SignalHit::query()->orderBy('id')->get()
        ->map(fn (SignalHit $hit): array => [$hit->ip, $hit->signal, $hit->strength, $hit->hits]);

    expect($rows->all())->toBe([
        ['8.8.4.4', Signal::LinkedTool, 'weak', 1],
        ['8.8.4.4', Signal::Honeypot, 'strong', 3],
        ['9.9.9.9', Signal::Honeypot, 'strong', 1],
    ]);
});

it('starts a new row each day and keeps when it saw the first and last hit', function (): void {
    travel(-1)->days();
    get('/.env')->assertForbidden();
    travel(1)->days();
    get('/.env')->assertForbidden();
    travel(0)->minutes();

    $hits = SignalHit::query()->orderBy('day')->get();

    expect($hits)->toHaveCount(2)
        ->and($hits->first()?->day->lessThan($hits->last()?->day))->toBeTrue();
});

it('counts a whole IPv6 network as one address', function (): void {
    foreach (['2a00:1450:4001:81b::1', '2a00:1450:4001:81b::2'] as $address) {
        withServerVariables(['REMOTE_ADDR' => $address])->get('/.env')->assertForbidden();
    }

    $hit = SignalHit::query()->sole();

    expect([$hit->ip, $hit->hits])->toBe(['2a00:1450:4001:81b::/64', 2]);
});

it('sends an event for every hit', function (): void {
    Event::fake([SignalDetected::class]);

    get('/.env')->assertForbidden();
    get('/.env')->assertForbidden();

    Event::assertDispatchedTimes(SignalDetected::class, 2);
    Event::assertDispatched(SignalDetected::class, fn (SignalDetected $event): bool => $event->ip === '8.8.4.4'
        && $event->signal->isStrong()
        && $event->context['path'] === '.env');
});

it('records only when told to', function (string $driver, ?bool $enabled, int $rows): void {
    config()->set(['blackwall.driver' => $driver, 'blackwall.recording.enabled' => $enabled]);

    get('/.env')->assertForbidden();

    expect(SignalHit::query()->count())->toBe($rows);
})->with([
    ['database', null, 1],
    ['database', false, 0],
    ['cache', null, 0],
    ['cache', true, 1],
]);

it('still blocks, and tells other listeners, when it cannot record', function (): void {
    Schema::drop('blackwall_hits');
    Exceptions::fake();
    $heard = 0;
    Event::listen(function (SignalDetected $event) use (&$heard): void {
        $heard++;
    });

    get('/.env')->assertForbidden();
    get('/')->assertForbidden();

    Exceptions::assertReportedCount(1);
    expect($heard)->toBe(1);
});

it('shows the hits from the command line', function (): void {
    get('/.env')->assertForbidden();
    get('/.env')->assertForbidden();
    withServerVariables(['REMOTE_ADDR' => '9.9.9.9'])->get('/', ['User-Agent' => 'recon-audit'])->assertOk();

    DB::enableQueryLog();

    expect(Artisan::call('blackwall:hits'))->toBe(0)
        // MySQL refuses "signal" as a column name unless it is quoted.
        ->and(DB::getQueryLog()[0]['query'])->toContain('select "ip", "strength", "signal", sum(hits)')
        ->and(Artisan::output())->toMatch('/8\.8\.4\.4 +\| strong +\| honeypot +\| 2 /')->toMatch('/9\.9\.9\.9 +\| weak +\| linked_tool +\| 1 /')
        ->and(Artisan::call('blackwall:hits', ['--ip' => '9.9.9.9']))->toBe(0)
        ->and(Artisan::output())->not->toContain('8.8.4.4');
});

it('leaves out days before the ones asked for', function (): void {
    get('/.env')->assertForbidden();
    DB::table('blackwall_hits')->update(['day' => now()->subDays(7)->toDateString()]);

    Artisan::call('blackwall:hits', ['--days' => '7']);
    expect(Artisan::output())->not->toContain('8.8.4.4');

    Artisan::call('blackwall:hits', ['--days' => '8']);
    expect(Artisan::output())->toContain('8.8.4.4');
});

it('refuses options that make no sense', function (array $options): void {
    expect(Artisan::call('blackwall:hits', $options))->toBe(1);
})->with([
    'days' => [['--days' => 'soon']],
    'limit' => [['--limit' => '0']],
    'address' => [['--ip' => 'nonsense']],
]);

it('says so when recording is off', function (): void {
    config()->set('blackwall.recording.enabled', false);

    expect(Artisan::call('blackwall:hits'))->toBe(1);
});
