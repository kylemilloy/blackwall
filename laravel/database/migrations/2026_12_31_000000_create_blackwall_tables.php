<?php

declare(strict_types=1);

use Blackwall\Blackwall\Laravel\Config;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        $schema = Schema::connection(Config::text('blackwall.drivers.database.connection'));
        $prefix = config()->string('blackwall.drivers.database.prefix');

        $schema->create($prefix.'blocks', function (Blueprint $table): void {
            $table->string('client', 100)->primary();
            $table->string('reason', 50);
            $table->unsignedBigInteger('expires_at')->index();
            $table->string('incident', 16)->nullable();
        });

        $schema->create($prefix.'counters', function (Blueprint $table): void {
            $table->string('name')->primary();
            $table->unsignedBigInteger('hits');
            $table->unsignedBigInteger('expires_at')->index();
        });
    }

    public function down(): void
    {
        $schema = Schema::connection(Config::text('blackwall.drivers.database.connection'));
        $prefix = config()->string('blackwall.drivers.database.prefix');

        $schema->dropIfExists($prefix.'counters');
        $schema->dropIfExists($prefix.'blocks');
    }
};
