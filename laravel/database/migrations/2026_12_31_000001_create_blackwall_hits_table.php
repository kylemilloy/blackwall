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
        Schema::connection(Config::text('blackwall.drivers.database.connection'))->create($this->table(), function (Blueprint $table): void {
            $table->id();
            $table->date('day');
            $table->string('ip', 100);
            $table->string('signal', 50);
            $table->string('strength', 10);
            $table->unsignedBigInteger('hits');
            $table->dateTime('first_seen_at');
            $table->dateTime('last_seen_at');

            $table->unique(['day', 'ip', 'signal']);
            $table->index('ip');
        });
    }

    public function down(): void
    {
        Schema::connection(Config::text('blackwall.drivers.database.connection'))->dropIfExists($this->table());
    }

    private function table(): string
    {
        return config()->string('blackwall.drivers.database.prefix').'hits';
    }
};
