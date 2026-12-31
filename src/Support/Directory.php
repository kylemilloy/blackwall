<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Support;

use Blackwall\Blackwall\Exceptions\Misconfigured;

final readonly class Directory
{
    public function __construct(public string $path) {}

    public function create(): void
    {
        if (! is_dir($this->path) && ! @mkdir($this->path, 0750, true) && ! is_dir($this->path)) {
            throw $this->unusable();
        }

        $this->check();
    }

    /**
     * A directory that does not exist yet is fine. One that this user cannot use would look empty, so nobody would
     * be blocked.
     */
    public function check(): void
    {
        $path = $this->path;

        // Inside a directory this user cannot enter, everything seems not to exist.
        while (! file_exists($path) && dirname($path) !== $path) {
            $path = dirname($path);
        }

        if (! is_dir($path) || ! is_writable($path) || ! is_executable($path) || ($path === $this->path && ! is_readable($path))) {
            throw $this->unusable();
        }
    }

    public function unusable(): Misconfigured
    {
        return new Misconfigured("Blackwall cannot use [{$this->path}]. The web server's user must own it and everything in it, and be able to enter the directories above it.");
    }
}
