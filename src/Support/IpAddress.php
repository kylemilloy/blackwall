<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Support;

final readonly class IpAddress
{
    private function __construct(
        public string $value,
        private string $packed,
    ) {}

    /**
     * Reads an IPv4-mapped IPv6 address as the IPv4 address it stands for.
     */
    public static function parse(?string $ip): ?self
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = (string) inet_pton((string) $ip);

        if (str_starts_with($packed, str_repeat("\0", 10)."\xff\xff")) {
            $packed = substr($packed, 12);
        }

        return new self((string) inet_ntop($packed), $packed);
    }

    /**
     * Reads an IPv4 address the way curl and most C programs do, so "0xa9fea9fe" is 169.254.169.254.
     */
    public static function fromHost(string $host): ?self
    {
        $parts = explode('.', $host);
        $numbers = [];

        foreach ($parts as $part) {
            $number = match (1) {
                preg_match('/^0x[0-9a-f]*$/i', $part) => hexdec(substr($part, 2)),
                preg_match('/^0[0-7]*$/', $part) => octdec($part),
                preg_match('/^[1-9]\d*$/', $part) => filter_var($part, FILTER_VALIDATE_INT),
                default => null,
            };

            if (! is_int($number)) {
                return self::parse($host);
            }

            $numbers[] = $number;
        }

        $last = array_pop($numbers);
        $room = 4 - count($numbers);

        if ($room < 1 || $last >= 256 ** $room || array_any($numbers, fn (int $number): bool => $number > 255)) {
            return null;
        }

        foreach ($numbers as $position => $number) {
            $last += $number * 256 ** (3 - $position);
        }

        return self::parse(long2ip((int) $last));
    }

    public static function isRange(string $range): bool
    {
        $address = self::parse(explode('/', $range, 2)[0]);

        return $address instanceof self && $address->bits($range) !== null;
    }

    /**
     * One IPv6 customer usually controls a whole /64, so those addresses count as one client.
     */
    public function client(): string
    {
        return strlen($this->packed) === 4
            ? $this->value
            : inet_ntop(substr($this->packed, 0, 8).str_repeat("\0", 8)).'/64';
    }

    public function isPublic(): bool
    {
        return filter_var($this->value, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false;
    }

    /**
     * @param  list<string>  $ranges  Addresses or CIDR ranges.
     */
    public function isIn(array $ranges): bool
    {
        return array_any($ranges, $this->matches(...));
    }

    private function matches(string $range): bool
    {
        $network = self::parse(explode('/', $range, 2)[0]);

        if (! $network instanceof self || strlen($network->packed) !== strlen($this->packed)) {
            return false;
        }

        $length = strlen($this->packed) * 8;
        $bits = $this->bits($range);

        if ($bits === null) {
            return false;
        }

        $mask = str_pad(str_repeat("\xff", intdiv($bits, 8)).($bits % 8 === 0 ? '' : chr(0xFF << (8 - $bits % 8) & 0xFF)), intdiv($length, 8), "\0");

        return ($this->packed & $mask) === ($network->packed & $mask);
    }

    /**
     * How many leading bits a range fixes, or null when it is not valid for this kind of address.
     */
    private function bits(string $range): ?int
    {
        $length = strlen($this->packed) * 8;
        $bits = filter_var(explode('/', $range, 2)[1] ?? $length, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => $length]]);

        return $bits === false ? null : $bits;
    }
}
