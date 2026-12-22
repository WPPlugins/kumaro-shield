<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

use Kumaro\Shield\Security\Scanner\Run\ScanProgressSnapshot;

/**
 * Transient-backed scan progress store (WP1-A progress presentation).
 *
 * Persists the latest ScanProgressSnapshot in a single site
 * transient: transients never autoload (no Activator change, no
 * warm-request cost) and self-expire, so stale progress cannot
 * linger forever. All WordPress I/O is injected, so unit tests
 * run without WordPress.
 *
 * The store never throws: corrupt or unreadable snapshots read
 * as null (the view degrades to "unavailable"), and failed
 * writes are fail-visible via error_log without breaking the
 * batch that produced them.
 */
final class WordPressScanProgressStore
{
    public const TRANSIENT = 'kumaro_shield_scan_progress';

    public const TTL_SECONDS = 604800;

    /**
     * @var callable
     */
    private $transient_reader;

    /**
     * @var callable
     */
    private $transient_writer;

    /**
     * @param callable|null $transient_reader Receives the transient name; returns mixed.
     * @param callable|null $transient_writer Receives (name, value, ttl); returns bool.
     */
    public function __construct(?callable $transient_reader = null, ?callable $transient_writer = null)
    {
        $this->transient_reader = $transient_reader ?? static function (string $name) {
            return function_exists('get_transient') ? get_transient($name) : false;
        };

        $this->transient_writer = $transient_writer ?? static function (string $name, $value, int $ttl): bool {
            if (!function_exists('set_transient')) {
                return false;
            }

            return set_transient($name, $value) !== false;
        };
    }

    public function read(): ?ScanProgressSnapshot
    {
        try {
            $stored = call_user_func($this->transient_reader, self::TRANSIENT);
        } catch (\Throwable $exception) {
            return null;
        }

        if (!is_array($stored)) {
            return null;
        }

        try {
            return ScanProgressSnapshot::from_array($stored);
        } catch (\Throwable $exception) {
            return null;
        }
    }

    public function write(ScanProgressSnapshot $snapshot): void
    {
        try {
            $written = call_user_func($this->transient_writer, self::TRANSIENT, $snapshot->to_array(), self::TTL_SECONDS);
        } catch (\Throwable $exception) {
            error_log('Kumaro Shield: scan progress could not be stored.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); lost scan progress must stay visible, never silent.

            return;
        }

        if ($written !== true) {
            error_log('Kumaro Shield: scan progress could not be stored.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); lost scan progress must stay visible, never silent.
        }
    }
}
