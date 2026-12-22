<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * One batch execution outcome (M5.3 foundation).
 *
 * Operational state, never a malware verdict: the post-batch run
 * status, the continuation cursor (array form, null when terminal),
 * factual batch counters, and bounded reason codes. Factual
 * counters only — never a fake percentage.
 */
final class ScanBatchResult
{
    /**
     * @var string
     */
    private $scan_id;

    /**
     * @var string Run status after this batch, or 'unknown' when the
     *   run itself was never found.
     */
    private $run_status;

    /**
     * @var array<string,mixed>|null
     */
    private $next_cursor;

    /**
     * @var array<string,int>
     */
    private $batch;

    /**
     * @var string|null
     */
    private $limit_reason;

    /**
     * @var string|null
     */
    private $failure_code;

    /**
     * @var int
     */
    private $state_version;

    /**
     * @var int
     */
    private $batch_count;

    /**
     * @var int
     */
    private $duration_seconds;

    /**
     * @param array<string,mixed>|null $next_cursor
     * @param array<array-key,mixed>   $batch emitted, directories,
     *   symlinks, unsafe, unreadable, disappeared, depth_cut.
     *
     * @throws ScanRunException On malformed result data.
     */
    public function __construct(
        string $scan_id,
        string $run_status,
        ?array $next_cursor,
        array $batch,
        ?string $limit_reason,
        ?string $failure_code,
        int $state_version,
        int $batch_count,
        int $duration_seconds
    ) {
        ScanId::assert_valid($scan_id);

        if ($run_status === '') {
            throw new ScanRunException('Batch result status must not be empty.');
        }

        $keys        = ['emitted', 'directories', 'symlinks', 'unsafe', 'unreadable', 'disappeared', 'depth_cut'];
        $clean_batch = [];

        foreach ($keys as $key) {
            if (!array_key_exists($key, $batch)) {
                throw new ScanRunException('Malformed batch counters.');
            }

            $value = $batch[$key];

            if (!is_int($value) || $value < 0) {
                throw new ScanRunException('Malformed batch counters.');
            }

            $clean_batch[$key] = $value;
        }

        if ($state_version < 0 || $batch_count < 0 || $duration_seconds < 0) {
            throw new ScanRunException('Malformed batch accounting.');
        }

        $this->scan_id          = $scan_id;
        $this->run_status       = $run_status;
        $this->next_cursor      = $next_cursor;
        $this->batch            = $clean_batch;
        $this->limit_reason     = $limit_reason;
        $this->failure_code     = $failure_code;
        $this->state_version    = $state_version;
        $this->batch_count      = $batch_count;
        $this->duration_seconds = $duration_seconds;
    }

    public static function rejected(string $scan_id, string $run_status, string $failure_code, int $state_version): self
    {
        return new self(
            $scan_id,
            $run_status,
            null,
            [
                'emitted'     => 0,
                'directories' => 0,
                'symlinks'    => 0,
                'unsafe'      => 0,
                'unreadable'  => 0,
                'disappeared' => 0,
                'depth_cut'   => 0,
            ],
            null,
            $failure_code,
            $state_version,
            0,
            0
        );
    }

    public function scan_id(): string
    {
        return $this->scan_id;
    }

    public function run_status(): string
    {
        return $this->run_status;
    }

    /**
     * @return array<string,mixed>|null
     */
    public function next_cursor(): ?array
    {
        return $this->next_cursor;
    }

    /**
     * @return array<string,int>
     */
    public function batch(): array
    {
        return $this->batch;
    }

    public function limit_reason(): ?string
    {
        return $this->limit_reason;
    }

    public function failure_code(): ?string
    {
        return $this->failure_code;
    }

    public function state_version(): int
    {
        return $this->state_version;
    }

    public function batch_count(): int
    {
        return $this->batch_count;
    }

    public function duration_seconds(): int
    {
        return $this->duration_seconds;
    }

    public function is_terminal(): bool
    {
        return $this->run_status !== ScanRunStatus::QUEUED
            && $this->run_status !== ScanRunStatus::RUNNING
            && $this->run_status !== ScanRunStatus::PAUSED;
    }
}
