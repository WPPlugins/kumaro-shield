<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

use Kumaro\Shield\Security\Scanner\Composition\ScanEvaluationReport;

/**
 * Immutable last-batch scan summary (WP1-A progress presentation).
 *
 * The batch observer persists one snapshot per executed batch so
 * the admin scan view can present status, progress, and degraded
 * service without re-reading evaluator state (which lives only
 * in the batch process). Terminal snapshots linger as the "last
 * scan" summary until the next run starts.
 */
final class ScanProgressSnapshot
{
    /**
     * @var string
     */
    private $run_id;

    /**
     * @var string
     */
    private $status;

    /**
     * @var int
     */
    private $entries;

    /**
     * @var int
     */
    private $directories;

    /**
     * @var int
     */
    private $batch_count;

    /**
     * @var string|null
     */
    private $failure_code;

    /**
     * @var string|null
     */
    private $limit_reason;

    /**
     * @var array<string,int|string>
     */
    private $report;

    /**
     * @var int
     */
    private $updated_at;

    private function __construct()
    {
    }

    /**
     * @param array<string,int|string> $report ScanEvaluationReport::to_array() shape.
     *
     * @throws ScanRunException On bad run IDs.
     * @throws \InvalidArgumentException On malformed summaries.
     */
    public static function create(
        string $run_id,
        string $status,
        int $entries,
        int $directories,
        int $batch_count,
        ?string $failure_code,
        ?string $limit_reason,
        array $report,
        int $updated_at
    ): self {
        ScanId::assert_valid($run_id);

        if (!ScanRunStatus::is_valid($status)) {
            throw new \InvalidArgumentException('Scan snapshot status is unknown.');
        }

        foreach (['entries' => $entries, 'directories' => $directories, 'batch_count' => $batch_count] as $value) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Scan snapshot counters must be non-negative.');
            }
        }

        foreach (['failure_code' => $failure_code, 'limit_reason' => $limit_reason] as $value) {
            if ($value !== null && ($value === '' || strpos($value, "\0") !== false)) {
                throw new \InvalidArgumentException('Scan snapshot codes must be bounded or null.');
            }
        }

        if ($updated_at < 0) {
            throw new \InvalidArgumentException('Scan snapshot timestamp must be non-negative.');
        }

        // Reports validate themselves: a malformed report is a
        // caller bug, never a stored half-summary.
        ScanEvaluationReport::from_array($report);

        $instance                = new self();
        $instance->run_id        = $run_id;
        $instance->status        = $status;
        $instance->entries       = $entries;
        $instance->directories   = $directories;
        $instance->batch_count   = $batch_count;
        $instance->failure_code  = $failure_code;
        $instance->limit_reason  = $limit_reason;
        $instance->report        = $report;
        $instance->updated_at    = $updated_at;

        return $instance;
    }

    /**
     * @param array<mixed> $data
     *
     * @throws ScanRunException On bad run IDs.
     * @throws \InvalidArgumentException On malformed summaries.
     */
    public static function from_array(array $data): self
    {
        $get_string = static function ($value): ?string {
            return is_string($value) ? $value : null;
        };

        $get_int = static function ($value): ?int {
            return is_int($value) ? $value : null;
        };

        $run_id      = $get_string(isset($data['run_id']) ? $data['run_id'] : null);
        $status      = $get_string(isset($data['status']) ? $data['status'] : null);
        $entries     = $get_int(isset($data['entries']) ? $data['entries'] : null);
        $directories = $get_int(isset($data['directories']) ? $data['directories'] : null);
        $batch_count = $get_int(isset($data['batch_count']) ? $data['batch_count'] : null);
        $updated_at  = $get_int(isset($data['updated_at']) ? $data['updated_at'] : null);
        $report      = isset($data['report']) && is_array($data['report']) ? $data['report'] : null;

        $failure_code = array_key_exists('failure_code', $data) ? $data['failure_code'] : null;
        $limit_reason = array_key_exists('limit_reason', $data) ? $data['limit_reason'] : null;

        if ($run_id === null
            || $status === null
            || $entries === null
            || $directories === null
            || $batch_count === null
            || $updated_at === null
            || $report === null
            || ($failure_code !== null && !is_string($failure_code))
            || ($limit_reason !== null && !is_string($limit_reason))
        ) {
            throw new \InvalidArgumentException('Scan snapshot shape is malformed.');
        }

        foreach ($report as $key => $value) {
            if (!is_string($key) || (!is_int($value) && !is_string($value))) {
                throw new \InvalidArgumentException('Scan snapshot report shape is malformed.');
            }
        }

        return self::create(
            $run_id,
            $status,
            $entries,
            $directories,
            $batch_count,
            $failure_code,
            $limit_reason,
            $report,
            $updated_at
        );
    }

    public function run_id(): string
    {
        return $this->run_id;
    }

    public function short_run_id(): string
    {
        return substr($this->run_id, 0, 8);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function entries(): int
    {
        return $this->entries;
    }

    public function directories(): int
    {
        return $this->directories;
    }

    public function batch_count(): int
    {
        return $this->batch_count;
    }

    public function failure_code(): ?string
    {
        return $this->failure_code;
    }

    public function limit_reason(): ?string
    {
        return $this->limit_reason;
    }

    /**
     * @return array<string,int|string>
     */
    public function report(): array
    {
        return $this->report;
    }

    public function report_object(): ScanEvaluationReport
    {
        return ScanEvaluationReport::from_array($this->report);
    }

    public function updated_at(): int
    {
        return $this->updated_at;
    }

    public function degraded(): bool
    {
        return $this->status === ScanRunStatus::FAILED || $this->report_object()->degraded();
    }

    /**
     * @return array<string,mixed>
     */
    public function to_array(): array
    {
        return [
            'run_id'      => $this->run_id,
            'status'      => $this->status,
            'entries'     => $this->entries,
            'directories' => $this->directories,
            'batch_count' => $this->batch_count,
            'failure_code' => $this->failure_code,
            'limit_reason' => $this->limit_reason,
            'report'      => $this->report,
            'updated_at'  => $this->updated_at,
        ];
    }
}
