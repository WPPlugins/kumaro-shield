<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Composition;

/**
 * Immutable per-batch evaluation report (WP1-A scan composition).
 *
 * Answers "what did the evaluators do with this batch?" — entries
 * seen, observations produced, findings persisted, and every
 * degraded condition (persistence failures, evaluator faults,
 * unavailable integrity references). The batch driver persists
 * the report alongside run state so the admin scan view can
 * present degraded service honestly; a batch whose evidence
 * families were silently skipped must never read as clean.
 */
final class ScanEvaluationReport
{
    /**
     * @var int
     */
    private $entries_seen;

    /**
     * @var int
     */
    private $files_evaluated;

    /**
     * @var int
     */
    private $observations;

    /**
     * @var int
     */
    private $findings_recorded;

    /**
     * @var int
     */
    private $persistence_failures;

    /**
     * @var int
     */
    private $evaluator_failures;

    /**
     * @var string Core reference status for this batch.
     */
    private $core_reference_status;

    /**
     * @var int
     */
    private $components_total;

    /**
     * @var int
     */
    private $components_with_reference;

    /**
     * @var int
     */
    private $components_unsupported;

    private function __construct()
    {
    }

    /**
     * @throws \InvalidArgumentException On negative counters.
     */
    public static function create(
        int $entries_seen,
        int $files_evaluated,
        int $observations,
        int $findings_recorded,
        int $persistence_failures,
        int $evaluator_failures,
        string $core_reference_status,
        int $components_total,
        int $components_with_reference,
        int $components_unsupported
    ): self {
        foreach (
            [
                'entries_seen'              => $entries_seen,
                'files_evaluated'           => $files_evaluated,
                'observations'              => $observations,
                'findings_recorded'         => $findings_recorded,
                'persistence_failures'      => $persistence_failures,
                'evaluator_failures'        => $evaluator_failures,
                'components_total'          => $components_total,
                'components_with_reference' => $components_with_reference,
                'components_unsupported'    => $components_unsupported,
            ] as $name => $value
        ) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Scan evaluation counters must be non-negative.');
            }
        }

        if ($core_reference_status === '' || strpos($core_reference_status, "\0") !== false) {
            throw new \InvalidArgumentException('Core reference status must be non-empty and NUL-free.');
        }

        $instance                              = new self();
        $instance->entries_seen                = $entries_seen;
        $instance->files_evaluated             = $files_evaluated;
        $instance->observations                = $observations;
        $instance->findings_recorded           = $findings_recorded;
        $instance->persistence_failures        = $persistence_failures;
        $instance->evaluator_failures          = $evaluator_failures;
        $instance->core_reference_status       = $core_reference_status;
        $instance->components_total            = $components_total;
        $instance->components_with_reference   = $components_with_reference;
        $instance->components_unsupported      = $components_unsupported;

        return $instance;
    }

    public static function empty(string $core_reference_status): self
    {
        return self::create(0, 0, 0, 0, 0, 0, $core_reference_status, 0, 0, 0);
    }

    /**
     * Rehydrate a persisted report. Strict: malformed stored data
     * throws so the store can degrade to "unavailable" instead of
     * presenting corrupt progress.
     *
     * @param array<mixed> $data
     *
     * @throws \InvalidArgumentException On malformed reports.
     */
    public static function from_array(array $data): self
    {
        $get_int = static function ($value): ?int {
            return is_int($value) ? $value : null;
        };

        $entries_seen   = $get_int(isset($data['entries_seen']) ? $data['entries_seen'] : null);
        $files          = $get_int(isset($data['files_evaluated']) ? $data['files_evaluated'] : null);
        $observations   = $get_int(isset($data['observations']) ? $data['observations'] : null);
        $recorded       = $get_int(isset($data['findings_recorded']) ? $data['findings_recorded'] : null);
        $persist_fails  = $get_int(isset($data['persistence_failures']) ? $data['persistence_failures'] : null);
        $eval_fails     = $get_int(isset($data['evaluator_failures']) ? $data['evaluator_failures'] : null);
        $total          = $get_int(isset($data['components_total']) ? $data['components_total'] : null);
        $with_reference = $get_int(isset($data['components_with_reference']) ? $data['components_with_reference'] : null);
        $unsupported    = $get_int(isset($data['components_unsupported']) ? $data['components_unsupported'] : null);
        $core_status    = isset($data['core_reference_status']) ? $data['core_reference_status'] : null;

        if ($entries_seen === null
            || $files === null
            || $observations === null
            || $recorded === null
            || $persist_fails === null
            || $eval_fails === null
            || $total === null
            || $with_reference === null
            || $unsupported === null
            || !is_string($core_status)
        ) {
            throw new \InvalidArgumentException('Scan evaluation report shape is malformed.');
        }

        return self::create(
            $entries_seen,
            $files,
            $observations,
            $recorded,
            $persist_fails,
            $eval_fails,
            $core_status,
            $total,
            $with_reference,
            $unsupported
        );
    }

    public function entries_seen(): int
    {
        return $this->entries_seen;
    }

    public function files_evaluated(): int
    {
        return $this->files_evaluated;
    }

    public function observations(): int
    {
        return $this->observations;
    }

    public function findings_recorded(): int
    {
        return $this->findings_recorded;
    }

    public function persistence_failures(): int
    {
        return $this->persistence_failures;
    }

    public function evaluator_failures(): int
    {
        return $this->evaluator_failures;
    }

    public function core_reference_status(): string
    {
        return $this->core_reference_status;
    }

    public function core_reference_available(): bool
    {
        return $this->core_reference_status === 'available';
    }

    public function components_total(): int
    {
        return $this->components_total;
    }

    public function components_with_reference(): int
    {
        return $this->components_with_reference;
    }

    public function components_unsupported(): int
    {
        return $this->components_unsupported;
    }

    /**
     * True when evidence was plausibly lost or an evidence family
     * was skipped: failed finding writes, faulted evaluators, or
     * an unavailable core reference. Unsupported component
     * references are routine (custom code) and never degrade.
     */
    public function degraded(): bool
    {
        return $this->persistence_failures > 0
            || $this->evaluator_failures > 0
            || !$this->core_reference_available();
    }

    /**
     * @return array<string,int|string>
     */
    public function to_array(): array
    {
        return [
            'entries_seen'              => $this->entries_seen,
            'files_evaluated'           => $this->files_evaluated,
            'observations'              => $this->observations,
            'findings_recorded'         => $this->findings_recorded,
            'persistence_failures'      => $this->persistence_failures,
            'evaluator_failures'        => $this->evaluator_failures,
            'core_reference_status'     => $this->core_reference_status,
            'components_total'          => $this->components_total,
            'components_with_reference' => $this->components_with_reference,
            'components_unsupported'    => $this->components_unsupported,
        ];
    }
}
