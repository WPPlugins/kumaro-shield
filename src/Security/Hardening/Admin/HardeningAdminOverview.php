<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationCase;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryAnalysis;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolution;

/**
 * Immutable hardening operations read model (M4.8 administration).
 *
 * One bounded snapshot answering the operations view: current
 * assessment summary and control rows, incomplete attempts with
 * fresh analysis plus governance and tracking state, unresolved
 * analyses for review forms, recent governance history,
 * trackable/active/terminal manual cases, presented activity
 * rows, and per-section availability flags. Prepared once by
 * the view service; renderers receive it and never call
 * repositories. Unauthorized overviews carry no data at all.
 */
final class HardeningAdminOverview
{
    /**
     * @var bool
     */
    private $authorized;

    /**
     * @var HardeningAdminSummary
     */
    private $summary;

    /**
     * @var HardeningAdminControlRow[]
     */
    private $controls;

    /**
     * @var HardeningAdminAttemptRow[]
     */
    private $attempts;

    /**
     * @var HardeningRecoveryAnalysis[]
     */
    private $unresolved_analyses;

    /**
     * @var HardeningRecoveryResolution[]
     */
    private $recent_resolutions;

    /**
     * @var HardeningRecoveryResolution[]
     */
    private $trackable_resolutions;

    /**
     * @var HardeningManualRemediationCase[]
     */
    private $active_cases;

    /**
     * @var HardeningManualRemediationCase[]
     */
    private $terminal_cases;

    /**
     * @var array<int,array{title:string,occurred_at:string,detail:string|null}>
     */
    private $activity;

    /**
     * @var bool
     */
    private $assessments_available;

    /**
     * @var bool
     */
    private $planning_available;

    /**
     * @var bool
     */
    private $journal_available;

    /**
     * @var bool
     */
    private $resolutions_available;

    /**
     * @var bool
     */
    private $manual_available;

    /**
     * @var bool
     */
    private $activity_available;

    /**
     * @param HardeningAdminControlRow[] $controls
     * @param HardeningAdminAttemptRow[] $attempts
     * @param HardeningRecoveryAnalysis[] $unresolved_analyses
     * @param HardeningRecoveryResolution[] $recent_resolutions
     * @param HardeningRecoveryResolution[] $trackable_resolutions
     * @param HardeningManualRemediationCase[] $active_cases
     * @param HardeningManualRemediationCase[] $terminal_cases
     * @param array<int,array{title:string,occurred_at:string,detail:string|null}> $activity
     */
    private function __construct(
        bool $authorized,
        HardeningAdminSummary $summary,
        array $controls,
        array $attempts,
        array $unresolved_analyses,
        array $recent_resolutions,
        array $trackable_resolutions,
        array $active_cases,
        array $terminal_cases,
        array $activity,
        bool $assessments_available,
        bool $planning_available,
        bool $journal_available,
        bool $resolutions_available,
        bool $manual_available,
        bool $activity_available
    ) {
        $this->authorized            = $authorized;
        $this->summary               = $summary;
        $this->controls              = $controls;
        $this->attempts              = $attempts;
        $this->unresolved_analyses   = $unresolved_analyses;
        $this->recent_resolutions    = $recent_resolutions;
        $this->trackable_resolutions = $trackable_resolutions;
        $this->active_cases          = $active_cases;
        $this->terminal_cases        = $terminal_cases;
        $this->activity              = $activity;
        $this->assessments_available = $assessments_available;
        $this->planning_available    = $planning_available;
        $this->journal_available     = $journal_available;
        $this->resolutions_available = $resolutions_available;
        $this->manual_available      = $manual_available;
        $this->activity_available    = $activity_available;
    }

    public static function denied(): self
    {
        return new self(
            false,
            HardeningAdminSummary::empty(),
            [],
            [],
            [],
            [],
            [],
            [],
            [],
            [],
            false,
            false,
            false,
            false,
            false,
            false
        );
    }

    /**
     * @param array<mixed> $controls Control rows; each one is validated.
     * @param array<mixed> $attempts Attempt rows; each one is validated.
     * @param array<mixed> $unresolved_analyses
     * @param array<mixed> $recent_resolutions
     * @param array<mixed> $trackable_resolutions
     * @param array<mixed> $active_cases
     * @param array<mixed> $terminal_cases
     * @param array<mixed> $activity Presented rows; each one is validated.
     *
     * @throws \InvalidArgumentException When any entry has the wrong shape.
     */
    public static function create(
        HardeningAdminSummary $summary,
        array $controls,
        array $attempts,
        array $unresolved_analyses,
        array $recent_resolutions,
        array $trackable_resolutions,
        array $active_cases,
        array $terminal_cases,
        array $activity,
        bool $assessments_available,
        bool $planning_available,
        bool $journal_available,
        bool $resolutions_available,
        bool $manual_available,
        bool $activity_available
    ): self {
        foreach ($controls as $row) {
            if (!$row instanceof HardeningAdminControlRow) {
                throw new \InvalidArgumentException(
                    'Hardening overview controls must be HardeningAdminControlRow instances.'
                );
            }
        }

        foreach ($attempts as $row) {
            if (!$row instanceof HardeningAdminAttemptRow) {
                throw new \InvalidArgumentException(
                    'Hardening overview attempts must be HardeningAdminAttemptRow instances.'
                );
            }
        }

        foreach ($unresolved_analyses as $analysis) {
            if (!$analysis instanceof HardeningRecoveryAnalysis) {
                throw new \InvalidArgumentException(
                    'Hardening overview analyses must be HardeningRecoveryAnalysis instances.'
                );
            }
        }

        foreach ($recent_resolutions as $resolution) {
            if (!$resolution instanceof HardeningRecoveryResolution) {
                throw new \InvalidArgumentException(
                    'Hardening overview resolutions must be HardeningRecoveryResolution instances.'
                );
            }
        }

        foreach ($trackable_resolutions as $resolution) {
            if (!$resolution instanceof HardeningRecoveryResolution) {
                throw new \InvalidArgumentException(
                    'Hardening overview trackable resolutions must be HardeningRecoveryResolution instances.'
                );
            }
        }

        foreach ($active_cases as $case) {
            if (!$case instanceof HardeningManualRemediationCase) {
                throw new \InvalidArgumentException(
                    'Hardening overview active cases must be HardeningManualRemediationCase instances.'
                );
            }
        }

        foreach ($terminal_cases as $case) {
            if (!$case instanceof HardeningManualRemediationCase) {
                throw new \InvalidArgumentException(
                    'Hardening overview terminal cases must be HardeningManualRemediationCase instances.'
                );
            }
        }

        return new self(
            true,
            $summary,
            array_values($controls),
            array_values($attempts),
            array_values($unresolved_analyses),
            array_values($recent_resolutions),
            array_values($trackable_resolutions),
            array_values($active_cases),
            array_values($terminal_cases),
            self::clean_activity($activity),
            $assessments_available,
            $planning_available,
            $journal_available,
            $resolutions_available,
            $manual_available,
            $activity_available
        );
    }

    public function is_authorized(): bool
    {
        return $this->authorized;
    }

    public function summary(): HardeningAdminSummary
    {
        return $this->summary;
    }

    /**
     * @return HardeningAdminControlRow[]
     */
    public function controls(): array
    {
        return $this->controls;
    }

    /**
     * @return HardeningAdminAttemptRow[]
     */
    public function attempts(): array
    {
        return $this->attempts;
    }

    /**
     * @return HardeningRecoveryAnalysis[]
     */
    public function unresolved_analyses(): array
    {
        return $this->unresolved_analyses;
    }

    /**
     * @return HardeningRecoveryResolution[]
     */
    public function recent_resolutions(): array
    {
        return $this->recent_resolutions;
    }

    /**
     * @return HardeningRecoveryResolution[]
     */
    public function trackable_resolutions(): array
    {
        return $this->trackable_resolutions;
    }

    /**
     * @return HardeningManualRemediationCase[]
     */
    public function active_cases(): array
    {
        return $this->active_cases;
    }

    /**
     * @return HardeningManualRemediationCase[]
     */
    public function terminal_cases(): array
    {
        return $this->terminal_cases;
    }

    /**
     * @return array<int,array{title:string,occurred_at:string,detail:string|null}>
     */
    public function activity(): array
    {
        return $this->activity;
    }

    public function assessments_available(): bool
    {
        return $this->assessments_available;
    }

    public function planning_available(): bool
    {
        return $this->planning_available;
    }

    public function journal_available(): bool
    {
        return $this->journal_available;
    }

    public function resolutions_available(): bool
    {
        return $this->resolutions_available;
    }

    public function manual_available(): bool
    {
        return $this->manual_available;
    }

    public function activity_available(): bool
    {
        return $this->activity_available;
    }

    /**
     * Validate presented activity rows and rebuild them in the
     * precise display shape.
     *
     * @param array<mixed> $activity
     * @return array<int,array{title:string,occurred_at:string,detail:string|null}>
     *
     * @throws \InvalidArgumentException When any row has the wrong shape.
     */
    private static function clean_activity(array $activity): array
    {
        $clean = [];

        foreach ($activity as $row) {
            if (!is_array($row)
                || !isset($row['title'])
                || !is_string($row['title'])
                || $row['title'] === ''
                || !isset($row['occurred_at'])
                || !is_string($row['occurred_at'])
                || $row['occurred_at'] === ''
                || !array_key_exists('detail', $row)
                || ($row['detail'] !== null && !is_string($row['detail']))
            ) {
                throw new \InvalidArgumentException(
                    'Hardening overview activity rows must carry a title, an occurred_at instant, and a nullable detail string.'
                );
            }

            $clean[] = [
                'title'       => $row['title'],
                'occurred_at' => $row['occurred_at'],
                'detail'      => $row['detail'],
            ];
        }

        return $clean;
    }
}
