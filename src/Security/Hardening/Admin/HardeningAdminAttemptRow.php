<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Support\Identifier;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationCase;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryAnalysis;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolution;

/**
 * Immutable incomplete-attempt admin row (M4.8 administration).
 *
 * One STARTED journal entry with its fresh recovery analysis
 * (null when analysis degraded for this row — never a reason
 * to drop the row), its governance resolution if recorded,
 * its manual remediation case if tracked, and its view-only
 * attention level. Carries no before-state values: rows
 * expose codes and labels only, so raw configuration can
 * never leak through this view.
 */
final class HardeningAdminAttemptRow
{
    public const MAX_TITLE_LENGTH = 120;

    /**
     * @var string
     */
    private $journal_id;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string
     */
    private $control_title;

    /**
     * @var \DateTimeImmutable UTC attempt start.
     */
    private $started_at;

    /**
     * @var string
     */
    private $desired_state_code;

    /**
     * @var HardeningRecoveryAnalysis|null
     */
    private $analysis;

    /**
     * @var HardeningRecoveryResolution|null
     */
    private $resolution;

    /**
     * @var HardeningManualRemediationCase|null
     */
    private $manual_case;

    /**
     * @var string
     */
    private $attention;

    private function __construct(
        string $journal_id,
        string $control_id,
        string $control_title,
        \DateTimeImmutable $started_at,
        string $desired_state_code,
        ?HardeningRecoveryAnalysis $analysis,
        ?HardeningRecoveryResolution $resolution,
        ?HardeningManualRemediationCase $manual_case,
        string $attention
    ) {
        $this->journal_id         = $journal_id;
        $this->control_id         = $control_id;
        $this->control_title      = $control_title;
        $this->started_at         = $started_at;
        $this->desired_state_code = $desired_state_code;
        $this->analysis           = $analysis;
        $this->resolution         = $resolution;
        $this->manual_case        = $manual_case;
        $this->attention          = $attention;
    }

    /**
     * @throws \InvalidArgumentException When identities disagree, values are unbounded, or the level is unknown.
     */
    public static function create(
        string $journal_id,
        string $control_id,
        string $control_title,
        \DateTimeImmutable $started_at,
        string $desired_state_code,
        ?HardeningRecoveryAnalysis $analysis,
        ?HardeningRecoveryResolution $resolution,
        ?HardeningManualRemediationCase $manual_case,
        string $attention
    ): self {
        HardeningJournalId::assert_valid($journal_id);
        Identifier::assert_valid($control_id, 'hardening attempt control identifier');

        if ($control_title === '' || strlen($control_title) > self::MAX_TITLE_LENGTH) {
            throw new \InvalidArgumentException(
                'Hardening attempt control title must be 1-120 characters.'
            );
        }

        if ($desired_state_code === '' || strlen($desired_state_code) > 120) {
            throw new \InvalidArgumentException(
                'Hardening attempt desired state code must be 1-120 characters.'
            );
        }

        if (!HardeningAttention::is_valid($attention)) {
            throw new \InvalidArgumentException(
                sprintf('Unknown hardening attention level "%s".', $attention) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($analysis !== null && $analysis->journal_id() !== $journal_id) {
            throw new \InvalidArgumentException(
                'Hardening attempt analysis belongs to a different journal entry.'
            );
        }

        if ($resolution !== null && $resolution->journal_id() !== $journal_id) {
            throw new \InvalidArgumentException(
                'Hardening attempt resolution belongs to a different journal entry.'
            );
        }

        if ($manual_case !== null
            && $resolution !== null
            && $manual_case->resolution_id() !== $resolution->resolution_id()
        ) {
            throw new \InvalidArgumentException(
                'Hardening attempt manual case belongs to a different governance resolution.'
            );
        }

        return new self(
            $journal_id,
            $control_id,
            $control_title,
            $started_at->setTimezone(new \DateTimeZone('UTC')),
            $desired_state_code,
            $analysis,
            $resolution,
            $manual_case,
            $attention
        );
    }

    public function journal_id(): string
    {
        return $this->journal_id;
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function control_title(): string
    {
        return $this->control_title;
    }

    public function started_at(): \DateTimeImmutable
    {
        return $this->started_at;
    }

    public function desired_state_code(): string
    {
        return $this->desired_state_code;
    }

    public function analysis(): ?HardeningRecoveryAnalysis
    {
        return $this->analysis;
    }

    public function resolution(): ?HardeningRecoveryResolution
    {
        return $this->resolution;
    }

    public function manual_case(): ?HardeningManualRemediationCase
    {
        return $this->manual_case;
    }

    public function attention(): string
    {
        return $this->attention;
    }
}
