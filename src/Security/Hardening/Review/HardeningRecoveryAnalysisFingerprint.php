<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryAnalysis;

/**
 * Deterministic recovery-analysis fingerprint (M4.6 governance).
 *
 * Identifies exactly which analysis an administrator
 * reviewed, so a disposition is never persisted from stale
 * UI state. Covers the machine fields that define the
 * verdict — journal, control, classification, live and
 * desired codes, both comparisons, eligibility, explanation —
 * and nothing else: no timestamps (identical analyses stay
 * identical), no secrets, no raw state, no serialization.
 * Canonical pipe-joined form hashed with SHA-256.
 */
final class HardeningRecoveryAnalysisFingerprint
{
    /**
     * Fingerprint shape: 64 lowercase hex characters (SHA-256).
     */
    public const PATTERN = '/^[0-9a-f]{64}$/';

    /**
     * @var string
     */
    private $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    public static function from_analysis(HardeningRecoveryAnalysis $analysis): self
    {
        return self::from_parts(
            $analysis->journal_id(),
            $analysis->control_id(),
            $analysis->classification()->value(),
            $analysis->current_state_code(),
            $analysis->desired_state_code(),
            $analysis->before_state_match(),
            $analysis->desired_state_match(),
            $analysis->eligibility()->value(),
            $analysis->explanation_code()
        );
    }

    public static function from_parts(
        string $journal_id,
        string $control_id,
        string $classification,
        string $current_state_code,
        string $desired_state_code,
        bool $before_state_match,
        bool $desired_state_match,
        string $eligibility,
        string $explanation_code
    ): self {
        $canonical = implode('|', [
            'v1',
            $journal_id,
            $control_id,
            $classification,
            $current_state_code,
            $desired_state_code,
            $before_state_match ? '1' : '0',
            $desired_state_match ? '1' : '0',
            $eligibility,
            $explanation_code,
        ]);

        return new self(hash('sha256', $canonical));
    }

    /**
     * @throws \InvalidArgumentException When the value is not a fingerprint.
     */
    public static function from_string(string $value): self
    {
        self::assert_valid($value);

        return new self($value);
    }

    /**
     * @throws \InvalidArgumentException When the fingerprint is malformed.
     */
    public static function assert_valid(string $value): void
    {
        if (preg_match(self::PATTERN, $value) !== 1) {
            throw new \InvalidArgumentException(
                'Invalid recovery analysis fingerprint. Expected 64 lowercase hex characters.'
            );
        }
    }

    public function value(): string
    {
        return $this->value;
    }

    public function equals(HardeningRecoveryAnalysisFingerprint $other): bool
    {
        return $this->value === $other->value;
    }
}
