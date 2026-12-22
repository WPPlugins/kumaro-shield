<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded automation classification (M7.6).
 *
 * Intelligence, not authority: every class — including
 * ABUSIVE_AUTOMATION — carries zero response authority
 * (no refuse, no slowdown, no interactive proof, no rate
 * response). Classes describe resemblance across the six
 * evidence families; the corroboration trail (families +
 * reasons + versions) lets any operator reproduce WHY
 * without seeing any request payload.
 *
 * AUTOMATION IS NOT A VERDICT, structurally: no field here
 * can express hostility toward an actor, and none can
 * express response. CLASSIFICATION != REPUTATION (no
 * history, no numeric grading — M7.7's job) and !=
 * ENFORCEMENT (no gate consumes this yet).
 */
final class AutomationClassification
{
    public const INSUFFICIENT_EVIDENCE      = 'insufficient_evidence';
    public const LIKELY_HUMAN_OR_INTERACTIVE = 'likely_human_or_interactive';
    public const EXPECTED_AUTOMATION        = 'expected_automation';
    public const GENERIC_AUTOMATION         = 'generic_automation';
    public const PROBING_AUTOMATION         = 'probing_automation';
    public const ABUSIVE_AUTOMATION         = 'abusive_automation';

    public const CONFIDENCE_LOW    = 'low';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_HIGH   = 'high';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::INSUFFICIENT_EVIDENCE,
        self::LIKELY_HUMAN_OR_INTERACTIVE,
        self::EXPECTED_AUTOMATION,
        self::GENERIC_AUTOMATION,
        self::PROBING_AUTOMATION,
        self::ABUSIVE_AUTOMATION,
    ];

    /**
     * @var string
     */
    private $class;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var array<int,string> Contributing families, sorted.
     */
    private $families;

    /**
     * @var array<int,string>
     */
    private $reasons;

    /**
     * @var bool
     */
    private $degraded;

    /**
     * @var bool
     */
    private $privileged;

    /**
     * @param array<int,string> $families
     * @param array<int,string> $reasons
     */
    private function __construct(
        string $class,
        string $confidence,
        array $families,
        array $reasons,
        bool $degraded,
        bool $privileged
    ) {
        $this->class       = $class;
        $this->confidence  = $confidence;
        $this->families    = $families;
        $this->reasons     = $reasons;
        $this->degraded    = $degraded;
        $this->privileged  = $privileged;
    }

    /**
     * @param mixed $class
     * @param mixed $confidence
     * @param mixed $families Closed family names (deduped, sorted, capped).
     * @param mixed $reasons Closed reason codes (deduped, capped).
     * @param mixed $degraded
     * @param mixed $privileged
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create($class, $confidence, $families, $reasons, $degraded = false, $privileged = false): self
    {
        if (!is_string($class) || !in_array($class, self::ALL, true)) {
            throw new \InvalidArgumentException('Automation classification is not recognized.');
        }

        if (!is_string($confidence)
            || !in_array($confidence, [self::CONFIDENCE_LOW, self::CONFIDENCE_MEDIUM, self::CONFIDENCE_HIGH], true)) {
            throw new \InvalidArgumentException('Automation confidence is not recognized.');
        }

        if (!is_array($families)) {
            throw new \InvalidArgumentException('Automation families must be an array.');
        }

        $clean_families = [];

        foreach ($families as $family) {
            if (!is_string($family) || !EvidenceFamily::is_valid($family)) {
                throw new \InvalidArgumentException('Automation evidence family is not recognized.');
            }

            if (!in_array($family, $clean_families, true)) {
                $clean_families[] = $family;
            }
        }

        sort($clean_families);

        if (count($clean_families) > count(EvidenceFamily::all())) {
            throw new \InvalidArgumentException('Automation carries too many families.');
        }

        if (!is_array($reasons)) {
            throw new \InvalidArgumentException('Automation reasons must be an array.');
        }

        $deduped = [];

        foreach ($reasons as $reason) {
            if (!is_string($reason) || !AbuseSignalReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Automation reason is not recognized.');
            }

            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }

            if (count($deduped) > AbuseSignalReason::MAX_REASONS) {
                throw new \InvalidArgumentException('Automation carries too many reasons.');
            }
        }

        return new self($class, $confidence, $clean_families, $deduped, (bool) $degraded, (bool) $privileged);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public function class(): string
    {
        return $this->class;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    /**
     * @return array<int,string> Defensive copy (already sorted).
     */
    public function families(): array
    {
        $copy = [];

        foreach ($this->families as $family) {
            $copy[] = $family;
        }

        return $copy;
    }

    /**
     * @return array<int,string> Defensive copy.
     */
    public function reasons(): array
    {
        $copy = [];

        foreach ($this->reasons as $reason) {
            $copy[] = $reason;
        }

        return $copy;
    }

    /**
     * M7.2 classifier lineage, reused (no parallel version).
     */
    public function classifier_version(): int
    {
        return AbuseVersions::CLASSIFIER_VERSION;
    }

    public function is_degraded(): bool
    {
        return $this->degraded;
    }

    public function is_privileged(): bool
    {
        return $this->privileged;
    }

    /**
     * Bounded explainability: class, confidence, families,
     * reasons, versions, flags. No payload exists to leak.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'class'              => $this->class,
            'confidence'         => $this->confidence,
            'families'           => $this->families(),
            'reasons'            => $this->reasons(),
            'classifier_version' => $this->classifier_version(),
            'degraded'           => $this->degraded,
            'privileged'         => $this->privileged,
        ];
    }
}
