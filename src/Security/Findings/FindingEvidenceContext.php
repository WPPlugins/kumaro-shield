<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Evidence context for finding adapters (M5.9 foundation).
 *
 * Scanner observations deliberately do not carry every identity
 * input a finding needs: set versions travel on accumulator
 * results (not observations), and component/core reference
 * identity lives with the manifest (not the observation). The
 * orchestration layer supplies those here, so adapters stay pure
 * functions of (observation, context) with no hidden inputs.
 *
 * evidence_version examples: `m5.7-v1` (signature set),
 * `m5.8-v1` (heuristic set), `core:6.8.2:en_US` (core
 * reference identity), `component:plugin:akismet:5.3` (component
 * reference identity). Component coordinates are explicit
 * fields (never parsed out of the version string).
 */
final class FindingEvidenceContext
{
    public const MAX_COMPONENT_FIELD_LENGTH = 128;

    /**
     * @var string
     */
    private $evidence_version;

    /**
     * @var string|null
     */
    private $component_type;

    /**
     * @var string|null
     */
    private $component_slug;

    /**
     * @var string|null
     */
    private $component_version;

    private function __construct()
    {
    }

    /**
     * @throws \InvalidArgumentException On malformed context.
     */
    public static function create(
        string $evidence_version,
        ?string $component_type = null,
        ?string $component_slug = null,
        ?string $component_version = null
    ): self {
        if ($evidence_version === ''
            || strlen($evidence_version) > FindingCandidate::MAX_EVIDENCE_VERSION_LEN
            || strpos($evidence_version, "\0") !== false) {
            throw new \InvalidArgumentException('Evidence version must be bounded and NUL-free.');
        }

        foreach (['component_type' => $component_type, 'component_slug' => $component_slug, 'component_version' => $component_version] as $name => $value) {
            if ($value !== null
                && ($value === ''
                    || strlen($value) > self::MAX_COMPONENT_FIELD_LENGTH
                    || strpos($value, "\0") !== false)) {
                throw new \InvalidArgumentException('Component ' . $name . ' must be bounded or null.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }
        }

        $instance = new self();
        $instance->evidence_version  = $evidence_version;
        $instance->component_type    = $component_type;
        $instance->component_slug    = $component_slug;
        $instance->component_version = $component_version;

        return $instance;
    }

    public function evidence_version(): string
    {
        return $this->evidence_version;
    }

    /**
     * @return string|null
     */
    public function component_type()
    {
        return $this->component_type;
    }

    /**
     * @return string|null
     */
    public function component_slug()
    {
        return $this->component_slug;
    }

    /**
     * @return string|null
     */
    public function component_version()
    {
        return $this->component_version;
    }
}
