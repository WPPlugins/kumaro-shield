<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

/**
 * Immutable hardening assessment summary (M4.8 administration).
 *
 * Bounded counts over the explicit control catalog: how many
 * controls exist and how many currently report each status.
 * Deliberately not a score — there is no "100% secure", no
 * grade, and no blended metric. A renderer may phrase the
 * compliant count precisely ("N of M hardening controls
 * currently compliant") and nothing stronger.
 */
final class HardeningAdminSummary
{
    /**
     * @var int
     */
    private $total_controls;

    /**
     * @var int
     */
    private $compliant;

    /**
     * @var int
     */
    private $non_compliant;

    /**
     * @var int
     */
    private $indeterminate;

    /**
     * @var int
     */
    private $unsupported;

    private function __construct(
        int $total_controls,
        int $compliant,
        int $non_compliant,
        int $indeterminate,
        int $unsupported
    ) {
        $this->total_controls = $total_controls;
        $this->compliant      = $compliant;
        $this->non_compliant  = $non_compliant;
        $this->indeterminate  = $indeterminate;
        $this->unsupported    = $unsupported;
    }

    /**
     * @throws \InvalidArgumentException When any count is negative or the parts do not sum to the total.
     */
    public static function create(
        int $total_controls,
        int $compliant,
        int $non_compliant,
        int $indeterminate,
        int $unsupported
    ): self {
        foreach (
            [
                'total_controls' => $total_controls,
                'compliant'      => $compliant,
                'non_compliant'  => $non_compliant,
                'indeterminate'  => $indeterminate,
                'unsupported'    => $unsupported,
            ] as $name => $value
        ) {
            if ($value < 0) {
                throw new \InvalidArgumentException(
                    sprintf('Hardening summary count "%s" must not be negative.', $name) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        if ($compliant + $non_compliant + $indeterminate + $unsupported !== $total_controls) {
            throw new \InvalidArgumentException(
                'Hardening summary status counts must sum to the total control count.'
            );
        }

        return new self($total_controls, $compliant, $non_compliant, $indeterminate, $unsupported);
    }

    public static function empty(): self
    {
        return new self(0, 0, 0, 0, 0);
    }

    public function total_controls(): int
    {
        return $this->total_controls;
    }

    public function compliant(): int
    {
        return $this->compliant;
    }

    public function non_compliant(): int
    {
        return $this->non_compliant;
    }

    public function indeterminate(): int
    {
        return $this->indeterminate;
    }

    public function unsupported(): int
    {
        return $this->unsupported;
    }
}
