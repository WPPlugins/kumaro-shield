<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Acknowledgement outcome (M5.9 foundation).
 *
 * The durable finding truth plus whether the audit event was
 * recorded: audit degradation is visible to the caller but
 * never rolls back the acknowledgement itself.
 */
final class FindingAcknowledgement
{
    /**
     * @var Finding
     */
    private $finding;

    /**
     * @var bool
     */
    private $audit_recorded;

    private function __construct()
    {
    }

    public static function create(Finding $finding, bool $audit_recorded): self
    {
        $instance = new self();
        $instance->finding        = $finding;
        $instance->audit_recorded = $audit_recorded;

        return $instance;
    }

    public function finding(): Finding
    {
        return $this->finding;
    }

    public function audit_recorded(): bool
    {
        return $this->audit_recorded;
    }
}
