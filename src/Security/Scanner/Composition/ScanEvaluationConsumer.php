<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Composition;

use Kumaro\Shield\Security\Findings\FindingEvidenceContext;
use Kumaro\Shield\Security\Findings\FindingService;
use Kumaro\Shield\Security\Scanner\Component\ComponentRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\PathNormalizer;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Heuristic\HeuristicEvaluator;
use Kumaro\Shield\Security\Scanner\Integrity\ComponentFileHasher;
use Kumaro\Shield\Security\Scanner\Integrity\ComponentIntegrityEvaluator;
use Kumaro\Shield\Security\Scanner\Integrity\ComponentIntegrityObservation;
use Kumaro\Shield\Security\Scanner\Integrity\CoreIntegrityEvaluator;
use Kumaro\Shield\Security\Scanner\Integrity\CoreIntegrityObservation;
use Kumaro\Shield\Security\Scanner\Integrity\FileHasher;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Placement\PlacementEvaluator;
use Kumaro\Shield\Security\Scanner\Reference\ComponentReferenceManifest;
use Kumaro\Shield\Security\Scanner\Reference\CoreChecksumManifest as ReferenceCoreManifest;
use Kumaro\Shield\Security\Scanner\Run\ScanId;
use Kumaro\Shield\Security\Scanner\Signature\SignatureContentReader;
use Kumaro\Shield\Security\Scanner\Signature\SignatureEvaluator;

/**
 * Per-batch scan evaluation consumer (WP1-A composition root).
 *
 * The missing link between inventory batches and the finding
 * store: one instance per batch, invoked once per inventory
 * entry by the runner's `$emit` seam. Fans each entry out to
 * the qualified evaluators — signature, heuristic, placement,
 * core integrity, component integrity — and persists every
 * reviewable observation through the finding service.
 *
 * Failure contract: entry-level trouble (faulted evaluators,
 * failed finding writes) is counted in the batch report and
 * surfaces once via error_log — it never throws, so one bad
 * entry cannot CALLBACK_FAILED a whole run. Constructor
 * arguments are caller bugs and throw eagerly instead.
 *
 * MATCHED integrity outcomes carry no reviewable evidence and
 * are skipped before recording (the adapters map them to null
 * anyway); skipping saves a repository round-trip per file.
 */
final class ScanEvaluationConsumer
{
    /**
     * @var SignatureEvaluator
     */
    private $signatures;

    /**
     * @var HeuristicEvaluator
     */
    private $heuristics;

    /**
     * @var PlacementEvaluator
     */
    private $placement;

    /**
     * @var CoreIntegrityEvaluator
     */
    private $core_integrity;

    /**
     * @var ComponentIntegrityEvaluator
     */
    private $component_integrity;

    /**
     * @var SignatureContentReader
     */
    private $content;

    /**
     * @var FileHasher
     */
    private $file_hasher;

    /**
     * @var ComponentFileHasher
     */
    private $component_hasher;

    /**
     * @var FilesystemReader
     */
    private $reader;

    /**
     * @var ScanRoot
     */
    private $root;

    /**
     * @var ReferenceCoreManifest|null Null when the core reference
     *     is unavailable: core integrity is skipped for the batch
     *     and reported, never faked.
     */
    private $core_manifest;

    /**
     * @var string
     */
    private $core_reference_status;

    /**
     * @var FindingEvidenceContext
     */
    private $core_context;

    /**
     * @var array<int,array{prefix:string,manifest:ComponentReferenceManifest,root:ComponentRoot,context:FindingEvidenceContext}>
     */
    private $component_entries;

    /**
     * @var int
     */
    private $components_total;

    /**
     * @var int
     */
    private $components_unsupported;

    /**
     * @var FindingService
     */
    private $findings;

    /**
     * @var string
     */
    private $run_id;

    /**
     * @var FindingEvidenceContext
     */
    private $signature_context;

    /**
     * @var FindingEvidenceContext
     */
    private $heuristic_context;

    /**
     * @var FindingEvidenceContext
     */
    private $placement_context;

    /**
     * @var int
     */
    private $max_file_bytes;

    /**
     * @var int
     */
    private $entries_seen = 0;

    /**
     * @var int
     */
    private $files_evaluated = 0;

    /**
     * @var int
     */
    private $observations = 0;

    /**
     * @var int
     */
    private $findings_recorded = 0;

    /**
     * @var int
     */
    private $persistence_failures = 0;

    /**
     * @var int
     */
    private $evaluator_failures = 0;

    /**
     * @var bool
     */
    private $degradation_logged = false;

    /**
     * @param ReferenceCoreManifest|null $core_manifest
     * @param array<int,mixed> $component_entries Each entry is
     *     ['prefix' => string, 'manifest' => ComponentReferenceManifest,
     *     'root' => ComponentRoot, 'context' => FindingEvidenceContext].
     *
     * @throws \InvalidArgumentException On malformed wiring.
     * @throws \Kumaro\Shield\Security\Scanner\Run\ScanRunException On bad run IDs.
     */
    public function __construct(
        SignatureEvaluator $signatures,
        HeuristicEvaluator $heuristics,
        PlacementEvaluator $placement,
        CoreIntegrityEvaluator $core_integrity,
        ComponentIntegrityEvaluator $component_integrity,
        SignatureContentReader $content,
        FileHasher $file_hasher,
        ComponentFileHasher $component_hasher,
        FilesystemReader $reader,
        ScanRoot $root,
        ?ReferenceCoreManifest $core_manifest,
        string $core_reference_status,
        FindingEvidenceContext $core_context,
        array $component_entries,
        int $components_total,
        int $components_unsupported,
        FindingService $findings,
        string $run_id,
        FindingEvidenceContext $signature_context,
        FindingEvidenceContext $heuristic_context,
        FindingEvidenceContext $placement_context,
        int $max_file_bytes
    ) {
        if ($core_reference_status === '' || strpos($core_reference_status, "\0") !== false) {
            throw new \InvalidArgumentException('Core reference status must be non-empty and NUL-free.');
        }

        $clean_entries = [];

        foreach ($component_entries as $entry) {
            if (!is_array($entry)
                || !isset($entry['prefix'], $entry['manifest'], $entry['root'], $entry['context'])
                || !is_string($entry['prefix'])
                || $entry['prefix'] === ''
                || !$entry['manifest'] instanceof ComponentReferenceManifest
                || !$entry['root'] instanceof ComponentRoot
                || !$entry['context'] instanceof FindingEvidenceContext
            ) {
                throw new \InvalidArgumentException('Component entries must carry prefix, manifest, root, and context.');
            }

            $clean_entries[] = [
                'prefix'   => $entry['prefix'],
                'manifest' => $entry['manifest'],
                'root'     => $entry['root'],
                'context'  => $entry['context'],
            ];
        }

        // Longest-prefix-first so nested scopes resolve to the
        // most specific component before the evaluator re-proves.
        usort($clean_entries, static function (array $left, array $right): int {
            return strlen($right['prefix']) - strlen($left['prefix']);
        });

        if ($components_total < 0 || $components_unsupported < 0) {
            throw new \InvalidArgumentException('Component counters must be non-negative.');
        }

        if ($max_file_bytes < 1) {
            throw new \InvalidArgumentException('Evaluation file budget must be positive.');
        }

        ScanId::assert_valid($run_id);

        $this->signatures            = $signatures;
        $this->heuristics            = $heuristics;
        $this->placement             = $placement;
        $this->core_integrity        = $core_integrity;
        $this->component_integrity   = $component_integrity;
        $this->content               = $content;
        $this->file_hasher           = $file_hasher;
        $this->component_hasher      = $component_hasher;
        $this->reader                = $reader;
        $this->root                  = $root;
        $this->core_manifest         = $core_manifest;
        $this->core_reference_status = $core_reference_status;
        $this->core_context          = $core_context;
        $this->component_entries     = $clean_entries;
        $this->components_total      = $components_total;
        $this->components_unsupported = $components_unsupported;
        $this->findings              = $findings;
        $this->run_id                = $run_id;
        $this->signature_context     = $signature_context;
        $this->heuristic_context     = $heuristic_context;
        $this->placement_context     = $placement_context;
        $this->max_file_bytes        = $max_file_bytes;
    }

    /**
     * Evaluate one inventory entry. Never throws for entry-level
     * conditions: faults are counted and reported instead.
     */
    public function __invoke(FileInventoryEntry $entry): void
    {
        $this->entries_seen++;

        try {
            $produced = $this->placement->consume([$entry]);
        } catch (\Throwable $exception) {
            $this->note_evaluator_failure();

            $produced = ['observations' => []];
        }

        foreach ($produced['observations'] as $observation) {
            $this->record($observation, $this->placement_context);
        }

        if ($entry->type() !== FileInventoryEntry::TYPE_FILE) {
            return;
        }

        $this->files_evaluated++;

        try {
            $signature_result = $this->signatures->scan_entry($entry, $this->content, $this->reader, $this->root);
        } catch (\Throwable $exception) {
            $this->note_evaluator_failure();

            $signature_result = null;
        }

        if ($signature_result !== null) {
            foreach ($signature_result->observations() as $observation) {
                $this->record($observation, $this->signature_context);
            }
        }

        try {
            $heuristic_result = $this->heuristics->scan_entry($entry, $this->content, $this->reader, $this->root);
        } catch (\Throwable $exception) {
            $this->note_evaluator_failure();

            $heuristic_result = null;
        }

        if ($heuristic_result !== null) {
            foreach ($heuristic_result->observations() as $observation) {
                $this->record($observation, $this->heuristic_context);
            }
        }

        if ($this->core_manifest !== null) {
            try {
                $core_observation = $this->core_integrity->evaluate_entry(
                    $entry,
                    $this->core_manifest,
                    $this->file_hasher,
                    $this->reader,
                    $this->root,
                    $this->max_file_bytes
                );
            } catch (\Throwable $exception) {
                $this->note_evaluator_failure();

                $core_observation = null;
            }

            if ($core_observation !== null && $core_observation->type() !== CoreIntegrityObservation::MATCHED) {
                $this->record($core_observation, $this->core_context);
            }
        }

        $component_entry = $this->component_entry_for($entry->relative());

        if ($component_entry !== null) {
            try {
                $component_observation = $this->component_integrity->evaluate_entry(
                    $entry,
                    $component_entry['prefix'],
                    $component_entry['manifest'],
                    $component_entry['root'],
                    $this->component_hasher,
                    $this->reader,
                    $this->root,
                    $this->max_file_bytes
                );
            } catch (\Throwable $exception) {
                $this->note_evaluator_failure();

                $component_observation = null;
            }

            if ($component_observation !== null
                && $component_observation->type() !== ComponentIntegrityObservation::MATCHED
            ) {
                $this->record($component_observation, $component_entry['context']);
            }
        }
    }

    public function report(): ScanEvaluationReport
    {
        return ScanEvaluationReport::create(
            $this->entries_seen,
            $this->files_evaluated,
            $this->observations,
            $this->findings_recorded,
            $this->persistence_failures,
            $this->evaluator_failures,
            $this->core_reference_status,
            $this->components_total,
            count($this->component_entries),
            $this->components_unsupported
        );
    }

    /**
     * @param mixed $observation
     */
    private function record($observation, FindingEvidenceContext $context): void
    {
        $this->observations++;

        try {
            $finding = $this->findings->record_observation($observation, $context, $this->run_id);
        } catch (\Throwable $exception) {
            $this->persistence_failures++;
            $this->log_degradation();

            return;
        }

        if ($finding !== null) {
            $this->findings_recorded++;
        }
    }

    private function note_evaluator_failure(): void
    {
        $this->evaluator_failures++;
        $this->log_degradation();
    }

    private function log_degradation(): void
    {
        if ($this->degradation_logged) {
            return;
        }

        $this->degradation_logged = true;

        error_log('Kumaro Shield: scan evaluation degraded; some scan evidence may be incomplete.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string, logged once via degradation flag); degraded scan evidence must stay visible.
    }

    /**
     * Longest-prefix component selection. The evaluator remains
     * the scope authority (it returns null outside its prefix),
     * so selection only chooses which manifest to consult.
     *
     * @return array{prefix:string,manifest:ComponentReferenceManifest,root:ComponentRoot,context:FindingEvidenceContext}|null
     */
    private function component_entry_for(string $relative): ?array
    {
        $fold = $this->root->flavor() === PathNormalizer::FLAVOR_WINDOWS;

        foreach ($this->component_entries as $entry) {
            $candidate = $relative;
            $prefix    = $entry['prefix'];

            if ($fold) {
                $candidate = strtolower($candidate);
                $prefix    = strtolower($prefix);
            }

            if ($candidate === $prefix || strpos($candidate, $prefix . '/') === 0) {
                return $entry;
            }
        }

        return null;
    }
}
