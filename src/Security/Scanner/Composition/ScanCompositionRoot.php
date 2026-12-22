<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Composition;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Event\InMemorySecurityEventDispatcher;
use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Findings\FindingAuditRecorder;
use Kumaro\Shield\Security\Findings\FindingEvidenceContext;
use Kumaro\Shield\Security\Findings\FindingService;
use Kumaro\Shield\Security\Findings\WordPressFindingRepository;
use Kumaro\Shield\Security\Scanner\Component\ComponentRoot;
use Kumaro\Shield\Security\Scanner\Component\DiscoveredComponent;
use Kumaro\Shield\Security\Scanner\Component\InstalledComponentProvider;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\ZoneResolver;
use Kumaro\Shield\Security\Scanner\Heuristic\BuiltinHeuristicRegistry;
use Kumaro\Shield\Security\Scanner\Heuristic\HeuristicEvaluator;
use Kumaro\Shield\Security\Scanner\Integrity\ComponentIntegrityEvaluator;
use Kumaro\Shield\Security\Scanner\Integrity\CoreIntegrityEvaluator;
use Kumaro\Shield\Security\Scanner\Integrity\StreamingComponentHasher;
use Kumaro\Shield\Security\Scanner\Integrity\StreamingFileHasher;
use Kumaro\Shield\Security\Scanner\Inventory\ScanBudget;
use Kumaro\Shield\Security\Scanner\Placement\PlacementEvaluator;
use Kumaro\Shield\Security\Scanner\Reference\CoreChecksumResult;
use Kumaro\Shield\Security\Scanner\Reference\HttpClient;
use Kumaro\Shield\Security\Scanner\Reference\WordPressCoreIdentity;
use Kumaro\Shield\Security\Scanner\Reference\WordPressOrgChecksumProvider;
use Kumaro\Shield\Security\Scanner\Reference\WordPressOrgComponentReferenceProvider;
use Kumaro\Shield\Security\Scanner\Run\Clock;
use Kumaro\Shield\Security\Scanner\Run\ScanId;
use Kumaro\Shield\Security\Scanner\Run\ScanRunner;
use Kumaro\Shield\Security\Scanner\Run\ScanRunRepository;
use Kumaro\Shield\Security\Scanner\Run\ScanStartService;
use Kumaro\Shield\Security\Scanner\Signature\BuiltinSignatureRegistry;
use Kumaro\Shield\Security\Scanner\Signature\SignatureEvaluator;
use Kumaro\Shield\Security\Scanner\Signature\StreamingContentReader;
use Kumaro\Shield\Security\ScanScheduling\WordPressScanRunRepository;

/**
 * Scan composition root (WP1-A: F-17–F-20 wiring).
 *
 * The single factory that turns qualified but dormant scan parts
 * into a working pipeline: finding service construction, runner
 * and start-service composition, and per-batch evaluation
 * consumers with freshly fetched integrity references.
 *
 * Reference trouble degrades, never throws: an unreachable
 * checksum endpoint or an unbindable component yields a
 * consumer that skips that evidence family and reports it.
 * Discovery failures propagate — the discovery port promises
 * total answers for data trouble, so a throw is a caller bug,
 * and a batch must not run on unknown component scope.
 */
final class ScanCompositionRoot
{
    /**
     * Evidence version for placement observations (single v1 rule).
     */
    public const PLACEMENT_EVIDENCE_VERSION = 'placement:v1';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string
     */
    private $findings_table;

    /**
     * @var string
     */
    private $scan_runs_table;

    /**
     * @var ScanRoot
     */
    private $root;

    /**
     * @var FilesystemReader
     */
    private $reader;

    /**
     * @var ScanBudget
     */
    private $budget;

    /**
     * @var Clock
     */
    private $clock;

    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var InMemorySecurityEventDispatcher|null
     */
    private $dispatcher;

    /**
     * @var HttpClient
     */
    private $http;

    /**
     * @var WordPressCoreIdentity|null Null skips core integrity
     *     with an unsupported status (no usable core identity).
     */
    private $core_identity;

    /**
     * @var InstalledComponentProvider
     */
    private $components;

    /**
     * @var int
     */
    private $max_file_bytes;

    /**
     * @var int
     */
    private $component_max_requests;

    /**
     * @var WordPressOrgChecksumProvider|null
     */
    private $core_provider;

    /**
     * @var WordPressOrgComponentReferenceProvider|null
     */
    private $component_provider;

    /**
     * @var ScanEvaluationConsumer|null
     */
    private $last_consumer;

    /**
     * @throws \InvalidArgumentException On unusable budgets/tables.
     */
    public function __construct(
        DatabaseConnection $connection,
        string $findings_table,
        string $scan_runs_table,
        ScanRoot $root,
        FilesystemReader $reader,
        ScanBudget $budget,
        Clock $clock,
        Authorization $authorization,
        ?InMemorySecurityEventDispatcher $dispatcher,
        HttpClient $http,
        ?WordPressCoreIdentity $core_identity,
        InstalledComponentProvider $components,
        int $max_file_bytes = SignatureEvaluator::DEFAULT_MAX_FILE_BYTES,
        int $component_max_requests = 25
    ) {
        if ($findings_table === '' || $scan_runs_table === '') {
            throw new \InvalidArgumentException('Scan composition tables must be non-empty.');
        }

        if ($max_file_bytes < 1) {
            throw new \InvalidArgumentException('Scan composition file budget must be positive.');
        }

        if ($component_max_requests < 1 || $component_max_requests > 1000) {
            throw new \InvalidArgumentException('Component reference request budget out of bounds.');
        }

        $this->connection             = $connection;
        $this->findings_table         = $findings_table;
        $this->scan_runs_table        = $scan_runs_table;
        $this->root                   = $root;
        $this->reader                = $reader;
        $this->budget                = $budget;
        $this->clock                 = $clock;
        $this->authorization         = $authorization;
        $this->dispatcher            = $dispatcher;
        $this->http                  = $http;
        $this->core_identity         = $core_identity;
        $this->components            = $components;
        $this->max_file_bytes        = $max_file_bytes;
        $this->component_max_requests = $component_max_requests;
        $this->core_provider         = null;
        $this->component_provider    = null;
        $this->last_consumer         = null;
    }

    public function finding_service(): FindingService
    {
        $audit = $this->dispatcher === null ? null : new FindingAuditRecorder($this->dispatcher);

        return new FindingService(
            new WordPressFindingRepository($this->connection, $this->findings_table),
            $this->authorization,
            $this->clock,
            null,
            $audit
        );
    }

    public function scan_repository(): ScanRunRepository
    {
        return new WordPressScanRunRepository(
            $this->connection,
            $this->scan_runs_table,
            $this->budget,
            $this->clock
        );
    }

    public function runner(): ScanRunner
    {
        return new ScanRunner(
            $this->reader,
            $this->root,
            ZoneResolver::with_wordpress_defaults($this->root),
            $this->budget,
            $this->scan_repository(),
            $this->clock
        );
    }

    public function start_service(): ScanStartService
    {
        return new ScanStartService($this->runner(), $this->scan_repository());
    }

    /**
     * Build one batch consumer for a run, fetching integrity
     * references first. Transport/reference trouble degrades to
     * skipped evidence families (reported); only a malformed
     * run ID throws.
     *
     * @throws \Kumaro\Shield\Security\Scanner\Run\ScanRunException On bad run IDs.
     */
    public function create_consumer(string $run_id): ScanEvaluationConsumer
    {
        ScanId::assert_valid($run_id);

        list($core_manifest, $core_status) = $this->resolve_core_reference();

        $discovered = array_merge(
            $this->components->plugins(),
            $this->components->themes(),
            $this->components->mu_plugins(),
            $this->components->drop_ins()
        );

        $component_entries = [];
        $unsupported       = 0;

        foreach ($discovered as $component) {
            $entry = $this->resolve_component_reference($component);

            if ($entry === null) {
                $unsupported++;

                continue;
            }

            $component_entries[] = $entry;
        }

        $consumer = new ScanEvaluationConsumer(
            new SignatureEvaluator(BuiltinSignatureRegistry::create()),
            new HeuristicEvaluator(BuiltinHeuristicRegistry::create()),
            new PlacementEvaluator(PlacementEvaluator::default_rules()),
            new CoreIntegrityEvaluator(),
            new ComponentIntegrityEvaluator(),
            new StreamingContentReader(),
            new StreamingFileHasher(),
            new StreamingComponentHasher(),
            $this->reader,
            $this->root,
            $core_manifest,
            $core_status,
            $this->core_evidence_context(),
            $component_entries,
            count($discovered),
            $unsupported,
            $this->finding_service(),
            $run_id,
            FindingEvidenceContext::create('signatures:' . BuiltinSignatureRegistry::signature_set_version()),
            FindingEvidenceContext::create('heuristics:' . BuiltinHeuristicRegistry::heuristic_set_version()),
            FindingEvidenceContext::create(self::PLACEMENT_EVIDENCE_VERSION),
            $this->max_file_bytes
        );

        $this->last_consumer = $consumer;

        return $consumer;
    }

    /**
     * Report of the most recently created consumer (null before
     * the first batch): the batch observer's degraded-service
     * source. Reports live entries while the batch runs and
     * settle when it ends.
     */
    public function last_report(): ?ScanEvaluationReport
    {
        if ($this->last_consumer === null) {
            return null;
        }

        return $this->last_consumer->report();
    }

    /**
     * @return array{0:\Kumaro\Shield\Security\Scanner\Reference\CoreChecksumManifest|null,1:string}
     */
    private function resolve_core_reference(): array
    {
        if ($this->core_identity === null) {
            return [null, CoreChecksumResult::UNSUPPORTED_VERSION];
        }

        if ($this->core_provider === null) {
            $this->core_provider = new WordPressOrgChecksumProvider($this->http, $this->clock);
        }

        try {
            $result = $this->core_provider->fetch($this->core_identity);
        } catch (\Throwable $exception) {
            return [null, CoreChecksumResult::UNAVAILABLE];
        }

        if (!$result->is_available()) {
            return [null, $result->status()];
        }

        return [$result->manifest(), CoreChecksumResult::AVAILABLE];
    }

    /**
     * @return array{prefix:string,manifest:\Kumaro\Shield\Security\Scanner\Reference\ComponentReferenceManifest,root:ComponentRoot,context:FindingEvidenceContext}|null
     */
    private function resolve_component_reference(DiscoveredComponent $component): ?array
    {
        $prefix = $this->root->relative_for($component->absolute_path());

        if ($prefix === null || $prefix === '') {
            return null;
        }

        $identity = $component->identity();

        if (!$identity->can_bind_reference()) {
            return null;
        }

        if ($this->component_provider === null) {
            $this->component_provider = new WordPressOrgComponentReferenceProvider(
                $this->http,
                $this->clock,
                WordPressOrgComponentReferenceProvider::DEFAULT_TIMEOUT_SECONDS,
                $this->component_max_requests
            );
        }

        try {
            $result = $this->component_provider->fetch($identity);
        } catch (\Throwable $exception) {
            return null;
        }

        if (!$result->is_available()) {
            return null;
        }

        $manifest = $result->manifest();

        if ($manifest === null) {
            return null;
        }

        $kind = $component->scope() === DiscoveredComponent::SCOPE_FILE
            ? ComponentRoot::KIND_FILE
            : ComponentRoot::KIND_DIRECTORY;

        try {
            $component_root = ComponentRoot::from_absolute($component->absolute_path(), $this->root->flavor(), $kind);
            $context       = FindingEvidenceContext::create(
                $identity->slug() . ':' . $identity->version(),
                $identity->type(),
                $identity->slug(),
                $identity->version()
            );
        } catch (\Throwable $exception) {
            return null;
        }

        return [
            'prefix'   => $prefix,
            'manifest' => $manifest,
            'root'     => $component_root,
            'context'  => $context,
        ];
    }

    private function core_evidence_context(): FindingEvidenceContext
    {
        if ($this->core_identity === null) {
            return FindingEvidenceContext::create('core:unknown');
        }

        return FindingEvidenceContext::create(
            'core:' . $this->core_identity->version() . ':' . $this->core_identity->locale()
        );
    }
}
