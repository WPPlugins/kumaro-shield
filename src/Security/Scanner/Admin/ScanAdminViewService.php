<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Admin;

use Kumaro\Shield\Security\Findings\FindingPage;
use Kumaro\Shield\Security\Findings\FindingQuery;
use Kumaro\Shield\Security\Findings\FindingService;
use Kumaro\Shield\Security\Findings\FindingSourceType;
use Kumaro\Shield\Security\Findings\FindingStatus;
use Kumaro\Shield\Security\Scanner\Run\ScanProgressSnapshot;
use Kumaro\Shield\Security\Scanner\Run\ScanRun;
use Kumaro\Shield\Security\Scanner\Run\ScanRunRepository;
use Kumaro\Shield\Security\Scanner\Run\ScanScope;
use Kumaro\Shield\Security\ScanScheduling\WordPressScanProgressStore;
use Kumaro\Shield\Support\RequestSanitization;

/**
 * Scan administration read model (WP1-A scan status, progress,
 * and findings presentation).
 *
 * Pure read assembly over the run repository, the progress
 * store, and the finding service: the active run (if any),
 * the latest batch snapshot, and one bounded findings page
 * with allowlisted GET filters. Storage trouble degrades to
 * availability flags — the renderer shows "unavailable",
 * never raw errors. Viewing emits nothing.
 */
final class ScanAdminViewService
{
    public const FINDINGS_PER_PAGE = 20;

    public const MAX_OFFSET = 100000;

    /**
     * @var ScanRunRepository
     */
    private $runs;

    /**
     * @var WordPressScanProgressStore
     */
    private $store;

    /**
     * @var FindingService
     */
    private $findings;

    public function __construct(
        ScanRunRepository $runs,
        WordPressScanProgressStore $store,
        FindingService $findings
    ) {
        $this->runs     = $runs;
        $this->store    = $store;
        $this->findings = $findings;
    }

    /**
     * @param array<mixed> $get Allowlist-extracted GET-like payload
     *     (see RequestSanitization::pick()); whole raw snapshots must
     *     not be passed.
     *
     * @return array{
     *   active:ScanRun|null,
     *   run_available:bool,
     *   snapshot:ScanProgressSnapshot|null,
     *   findings:FindingPage|null,
     *   findings_available:bool,
     *   status_filter:string|null,
     *   source_filter:string|null,
     *   offset:int
     * }
     */
    public function summary(array $get): array
    {
        $active         = null;
        $run_available  = true;

        try {
            $active = $this->runs->find_active_for_scope(ScanScope::full());
        } catch (\Throwable $exception) {
            $run_available = false;
        }

        $snapshot = $this->store->read();

        $status_filter = self::clean_status_filter(isset($get['kss_finding_status']) ? $get['kss_finding_status'] : null);
        $source_filter = self::clean_source_filter(isset($get['kss_finding_source']) ? $get['kss_finding_source'] : null);
        $offset        = self::clean_offset(isset($get['kss_finding_offset']) ? $get['kss_finding_offset'] : null);

        $findings_page      = null;
        $findings_available = true;

        try {
            $findings_page = $this->findings->list(
                FindingQuery::create(
                    $status_filter,
                    null,
                    $source_filter,
                    null,
                    self::FINDINGS_PER_PAGE,
                    $offset,
                    FindingQuery::SORT_LAST_SEEN_DESC
                )
            );
        } catch (\Throwable $exception) {
            $findings_available = false;
        }

        return [
            'active'             => $active,
            'run_available'      => $run_available,
            'snapshot'           => $snapshot,
            'findings'           => $findings_page,
            'findings_available' => $findings_available,
            'status_filter'      => $status_filter,
            'source_filter'      => $source_filter,
            'offset'             => $offset,
        ];
    }

    /**
     * @param mixed $value
     */
    private static function clean_status_filter($value): ?string
    {
        $value = RequestSanitization::text($value, 32);

        if ($value === FindingStatus::OPEN
            || $value === FindingStatus::ACKNOWLEDGED
            || $value === FindingStatus::RESOLVED
        ) {
            return $value;
        }

        return null;
    }

    /**
     * @param mixed $value
     */
    private static function clean_source_filter($value): ?string
    {
        $value = RequestSanitization::text($value, 32);

        if ($value === FindingSourceType::CORE_INTEGRITY
            || $value === FindingSourceType::COMPONENT_INTEGRITY
            || $value === FindingSourceType::PLACEMENT
            || $value === FindingSourceType::SIGNATURE
            || $value === FindingSourceType::HEURISTIC
        ) {
            return $value;
        }

        return null;
    }

    /**
     * @param mixed $value
     */
    private static function clean_offset($value): int
    {
        // Digit-shape + clamp is the complete narrow boundary for this
        // numeric field (stronger than text sanitization: only [0-9]+
        // reaches the cast, and MAX_OFFSET caps the domain). Deliberately
        // not routed through RequestSanitization::text(): a fixed
        // transport bound would turn previously capped large offsets
        // into page 0 (regression pinned by test_offset_capped).
        if (!is_string($value) && !is_int($value)) {
            return 0;
        }

        $text = (string) $value;

        if (!ctype_digit($text)) {
            return 0;
        }

        // CTO-RC09-05 + RC11 D-D01: prove representability before
        // casting. Equal-length digit strings are compared against
        // the platform bound lexicographically, so an overflowing
        // value clamps WITHOUT any saturating cast; intentional
        // clamping to MAX_OFFSET is otherwise preserved.
        $digits  = ltrim($text, '0');
        $int_max = (string) PHP_INT_MAX;

        if ($digits !== ''
            && (strlen($digits) > strlen($int_max)
                || (strlen($digits) === strlen($int_max) && strcmp($digits, $int_max) > 0))
        ) {
            return self::MAX_OFFSET;
        }

        $offset = (int) $text;

        if ($offset > self::MAX_OFFSET) {
            return self::MAX_OFFSET;
        }

        return $offset;
    }
}
