<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Inventory;

/**
 * Bounded inventory outcome (M5.2 foundation).
 *
 * Statuses: COMPLETED (authorized scope fully traversed within the
 * rules), PARTIAL (a budget, depth or symlink-coverage stop truncated
 * the walk — never to be rendered as clean), FAILED (root lost or the
 * consumer callback blew up). There is deliberately no CLEAN state:
 * M5.2 issues no verdicts at all, only completeness accounting.
 *
 * Per-entry troubles (unreadable, disappeared, stat failures) are
 * counts, not verdicts: they describe classified outcomes for known
 * entries, while PARTIAL is reserved for scope that was never
 * traversed. Per-zone entry counts support future coverage UI.
 */
final class InventoryResult
{
    public const STATUS_COMPLETED = 'completed';
    public const STATUS_PARTIAL   = 'partial';
    public const STATUS_FAILED    = 'failed';

    public const LIMIT_NONE               = null;
    public const LIMIT_ENTRY_LIMIT        = 'entry_limit';
    public const LIMIT_DIRECTORY_LIMIT    = 'directory_limit';
    public const LIMIT_DEPTH_LIMIT        = 'depth_limit';
    public const LIMIT_SYMLINK_SKIPPED    = 'symlink_skipped';
    public const LIMIT_UNSAFE_TARGET      = 'unsafe_target';
    public const LIMIT_CALLBACK_FAILED    = 'callback_failed';
    public const LIMIT_ROOT_UNREADABLE    = 'root_unreadable';
    public const LIMIT_ROOT_DISAPPEARED   = 'root_disappeared';
    public const LIMIT_ROOT_NOT_DIRECTORY = 'root_not_directory';

    /**
     * @var string
     */
    private $status;

    /**
     * @var string|null
     */
    private $limit_reason;

    /**
     * @var int
     */
    private $entries_emitted;

    /**
     * @var int
     */
    private $directories_examined;

    /**
     * @var int
     */
    private $skipped_symlinks;

    /**
     * Non-link nodes whose effective target resolved outside the
     * root or not at all (junction-like indirection, unresolvable
     * races). Never traversed, never ordinary-emitted (M5.2A).
     *
     * @var int
     */
    private $unsafe_targets;

    /**
     * @var int
     */
    private $unreadable_entries;

    /**
     * @var int
     */
    private $disappeared_entries;

    /**
     * @var int
     */
    private $depth_limited;

    /**
     * @var array<string,int>
     */
    private $zone_counts;

    /**
     * @var FileInventoryEntry[]
     */
    private $entries;

    /**
     * @param array<string,int>     $zone_counts
     * @param FileInventoryEntry[]  $entries Retained only in collecting
     *   mode; streaming (callback) walks retain nothing.
     */
    public function __construct(
        string $status,
        ?string $limit_reason,
        int $entries_emitted,
        int $directories_examined,
        int $skipped_symlinks,
        int $unsafe_targets,
        int $unreadable_entries,
        int $disappeared_entries,
        int $depth_limited,
        array $zone_counts,
        array $entries
    ) {
        if ($status !== self::STATUS_COMPLETED
            && $status !== self::STATUS_PARTIAL
            && $status !== self::STATUS_FAILED) {
            throw new \InvalidArgumentException('Invalid inventory result status.');
        }

        if ($status === self::STATUS_COMPLETED && $limit_reason !== null) {
            throw new \InvalidArgumentException('A completed inventory must not carry a limit reason.');
        }

        if ($status !== self::STATUS_COMPLETED && $limit_reason === null) {
            throw new \InvalidArgumentException('A partial or failed inventory must state its limit reason.');
        }

        foreach ([$entries_emitted, $directories_examined, $skipped_symlinks, $unsafe_targets, $unreadable_entries, $disappeared_entries, $depth_limited] as $counter) {
            if ($counter < 0) {
                throw new \InvalidArgumentException('Inventory counters must be non-negative.');
            }
        }

        $this->status               = $status;
        $this->limit_reason         = $limit_reason;
        $this->entries_emitted      = $entries_emitted;
        $this->directories_examined = $directories_examined;
        $this->skipped_symlinks     = $skipped_symlinks;
        $this->unsafe_targets       = $unsafe_targets;
        $this->unreadable_entries   = $unreadable_entries;
        $this->disappeared_entries  = $disappeared_entries;
        $this->depth_limited        = $depth_limited;
        $this->zone_counts          = $zone_counts;
        $this->entries              = $entries;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_complete(): bool
    {
        return $this->status === self::STATUS_COMPLETED;
    }

    public function limit_reason(): ?string
    {
        return $this->limit_reason;
    }

    public function entries_emitted(): int
    {
        return $this->entries_emitted;
    }

    public function directories_examined(): int
    {
        return $this->directories_examined;
    }

    public function skipped_symlinks(): int
    {
        return $this->skipped_symlinks;
    }

    public function unsafe_targets(): int
    {
        return $this->unsafe_targets;
    }

    public function unreadable_entries(): int
    {
        return $this->unreadable_entries;
    }

    public function disappeared_entries(): int
    {
        return $this->disappeared_entries;
    }

    public function depth_limited(): int
    {
        return $this->depth_limited;
    }

    /**
     * @return array<string,int> Zone => emitted entry count.
     */
    public function zone_counts(): array
    {
        return $this->zone_counts;
    }

    /**
     * @return FileInventoryEntry[]
     */
    public function entries(): array
    {
        return $this->entries;
    }
}
