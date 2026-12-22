<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Placement;

use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;

/**
 * Batch-fed placement session (M5.6 foundation).
 *
 * Consumes bounded M5.3 inventory batches against a static rule
 * set: every rule sees every entry (rule outcomes never interact,
 * so registration order cannot change results), observations
 * deduplicate by relative path + rule ID (crash replays collapse
 * instead of double-counting), and the observation list is
 * hard-capped with an honest truncation flag (evidence stays
 * truthful past the cap; nothing is silently dropped without the
 * flag saying so). Metadata-only throughout: the evaluator never
 * opens, hashes, or resolves a file — entries are opaque
 * identities by the time they arrive.
 *
 * A throwing rule latches session failure instead of killing the
 * batch: remaining entries still consume (availability), but the
 * result headlines FAILED so no partial evidence can be mistaken
 * for a completed assessment.
 */
final class PlacementEvaluator
{
    /**
     * Stored-observation ceiling: orders above any plausible
     * true-positive burst; pathological trees truncate with the
     * flag telling the truth about it.
     */
    public const DEFAULT_MAX_OBSERVATIONS = 1000;

    /**
     * @var PlacementRule[]
     */
    private $rules;

    /**
     * @var int
     */
    private $max_observations;

    /**
     * @var array<string,bool> Emitted dedup keys.
     */
    private $emitted = [];

    /**
     * @var PlacementObservation[]
     */
    private $observations = [];

    /**
     * @var array<string,int>
     */
    private $counts = [];

    /**
     * @var int
     */
    private $files_examined = 0;

    /**
     * @var bool
     */
    private $truncated = false;

    /**
     * @var bool
     */
    private $failed = false;

    /**
     * @param array<array-key,mixed> $rules PlacementRule list.
     *
     * @throws \InvalidArgumentException On empty/duplicate rule sets (caller bug).
     */
    public function __construct(array $rules, int $max_observations = self::DEFAULT_MAX_OBSERVATIONS)
    {
        if ($rules === []) {
            throw new \InvalidArgumentException('Placement needs at least one rule.');
        }

        if ($max_observations < 1) {
            throw new \InvalidArgumentException('Placement observation cap must be positive.');
        }

        $clean   = [];
        $seen_ids = [];

        foreach ($rules as $rule) {
            if (!$rule instanceof PlacementRule) {
                throw new \InvalidArgumentException('Placement rules must implement the rule contract.');
            }

            if (isset($seen_ids[$rule->id()])) {
                throw new \InvalidArgumentException('Placement rule IDs must be unique.');
            }

            $seen_ids[$rule->id()] = true;
            $clean[]               = $rule;
            $this->counts[$rule->id()] = 0;
        }

        $this->rules            = $clean;
        $this->max_observations = $max_observations;
    }

    /**
     * The v1 rule set: exactly one high-precision rule. Small on
     * purpose — one quiet high-quality rule beats twenty noisy
     * ones, and every addition needs its own false-positive case.
     *
     * @return PlacementRule[]
     */
    public static function default_rules(): array
    {
        return [new ExecutableInUploadsRule()];
    }

    /**
     * Consume one bounded batch of inventory entries.
     *
     * @param array<array-key,mixed> $entries FileInventoryEntry list.
     * @return array{observations:PlacementObservation[]}
     *
     * @throws \InvalidArgumentException On malformed entries (caller bug).
     */
    public function consume(array $entries): array
    {
        $produced = [];

        foreach ($entries as $entry) {
            if (!$entry instanceof FileInventoryEntry) {
                throw new \InvalidArgumentException('Placement batches carry inventory entries.');
            }

            $this->files_examined++;

            foreach ($this->rules as $rule) {
                try {
                    $observation = $rule->evaluate($entry);
                } catch (\Throwable $exception) {
                    // A broken rule must not take down the batch —
                    // but its output can never headline as complete.
                    $this->failed = true;

                    break;
                }

                if ($observation === null) {
                    continue;
                }

                $key = $observation->dedup_key();

                if (isset($this->emitted[$key])) {
                    continue;
                }

                $this->emitted[$key]             = true;
                $this->counts[$observation->rule_id()]++;

                if (count($this->observations) >= $this->max_observations) {
                    $this->truncated = true;

                    continue;
                }

                $this->observations[] = $observation;
                $produced[]           = $observation;
            }
        }

        return ['observations' => $produced];
    }

    /**
     * Finalize the session. Coverage follows the upstream
     * inventory truth: a PARTIAL walk stays INCOMPLETE here even
     * with zero observations — partial scope is never
     * findings-free.
     */
    public function finalize(bool $traversal_complete): PlacementResult
    {
        return new PlacementResult(
            $this->observations,
            $this->files_examined,
            count($this->rules),
            $this->truncated,
            $traversal_complete && !$this->failed
                ? PlacementResult::COVERAGE_COMPLETE
                : PlacementResult::COVERAGE_INCOMPLETE,
            $this->failed,
            $this->counts
        );
    }

    public function files_examined(): int
    {
        return $this->files_examined;
    }
}
