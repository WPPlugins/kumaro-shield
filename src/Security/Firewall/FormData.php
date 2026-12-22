<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded POST-form structure view (M6.2).
 *
 * Records key names, parameter counts, and nesting shape from the
 * already-parsed form array. Values are never retained — POST
 * bodies routinely carry credentials, nonces, and personal
 * messages. Traversal is iterative with an explicit visit budget
 * (no recursion), so hostile nesting or reference cycles terminate
 * boundedly with an incomplete-parameter reason instead of a
 * fatal or a hang. $_POST itself is never mutated.
 */
final class FormData
{
    /**
     * @var int
     */
    private $parameter_count;

    /**
     * @var array<int,string>
     */
    private $keys;

    /**
     * @var bool
     */
    private $keys_truncated;

    /**
     * @var bool
     */
    private $has_nested;

    /**
     * @var int
     */
    private $max_depth_seen;

    /**
     * @var bool
     */
    private $valid_shape;

    /**
     * @param array<int,string> $keys
     */
    public function __construct(
        int $parameter_count,
        array $keys,
        bool $keys_truncated,
        bool $has_nested,
        int $max_depth_seen,
        bool $valid_shape
    ) {
        $this->parameter_count = $parameter_count;
        $this->keys            = $keys;
        $this->keys_truncated  = $keys_truncated;
        $this->has_nested      = $has_nested;
        $this->max_depth_seen  = $max_depth_seen;
        $this->valid_shape     = $valid_shape;
    }

    public static function empty(): self
    {
        return new self(0, [], false, false, 0, true);
    }

    /**
     * @param mixed $post Untrusted parsed form array.
     * @return array{form:FormData,completeness:InspectionCompleteness}
     */
    public static function from_array_with_completeness($post, InspectionBudget $budget): array
    {
        $completeness = InspectionCompleteness::complete();

        if ($post === null || $post === []) {
            return ['form' => self::empty(), 'completeness' => $completeness];
        }

        if (!is_array($post)) {
            return [
                'form'         => new self(0, [], false, false, 0, false),
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING),
            ];
        }

        $keys      = [];
        $count     = 0;
        $max_depth = 0;
        $nested    = false;
        $visits    = 0;
        $visit_cap = $budget->max_parameter_count() * 4 + 16;

        // Iterative parallel stacks (nodes + depths stay in sync
        // by construction: every push/pop touches both). The visit
        // cap bounds hostile reference cycles as well as deep
        // trees. Only node contents are untrusted.
        $node_stack  = [$post];
        $depth_stack = [1];

        while (!empty($node_stack) && !empty($depth_stack) && $visits < $visit_cap) {
            // Both stacks are proven non-empty above and stay in
            // sync, so both pops yield elements.
            $node  = array_pop($node_stack);
            $depth = array_pop($depth_stack);

            $visits++;

            if ($depth > $max_depth) {
                $max_depth = $depth;
            }

            foreach ($node as $key => $value) {
                if ($count >= $budget->max_parameter_count() && $depth === 1) {
                    break;
                }

                // Keys are int|string by engine guarantee.
                $name = (string) $key;

                if (strlen($name) > FirewallBounds::MAX_PARAMETER_KEY_BYTES) {
                    $name = substr($name, 0, FirewallBounds::MAX_PARAMETER_KEY_BYTES);
                }

                if ($depth === 1) {
                    $count++;

                    if (count($keys) < FirewallBounds::MAX_KEYS_RECORDED) {
                        $keys[] = $name;
                    }
                }

                if (is_array($value)) {
                    $nested = true;

                    if ($depth < 4) {
                        $node_stack[]  = $value;
                        $depth_stack[] = $depth + 1;
                    }
                }
            }
        }

        if ($visits >= $visit_cap || $count >= $budget->max_parameter_count()) {
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT);
        }

        if ($max_depth >= 4) {
            $nested = true;
        }

        $form = new self(
            $count,
            $keys,
            $count > FirewallBounds::MAX_KEYS_RECORDED,
            $nested,
            $max_depth,
            true
        );

        return ['form' => $form, 'completeness' => $completeness];
    }

    public function parameter_count(): int
    {
        return $this->parameter_count;
    }

    /**
     * @return array<int,string> Bounded top-level key names (no values).
     */
    public function keys(): array
    {
        return $this->keys;
    }

    public function keys_truncated(): bool
    {
        return $this->keys_truncated;
    }

    public function has_nested(): bool
    {
        return $this->has_nested;
    }

    public function max_depth_seen(): int
    {
        return $this->max_depth_seen;
    }

    public function valid_shape(): bool
    {
        return $this->valid_shape;
    }
}
