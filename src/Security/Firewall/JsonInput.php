<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded JSON input representation (M6.2).
 *
 * Size is enforced before decoding, depth through the decoder's
 * own limit, and key counting through an iterative walk with an
 * explicit visit budget (no recursion). Values are never retained
 * — only shape: type, depth reached, key counts, and bounded
 * top-level key names. Malformed input is a typed parse status
 * (malformed/too_large/too_deep), never a crash and never
 * malicious by itself.
 *
 * Known limitation (documented, M6.2 §28): PHP's json_decode
 * erases duplicate object keys (last wins) with no error, so
 * duplicate-key evidence inside JSON bodies is unavailable at
 * this layer. M6.2 does not build a streaming JSON parser to
 * recover it; the limitation is exposed, not hidden.
 */
final class JsonInput
{
    public const STATUS_OK       = 'ok';
    public const STATUS_EMPTY    = 'empty';
    public const STATUS_MALFORMED = 'malformed';
    public const STATUS_TOO_LARGE = 'too_large';
    public const STATUS_TOO_DEEP = 'too_deep';
    public const STATUS_TOO_MANY = 'too_many';

    public const TYPE_OBJECT = 'object';
    public const TYPE_ARRAY  = 'array';
    public const TYPE_SCALAR = 'scalar';
    public const TYPE_NONE   = 'none';

    /**
     * @var string
     */
    private $status;

    /**
     * @var string
     */
    private $json_type;

    /**
     * @var int
     */
    private $depth_reached;

    /**
     * @var int
     */
    private $key_count;

    /**
     * @var array<int,string>
     */
    private $top_level_keys;

    /**
     * @var int
     */
    private $raw_length;

    /**
     * @param array<int,string> $top_level_keys
     */
    private function __construct(
        string $status,
        string $json_type,
        int $depth_reached,
        int $key_count,
        array $top_level_keys,
        int $raw_length
    ) {
        $this->status         = $status;
        $this->json_type      = $json_type;
        $this->depth_reached  = $depth_reached;
        $this->key_count      = $key_count;
        $this->top_level_keys = $top_level_keys;
        $this->raw_length     = $raw_length;
    }

    /**
     * @param mixed $raw Untrusted JSON body bytes.
     * @return array{input:JsonInput,completeness:InspectionCompleteness}
     */
    public static function from_raw_with_completeness($raw, InspectionBudget $budget): array
    {
        $completeness = InspectionCompleteness::complete();
        $empty        = new self(self::STATUS_EMPTY, self::TYPE_NONE, 0, 0, [], 0);

        if ($raw === null || $raw === '') {
            return ['input' => $empty, 'completeness' => $completeness];
        }

        if (!is_string($raw)) {
            return [
                'input'        => new self(self::STATUS_MALFORMED, self::TYPE_NONE, 0, 0, [], 0),
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING),
            ];
        }

        $length = strlen($raw);

        if ($length > $budget->max_body_bytes()) {
            return [
                'input'        => new self(self::STATUS_TOO_LARGE, self::TYPE_NONE, 0, 0, [], $length),
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_BODY_LIMIT),
            ];
        }

        $depth_limit = $budget->max_json_depth() < 2 ? 2 : $budget->max_json_depth();
        $decoded     = json_decode($raw, true, $depth_limit);
        $error       = json_last_error();

        if ($error === JSON_ERROR_DEPTH || $error === JSON_ERROR_RECURSION) {
            return [
                'input'        => new self(self::STATUS_TOO_DEEP, self::TYPE_NONE, $depth_limit, 0, [], $length),
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_JSON_DEPTH),
            ];
        }

        if ($error !== JSON_ERROR_NONE) {
            return [
                'input'        => new self(self::STATUS_MALFORMED, self::TYPE_NONE, 0, 0, [], $length),
                'completeness' => $completeness,
            ];
        }

        if (!is_array($decoded)) {
            return [
                'input'        => new self(self::STATUS_OK, self::TYPE_SCALAR, 0, 0, [], $length),
                'completeness' => $completeness,
            ];
        }

        $walk = self::walk($decoded, $budget);

        $input = new self(
            $walk['too_many'] ? self::STATUS_TOO_MANY : self::STATUS_OK,
            self::is_list($decoded) ? self::TYPE_ARRAY : self::TYPE_OBJECT,
            $walk['depth'],
            $walk['keys'],
            $walk['top_keys'],
            $length
        );

        if ($walk['too_many']) {
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT);
        }

        return ['input' => $input, 'completeness' => $completeness];
    }

    /**
     * Iterative shape walk with an explicit visit budget.
     *
     * @param array<int|string,mixed> $decoded
     * @return array{depth:int,keys:int,top_keys:array<int,string>,too_many:bool}
     */
    private static function walk(array $decoded, InspectionBudget $budget): array
    {
        $keys     = 0;
        $depth    = 1;
        $top_keys = [];
        $visits   = 0;
        $too_many = false;

        $node_stack  = [$decoded];
        $level_stack = [1];

        while (!empty($node_stack) && !empty($level_stack)) {
            if ($visits >= FirewallBounds::MAX_JSON_NODES_VISITED) {
                $too_many = true;
                break;
            }

            // Both stacks are proven non-empty above and stay in
            // sync, so both pops yield elements.
            $node  = array_pop($node_stack);
            $level = array_pop($level_stack);

            $visits++;

            if ($level > $depth) {
                $depth = $level;
            }

            foreach ($node as $key => $value) {
                $keys++;

                if ($keys > $budget->max_parameter_count()) {
                    $too_many = true;
                    break 2;
                }

                if ($level === 1 && is_string($key) && count($top_keys) < FirewallBounds::MAX_JSON_KEYS_RECORDED) {
                    $top_keys[] = self::bound_key($key);
                }

                if (is_array($value)) {
                    $node_stack[]  = $value;
                    $level_stack[] = $level + 1;
                }
            }
        }

        return ['depth' => $depth, 'keys' => $keys, 'top_keys' => $top_keys, 'too_many' => $too_many];
    }

    /**
     * Truncate an overlong key, treating a truncation failure as
     * an empty key rather than propagating a partial shape.
     */
    private static function bound_key(string $key): string
    {
        if (strlen($key) <= FirewallBounds::MAX_PARAMETER_KEY_BYTES) {
            return $key;
        }

        $cut = substr($key, 0, FirewallBounds::MAX_PARAMETER_KEY_BYTES);

        return $cut;
    }

    /**
     * @param array<int|string,mixed> $decoded
     */
    private static function is_list(array $decoded): bool
    {
        $index = 0;

        foreach (array_keys($decoded) as $key) {
            if ($key !== $index) {
                return false;
            }

            $index++;
        }

        return true;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function json_type(): string
    {
        return $this->json_type;
    }

    public function depth_reached(): int
    {
        return $this->depth_reached;
    }

    public function key_count(): int
    {
        return $this->key_count;
    }

    /**
     * @return array<int,string> Bounded top-level key names (no values).
     */
    public function top_level_keys(): array
    {
        return $this->top_level_keys;
    }

    public function raw_length(): int
    {
        return $this->raw_length;
    }

    public function is_ok(): bool
    {
        return $this->status === self::STATUS_OK;
    }
}
