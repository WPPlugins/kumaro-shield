<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Support\Identifier;

/**
 * Captured before-state for one control (M4.3 safety).
 *
 * The exact bounded state a future mutation must be able to
 * restore: the control identifier plus a small flat map of
 * string keys to string values (at most eight pairs, short
 * keys, short values, no nesting, no serialization, no
 * secrets, no executable content). Scoped to one control —
 * adapters capture only their own control's state, never
 * unrelated settings, never global snapshots.
 */
final class HardeningBeforeState
{
    public const MAX_ENTRIES       = 8;
    public const MAX_KEY_LENGTH    = 64;
    public const MAX_VALUE_LENGTH  = 120;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var array<string,string>
     */
    private $values;

    /**
     * @param array<string,string> $values Already validated pairs.
     */
    private function __construct(string $control_id, array $values)
    {
        $this->control_id = $control_id;
        $this->values     = $values;
    }

    /**
     * @param array<mixed> $values
     *
     * @throws \InvalidArgumentException When the map is unbounded or mistyped.
     */
    public static function create(string $control_id, array $values = []): self
    {
        Identifier::assert_valid($control_id, 'before-state control identifier');

        if (count($values) > self::MAX_ENTRIES) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Too many before-state values for "%s". At most %d allowed.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_ENTRIES // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $checked = [];

        foreach ($values as $key => $value) {
            if (!is_string($key) || $key === '' || strlen($key) > self::MAX_KEY_LENGTH) {
                throw new \InvalidArgumentException(
                    sprintf(
                        'Invalid before-state key for "%s". Use 1-%d character strings.',
                        $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                        self::MAX_KEY_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    )
                );
            }

            Identifier::assert_valid($key, 'before-state key');

            if (!is_string($value) || $value === '' || strlen($value) > self::MAX_VALUE_LENGTH) {
                throw new \InvalidArgumentException(
                    sprintf(
                        'Invalid before-state value for "%s". Use 1-%d character strings.',
                        $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                        self::MAX_VALUE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    )
                );
            }

            $checked[$key] = $value;
        }

        return new self($control_id, $checked);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    /**
     * Snapshot of captured pairs. The returned array is a copy.
     *
     * @return array<string,string>
     */
    public function values(): array
    {
        return $this->values;
    }

    public function get(string $key): ?string
    {
        return array_key_exists($key, $this->values) ? $this->values[$key] : null;
    }

    public function count(): int
    {
        return count($this->values);
    }
}
