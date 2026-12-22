<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

use Kumaro\Shield\Support\Identifier;

/**
 * Immutable security event (M2.1 foundation).
 *
 * The common language of all future Kumaro Shield security modules:
 * a unique opaque ID, a stable type, a severity, the originating
 * trusted source, the occurrence time (UTC), and bounded context.
 *
 * Invariants: no setters; construction validates everything
 * (InvalidArgumentException on programmer error); arrays are returned
 * by value so callers cannot mutate internal state; the timestamp is
 * always an immutable UTC instant, never a display-timezone value.
 * No persistence fields — storage arrives in a later milestone.
 */
final class SecurityEvent
{
    /**
     * @var string Opaque 32-char hex correlation identifier.
     */
    private $id;

    /**
     * @var SecurityEventType
     */
    private $type;

    /**
     * @var Severity
     */
    private $severity;

    /**
     * @var string Originating trusted source (module-identifier rules).
     */
    private $source;

    /**
     * @var \DateTimeImmutable Occurrence instant, always UTC.
     */
    private $occurred_at;

    /**
     * @var array<string,scalar|null|array<int|string,scalar|null>> Bounded structured context.
     */
    private $context;

    /**
     * @param array<string,scalar|null|array<int|string,scalar|null>> $context Validated by create().
     */
    private function __construct(
        string $id,
        SecurityEventType $type,
        Severity $severity,
        string $source,
        \DateTimeImmutable $occurred_at,
        array $context
    ) {
        $this->id          = $id;
        $this->type        = $type;
        $this->severity    = $severity;
        $this->source      = $source;
        $this->occurred_at = $occurred_at;
        $this->context     = $context;
    }

    /**
     * Create an event. Only $type, $severity and $source are required;
     * everything else has safe deterministic defaults.
     *
     * @param array<string,scalar|null|array<int|string,scalar|null>> $context Bounded metadata (see assert_valid_context()).
     * @param string|null $id Explicit identifier (tests/correlation). Generated when omitted.
     * @throws \InvalidArgumentException On invalid source, id or context.
     * @throws \Exception When the system CSPRNG fails during ID generation.
     */
    public static function create(
        SecurityEventType $type,
        Severity $severity,
        string $source,
        array $context = [],
        ?\DateTimeImmutable $occurred_at = null,
        ?string $id = null
    ): self {
        Identifier::assert_valid($source, 'event source');

        if ($id === null) {
            $id = SecurityEventId::generate();
        } else {
            SecurityEventId::assert_valid($id);
        }

        self::assert_valid_context($context);

        if ($occurred_at === null) {
            $occurred_at = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        } else {
            $occurred_at = $occurred_at->setTimezone(new \DateTimeZone('UTC'));
        }

        return new self($id, $type, $severity, $source, $occurred_at, $context);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function type(): SecurityEventType
    {
        return $this->type;
    }

    public function severity(): Severity
    {
        return $this->severity;
    }

    public function source(): string
    {
        return $this->source;
    }

    /**
     * Occurrence instant. DateTimeImmutable is inherently immutable,
     * so returning it directly cannot leak mutable state.
     */
    public function occurred_at(): \DateTimeImmutable
    {
        return $this->occurred_at;
    }

    /**
     * Context copy. PHP arrays are returned by value, so callers
     * cannot mutate internal state through the result.
     *
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     */
    public function context(): array
    {
        return $this->context;
    }

    /**
     * Context discipline: non-empty string keys; values limited to
     * scalars, null, or one level of scalar/null leaves. Objects
     * (including closures and dates), resources, deeper nesting, and
     * arbitrary graphs are rejected — no serialization hazards, no
     * unbounded assumptions. Module-specific sensitive-data policy
     * arrives with future consumers; do not put secrets here.
     *
     * The parameter is deliberately typed array<mixed>: validation exists
     * precisely for dynamic callers that static types cannot constrain.
     *
     * @param array<mixed> $context
     * @throws \InvalidArgumentException On any unsupported shape.
     */
    private static function assert_valid_context(array $context): void
    {
        foreach ($context as $key => $value) {
            if (!is_string($key) || $key === '') {
                throw new \InvalidArgumentException('Security event context keys must be non-empty strings.');
            }

            if (is_scalar($value) || $value === null) {
                continue;
            }

            if (is_array($value)) {
                self::assert_valid_nested($value, $key);
                continue;
            }

            throw new \InvalidArgumentException(
                sprintf('Security event context key "%s" holds an unsupported value; use scalars, null, or one level of scalar/null values.', $key) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }

    /**
     * @param array<int|string,mixed> $nested
     * @throws \InvalidArgumentException On objects, resources or deeper nesting.
     */
    private static function assert_valid_nested(array $nested, string $key): void
    {
        foreach ($nested as $leaf) {
            if (is_scalar($leaf) || $leaf === null) {
                continue;
            }

            throw new \InvalidArgumentException(
                sprintf('Security event context key "%s" must not nest arrays, objects or resources.', $key) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }
}
