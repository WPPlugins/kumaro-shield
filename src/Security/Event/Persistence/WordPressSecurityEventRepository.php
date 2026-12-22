<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventId;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;

/**
 * WordPress-backed security-event repository (M2.2 foundation).
 *
 * Explicit field mapping only — never PHP serialization. All
 * variable values travel as bound parameters against fixed,
 * backticked identifiers; table name is trusted composition
 * (prefix + fixed suffix) supplied at construction. Sanitization
 * runs inside save(), so every write path is covered. Times are
 * UTC 'Y-m-d H:i:s' both ways; hydration revalidates every field
 * and treats stored content as untrusted (see hydrate()).
 */
final class WordPressSecurityEventRepository implements SecurityEventRepository
{
    /**
     * Hard ceiling for recent() listings.
     */
    public const MAX_RECENT_LIMIT = 100;

    /**
     * Rows removed per DELETE statement (bounded locks).
     */
    public const DELETE_BATCH_SIZE = 1000;

    /**
     * Canonical database datetime representation (always UTC).
     */
    public const DATETIME_FORMAT = 'Y-m-d H:i:s';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string Fixed trusted table name.
     */
    private $table;

    /**
     * @var EventContextSanitizer
     */
    private $sanitizer;

    /**
     * @throws \InvalidArgumentException On an empty table name.
     */
    public function __construct(
        DatabaseConnection $connection,
        string $table,
        ?EventContextSanitizer $sanitizer = null
    ) {
        if ($table === '') {
            throw new \InvalidArgumentException('Security event repository requires a table name.');
        }

        $this->connection = $connection;
        $this->table      = $table;
        $this->sanitizer  = $sanitizer ?? new EventContextSanitizer();
    }

    /**
     * @throws PersistenceException On duplicate identity, policy
     *     violation, encoding failure or storage failure.
     */
    public function save(SecurityEvent $event): void
    {
        if ($this->find_by_id($event->id()) !== null) {
            throw new PersistenceException(
                sprintf('Security event "%s" is already persisted.', $event->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $json = $this->encode_context($event);

        $this->connection->insert($this->table, [
            'event_id'     => $event->id(),
            'event_type'   => $event->type()->value(),
            'severity'     => $event->severity()->value(),
            'source'       => $event->source(),
            'occurred_at'  => $event->occurred_at()->format(self::DATETIME_FORMAT),
            'context_json' => $json,
            'created_at'   => (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(self::DATETIME_FORMAT),
        ]);
    }

    /**
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_by_id(string $event_id): ?SecurityEvent
    {
        SecurityEventId::assert_valid($event_id);

        $row = $this->connection->fetch_one(
            'SELECT `event_id`, `event_type`, `severity`, `source`, `occurred_at`, `context_json`, `created_at`'
            . ' FROM `' . $this->table . '` WHERE `event_id` = %s',
            [$event_id]
        );

        if ($row === null) {
            return null;
        }

        return self::hydrate($row);
    }

    /**
     * @return SecurityEvent[]
     * @throws \InvalidArgumentException On out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array
    {
        if ($limit < 1 || $limit > self::MAX_RECENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Recent-event limit must be between 1 and %d.', self::MAX_RECENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $rows = $this->connection->fetch_all(
            'SELECT `event_id`, `event_type`, `severity`, `source`, `occurred_at`, `context_json`, `created_at`'
            . ' FROM `' . $this->table . '` ORDER BY `occurred_at` DESC, `id` DESC LIMIT %d',
            [$limit]
        );

        $events = [];

        foreach ($rows as $row) {
            $events[] = self::hydrate($row);
        }

        return $events;
    }

    /**
     * @param array<int,mixed> $types
     * @return SecurityEvent[]
     * @throws \InvalidArgumentException On empty/invalid types or out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent_by_types(array $types, int $limit): array
    {
        if ($limit < 1 || $limit > self::MAX_RECENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Recent-event limit must be between 1 and %d.', self::MAX_RECENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $values = array_values($types);

        if (count($values) === 0) {
            throw new \InvalidArgumentException('Recent-event type filter must not be empty.');
        }

        foreach ($values as $type) {
            if (!is_string($type) || $type === '') {
                throw new \InvalidArgumentException('Recent-event type filter must hold non-empty strings.');
            }
        }

        // Placeholders are fixed Composition (%s per type, one %d
        // limit); every variable value travels bound, never
        // interpolated — the fake seam asserts this property.
        $placeholders = implode(',', array_fill(0, count($values), '%s'));
        $params       = $values;
        $params[]     = $limit;

        $rows = $this->connection->fetch_all(
            'SELECT `event_id`, `event_type`, `severity`, `source`, `occurred_at`, `context_json`, `created_at`'
            . ' FROM `' . $this->table . '` WHERE `event_type` IN (' . $placeholders . ')'
            . ' ORDER BY `occurred_at` DESC, `id` DESC LIMIT %d',
            $params
        );

        $events = [];

        foreach ($rows as $row) {
            $events[] = self::hydrate($row);
        }

        return $events;
    }

    /**
     * Delete rows with occurred_at strictly before $cutoff
     * (the boundary instant itself is preserved), oldest first,
     * in bounded batches.
     *
     * @throws PersistenceException On storage failure.
     */
    public function delete_older_than(\DateTimeImmutable $cutoff): int
    {
        $boundary = $cutoff->setTimezone(new \DateTimeZone('UTC'))->format(self::DATETIME_FORMAT);
        $total    = 0;

        do {
            $deleted = $this->connection->execute(
                'DELETE FROM `' . $this->table . '` WHERE `occurred_at` < %s ORDER BY `occurred_at` ASC LIMIT %d',
                [$boundary, self::DELETE_BATCH_SIZE]
            );
            $total += $deleted;
        } while ($deleted >= self::DELETE_BATCH_SIZE);

        return $total;
    }

    /**
     * Sanitize then JSON-encode context. Deterministic flags; any
     * encoding failure or byte-cap breach fails visibly — a record
     * is never persisted half-sanitized.
     *
     * @throws PersistenceException
     */
    private function encode_context(SecurityEvent $event): string
    {
        $sanitized = $this->sanitizer->sanitize($event->context());
        $json      = json_encode($sanitized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if (!is_string($json)) {
            throw new PersistenceException(
                sprintf('Security event "%s" context could not be encoded.', $event->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if (strlen($json) > EventContextSanitizer::MAX_TOTAL_BYTES) {
            throw new PersistenceException(
                sprintf(
                    'Security event "%s" context exceeds %d bytes.',
                    $event->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    EventContextSanitizer::MAX_TOTAL_BYTES // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return $json;
    }

    /**
     * Rebuild a domain event from a stored row. Stored content is
     * untrusted: every field is revalidated, JSON is decoded with
     * explicit failure behavior, and any violation becomes a
     * PersistenceException — never a silently trusted object and
     * never mistaken absence.
     *
     * @param array<string,mixed> $row
     * @throws PersistenceException On any malformed content.
     */
    private static function hydrate(array $row): SecurityEvent
    {
        try {
            $type       = new SecurityEventType(self::string_field($row, 'event_type'));
            $severity   = Severity::from_string(self::string_field($row, 'severity'));
            $source     = self::string_field($row, 'source');
            $occurred   = self::parse_utc(self::string_field($row, 'occurred_at'));
            $context    = self::decode_context(self::string_field($row, 'context_json'));
            $event_id   = self::string_field($row, 'event_id');

            return SecurityEvent::create($type, $severity, $source, $context, $occurred, $event_id);
        } catch (\InvalidArgumentException $e) {
            throw new PersistenceException('Stored security event failed validation: ' . $e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rethrow composing inner validation text; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function string_field(array $row, string $field): string
    {
        if (!isset($row[$field]) || !is_string($row[$field])) {
            throw new PersistenceException(
                sprintf('Stored security event has an invalid "%s" field.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $row[$field];
    }

    /**
     * @throws PersistenceException
     */
    private static function parse_utc(string $value): \DateTimeImmutable
    {
        $parsed = \DateTimeImmutable::createFromFormat(self::DATETIME_FORMAT, $value, new \DateTimeZone('UTC'));

        if (!($parsed instanceof \DateTimeImmutable)) {
            throw new PersistenceException('Stored security event has an invalid "occurred_at" timestamp.');
        }

        return $parsed;
    }

    /**
     * Decode and revalidate the context payload. Decoded leaves are
     * checked explicitly (defense in depth at the trust boundary)
     * before SecurityEvent::create() applies domain validation again.
     *
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     * @throws PersistenceException
     */
    private static function decode_context(string $json): array
    {
        $decoded = json_decode($json, true);

        if (!is_array($decoded)) {
            throw new PersistenceException('Stored security event has an invalid context payload.');
        }

        $context = [];

        foreach ($decoded as $key => $value) {
            if (!is_string($key) || $key === '') {
                throw new PersistenceException('Stored security event has an invalid context key.');
            }

            if (is_scalar($value) || $value === null) {
                $context[$key] = $value;
                continue;
            }

            if (is_array($value)) {
                $context[$key] = self::decode_nested($value, $key);
                continue;
            }

            throw new PersistenceException(
                sprintf('Stored security event context key "%s" holds an unsupported value.', $key) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $context;
    }

    /**
     * @param array<array-key,mixed> $nested
     * @return array<int|string,scalar|null>
     * @throws PersistenceException
     */
    private static function decode_nested(array $nested, string $key): array
    {
        $clean = [];

        foreach ($nested as $nested_key => $leaf) {
            if (!is_scalar($leaf) && $leaf !== null) {
                throw new PersistenceException(
                    sprintf('Stored security event context key "%s" holds an unsupported nested value.', $key) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $clean[$nested_key] = $leaf;
        }

        return $clean;
    }
}
