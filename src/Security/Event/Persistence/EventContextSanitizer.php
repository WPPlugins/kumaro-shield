<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Persistence privacy boundary (M2.2 foundation).
 *
 * M2.1 context mechanics allow generic structures — this class
 * decides what may actually be stored permanently. It redacts
 * sensitive values, enforces hard storage bounds, and truncates
 * over-long strings deterministically. Purpose-built for persistence
 * safety: never WordPress HTML sanitization, never
 * sanitize_text_field() over structured evidence (which would mangle
 * forensic meaning).
 *
 * Policy (defensive baseline — documented as incomplete by design):
 * case-insensitive substring match on key fragments covering
 * passwords, passcodes, secrets, tokens, sessions, cookies,
 * authorization material, API keys, nonces and raw request bodies.
 * Matches redact the VALUE with a fixed marker; structure is kept.
 * Over-redaction of exotic benign keys is accepted over leakage.
 */
final class EventContextSanitizer
{
    /**
     * Stable redaction marker. Fixed, non-reversible, secret-free.
     */
    public const REDACTED = '[redacted]';

    /**
     * Maximum top-level context keys per event.
     */
    public const MAX_TOP_LEVEL_KEYS = 32;

    /**
     * Maximum total nested leaf values per event.
     */
    public const MAX_NESTED_VALUES = 128;

    /**
     * Maximum bytes per string value (UTF-8-safe truncation).
     */
    public const MAX_STRING_LENGTH = 1024;

    /**
     * Maximum encoded JSON context payload in bytes.
     */
    public const MAX_TOTAL_BYTES = 65536;

    /**
     * @var string[] Lowercase sensitive-key fragments.
     */
    private const SENSITIVE_FRAGMENTS = [
        'password',
        'passwd',
        'passcode',
        'secret',
        'token',
        'session',
        'cookie',
        'authorization',
        'bearer',
        'apikey',
        'api_key',
        'private_key',
        'nonce',
        'access_token',
        'refresh_token',
        'id_token',
        'credit_card',
        'card_number',
        'ssn',
        'request_body',
        'raw_body',
    ];

    /**
     * Sanitize a validated event context for storage. Pure: the input
     * array is never mutated; a sanitized copy is returned.
     *
     * Counts beyond policy fail visibly (PersistenceException) —
     * producers must bound their own context. Over-long strings are
     * truncated deterministically (head preserved, valid UTF-8 kept);
     * anything else keeps exact values.
     *
     * @param array<string,scalar|null|array<int|string,scalar|null>> $context
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     * @throws PersistenceException On key/value count violations.
     */
    public function sanitize(array $context): array
    {
        if (count($context) > self::MAX_TOP_LEVEL_KEYS) {
            throw new PersistenceException(
                sprintf(
                    'Security event context exceeds %d top-level keys.',
                    self::MAX_TOP_LEVEL_KEYS // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $sanitized    = [];
        $nested_count = 0;

        foreach ($context as $key => $value) {
            if (strlen($key) > self::MAX_STRING_LENGTH) {
                throw new PersistenceException('Security event context key exceeds the maximum string length.');
            }

            if (self::is_sensitive_key($key)) {
                $sanitized[$key] = self::REDACTED;
                continue;
            }

            if (is_array($value)) {
                $sanitized[$key] = $this->sanitize_nested($value, $nested_count);
                continue;
            }

            $sanitized[$key] = self::bound_string($value);
        }

        return $sanitized;
    }

    /**
     * Array keys are int|string by engine guarantee, so the key guard
     * below only constrains the documented contract, not runtime shapes.
     *
     * @param array<int|string,scalar|null> $nested
     * @param int &$nested_count Running total across all nested arrays.
     * @return array<int|string,scalar|null>
     * @throws PersistenceException On nested-value count violations.
     */
    private function sanitize_nested(array $nested, int &$nested_count): array
    {
        $clean = [];

        foreach ($nested as $nested_key => $leaf) {
            $nested_count++;

            if ($nested_count > self::MAX_NESTED_VALUES) {
                throw new PersistenceException(
                    sprintf(
                        'Security event context exceeds %d nested values.',
                        self::MAX_NESTED_VALUES // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    )
                );
            }

            if (self::is_sensitive_key((string) $nested_key)) {
                $clean[$nested_key] = self::REDACTED;
                continue;
            }

            $clean[$nested_key] = self::bound_string($leaf);
        }

        return $clean;
    }

    /**
     * @param scalar|null $value
     * @return scalar|null
     */
    private static function bound_string($value)
    {
        if (!is_string($value) || strlen($value) <= self::MAX_STRING_LENGTH) {
            return $value;
        }

        $cut = substr($value, 0, self::MAX_STRING_LENGTH);

        while ($cut !== '' && preg_match('//u', $cut) !== 1) {
            $cut = substr($cut, 0, -1);
        }

        return $cut;
    }

    private static function is_sensitive_key(string $key): bool
    {
        $lower = strtolower($key);

        foreach (self::SENSITIVE_FRAGMENTS as $fragment) {
            if (strpos($lower, $fragment) !== false) {
                return true;
            }
        }

        return false;
    }
}
