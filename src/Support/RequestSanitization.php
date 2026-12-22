<?php

declare(strict_types=1);

namespace Kumaro\Shield\Support;

/**
 * Request-value sanitization boundary (WPORG review-01 WP2/WP3).
 *
 * Scalar-gates, length-bounds, and WordPress-sanitizes single request
 * values (nonces, action tokens, identifiers, display filters, review
 * notes) before they reach verification, comparison, persistence, or —
 * critically — the pluggable wp_verify_nonce() boundary. Returns null
 * for anything unusable (non-strings, empties, overlong input, or
 * input that sanitizes down to nothing) so callers fail closed with
 * their existing rejection paths.
 *
 * Intake is per-field (CTO-RC09-03): the settings-page intake
 * first establishes each recognized field's presence in the raw
 * request array, rejects unexpected types and shapes and
 * overlong raw values WITHOUT unslashing, then unslashes the
 * selected scalar exactly once and hands the allowlisted subset
 * to pick() below. Whole raw snapshots are never handed onward,
 * and unexpected arrays are never recursively unslashed. These
 * helpers deliberately do NOT unslash again, because a second
 * stripslashes pass would corrupt legitimate backslash-bearing
 * free text while adding nothing for the token-shaped fields
 * (nonces, actions, control IDs, hex IDs), which can never
 * legitimately contain a backslash. Direct callers must pass
 * pick()-extracted arrays (or equally allowlisted, sanitized
 * equivalents), matching the documented @param contract of
 * every handle()/summary() entry point.
 *
 * Outside a WordPress runtime the sanitize_* functions are absent.
 * The helpers then fail closed (null) UNLESS the explicitly
 * controlled test boundary KUMARO_SHIELD_TESTING is defined
 * (set only by tests/bootstrap.php, which production never
 * loads), in which case they degrade to scalar-gate +
 * length-bound identity so unit tests exercise the same rejection
 * paths without WordPress. Production input handling therefore
 * never silently becomes unsanitized when an expected
 * sanitization dependency is missing.
 * Monitor-only sensor intake (Firewall/Abuse request snapshots) is
 * intentionally NOT routed through here: raw attack evidence must
 * reach detection unsanitized, and those paths never verify, persist,
 * execute, or output the values.
 *
 * RC11 acceptance contract (KSS-OD-WPR-11 D71): single-line
 * security tokens reject prohibited bytes (C0 controls incl.
 * VT/FF/NUL, DEL, C1, malformed UTF-8) BEFORE any trimming or
 * sanitization; only space/tab outer padding is stripped and
 * the sanitizer output must match the core byte-for-byte.
 * PHP trim() equality is never an acceptance rule (its charset
 * also strips VT/NUL). Multiline human text rejects the same
 * prohibited bytes (tab/LF/CRLF permitted) before sanitization.
 */
final class RequestSanitization
{
    /**
     * Transport bound for single-line token fields (nonces, actions,
     * control IDs, run IDs, fingerprints, classifications, filters,
     * request method). Generous on purpose: domain rules (exact
     * allowlists, ID patterns, hash_equals) still decide validity.
     */
    public const MAX_TOKEN_LENGTH = 255;

    /**
     * Transport bound for multi-line free text (finding review notes).
     * Domain rules (non-empty after trim, Finding length cap) still decide.
     */
    public const MAX_TEXTAREA_LENGTH = 2000;

    /**
     * Sanitize one single-line request value.
     *
     * @param mixed $value Untrusted request value (already unslashed).
     * @return string|null Sanitized non-empty string within $max_length, else null.
     */
    public static function text($value, int $max_length = self::MAX_TOKEN_LENGTH): ?string
    {
        if (!is_string($value) || $value === '') {
            return null;
        }

        if (strlen($value) > $max_length) {
            return null;
        }

        // RC11 (D-B03-01/02): prohibited bytes are rejected BEFORE
        // sanitization and only space/tab outer padding is stripped.
        // Sanitizer output must match the core byte-for-byte; the
        // previous trim()-equality also stripped VT/NUL and thus
        // repaired malformed tokens into valid ones.
        $core = self::token_core($value);

        if ($core === null || $core === '') {
            return null;
        }

        if (function_exists('sanitize_text_field')) {
            // sanitize_text_field(string): string per the WordPress
            // contract (same trust as wp_unslash/wp_kses elsewhere).
            $sanitized = sanitize_text_field($core);

            if ($sanitized === '' || strlen($sanitized) > $max_length || $sanitized !== $core) {
                return null;
            }

            return $sanitized;
        }

        // Presence-only by design: see class docblock.
        if (defined('KUMARO_SHIELD_TESTING')) {
            return $core;
        }

        return null;
    }

    /**
     * Prohibited-byte gate for single-line security tokens (RC11):
     * valid UTF-8 required; only space/tab outer padding is
     * stripped; the remaining core must contain no C0 control
     * (including internal tab, VT, FF, NUL, LF, CR), no DEL, and
     * no C1 control (UTF-8 U+0080..U+009F). Legitimate multibyte
     * Unicode passes untouched.
     *
     * @return string|null Edge-trimmed core, or null when prohibited.
     */
    private static function token_core(string $value): ?string
    {
        if (preg_match('//u', $value) !== 1) {
            return null;
        }

        $core = trim($value, " \t");

        if (preg_match("/[\x00-\x1F\x7F]/", $core) === 1) {
            return null;
        }

        if (preg_match('/[\xC2][\x80-\x9F]/', $core) === 1) {
            return null;
        }

        return $core;
    }

    /**
     * Sanitize one multi-line request value (preserves newlines).
     *
     * @param mixed $value Untrusted request value (already unslashed).
     * @return string|null Sanitized non-empty string within $max_length, else null.
     */
    public static function textarea($value, int $max_length = self::MAX_TEXTAREA_LENGTH): ?string
    {
        if (!is_string($value) || $value === '') {
            return null;
        }

        if (strlen($value) > $max_length) {
            return null;
        }

        // RC11 (D-B03-04): the multiline gate rejects prohibited
        // bytes (C0 except tab/LF/CRLF, DEL, C1, malformed UTF-8,
        // lone CR) BEFORE sanitization, so control bytes can never
        // be persisted. CRLF canonicalizes to LF and space/tab/LF
        // edges are the only permitted padding.
        if (!self::proxies_are_clean($value)) {
            return null;
        }

        $canonical = trim(str_replace("\r\n", "\n", $value), " \t\n");

        if ($canonical === '') {
            return null;
        }

        if (function_exists('sanitize_textarea_field')) {
            // sanitize_textarea_field(string): string per the
            // WordPress contract (same trust as wp_unslash/wp_kses).
            $sanitized = sanitize_textarea_field($canonical);

            if ($sanitized === '' || strlen($sanitized) > $max_length || $sanitized !== $canonical) {
                return null;
            }

            return $sanitized;
        }

        // Presence-only by design: see class docblock.
        if (defined('KUMARO_SHIELD_TESTING')) {
            return $canonical;
        }

        return null;
    }

    /**
     * Build an allowlisted payload from one unslashed request array.
     *
     * Only fields named in $spec can appear in the result — every
     * other submitted key is dropped at the boundary and never
     * reaches a handler. A spec field present in $source always
     * appears in the result: sanitized on success, or null (the
     * present-but-invalid marker handlers already fail closed on),
     * so present-vs-absent dispatch semantics are preserved without
     * forwarding raw invalid values. The empty string is kept as
     * the empty marker for text/textarea kinds so callers that
     * distinguish missing from empty keep their existing messages.
     *
     * Kinds:
     * - text:     token contract (RC11): prohibited bytes rejected
     *             before sanitization; only space/tab outer padding
     *             stripped; sanitizer output must equal the core
     *             byte-for-byte, so malformed tokens are never repaired.
     * - textarea: human multiline text under the prohibited-byte
     *             gate (tab/LF/CRLF permitted), CRLF canonicalized,
     *             sanitizer must leave the canonical value unchanged.
     * - digits:   token contract, then optional-minus digits only;
     *             tag-wrapped or control-padded digits are rejected,
     *             never silently repaired into valid numbers.
     * - flag:     checkbox flag; only the value '1' (or the API
     *             shapes 1/true) survives, as the string '1'.
     * - proxies:  trusted-proxy textarea under the CTO-RC09-01/02
     *             extraction boundary: unauthorized control bytes,
     *             malformed UTF-8, and lone carriage returns are
     *             rejected BEFORE any trimming or sanitization;
     *             CRLF is then canonicalized to LF, and the value
     *             must survive sanitize_textarea_field() unchanged
     *             (reject-if-changed). The result is a canonical
     *             LF-joined string (or the '' empty marker);
     *             per-entry IP/CIDR validation remains the single
     *             authority in TrustedProxyConfiguration. No raw
     *             submission bytes propagate past this boundary.
     *
     * @param array<mixed> $source Already-unslashed request values.
     * @param array<string,array{0:string,1:int}> $spec Field => [kind, max length].
     * @return array<string,mixed> Extracted payload (spec keys only).
     */
    public static function pick(array $source, array $spec): array
    {
        $payload = [];

        foreach ($spec as $field => $definition) {
            if (!array_key_exists($field, $source)) {
                continue;
            }

            $kind       = $definition[0];
            $max_length = $definition[1] > 0 ? $definition[1] : self::MAX_TOKEN_LENGTH;

            $payload[$field] = self::pick_value($source[$field], $kind, $max_length);
        }

        return $payload;
    }

    /**
     * @param mixed $value Untrusted request value (already unslashed).
     * @return mixed Sanitized value, empty-string marker, or null when unusable.
     */
    private static function pick_value($value, string $kind, int $max_length)
    {
        if ($kind === 'text') {
            if ($value === '') {
                return '';
            }

            // text() enforces the RC11 token contract itself:
            // prohibited bytes rejected pre-sanitization, only
            // space/tab outer padding stripped, byte-identical
            // sanitizer output required (reject-if-changed).
            return self::text($value, $max_length);
        }

        if ($kind === 'textarea') {
            if ($value === '') {
                return '';
            }

            return self::textarea($value, $max_length);
        }

        if ($kind === 'digits') {
            return self::digits($value, $max_length);
        }

        if ($kind === 'flag') {
            if ($value === true || $value === 1) {
                return '1';
            }

            if (!is_string($value)) {
                return null;
            }

            // Token contract via text(): a tagged, control-padded,
            // or otherwise malformed checkbox value must not be
            // repaired into the checked value '1'.
            $sanitized = self::text($value, $max_length);

            return $sanitized === '1' ? '1' : null;
        }

        if ($kind === 'proxies') {
            if ($value === '') {
                return '';
            }

            if (!is_string($value) || strlen($value) > $max_length) {
                return null;
            }

            return self::proxies($value, $max_length);
        }

        return null;
    }

    /**
     * Unauthorized-control-byte gate for multiline proxy input
     * (CTO-RC09-02), applied BEFORE trimming, normalization, or
     * sanitization so invalid bytes can never be repaired into
     * valid entries. Permitted bytes: printable ASCII and UTF-8
     * multibyte sequences, horizontal tab, LF, and CRLF pairs.
     * Rejected: NUL and all other C0 controls (incl. VT/FF),
     * DEL and C1 controls, lone CR, and malformed UTF-8.
     *
     * @param mixed $value Untrusted request value (already unslashed).
     */
    public static function proxies_are_clean($value): bool
    {
        if (!is_string($value)) {
            return false;
        }

        if (preg_match('//u', $value) !== 1) {
            return false;
        }

        // Lone CR: every CR must be part of a CRLF pair.
        if (preg_match("/\r(?!\n)/", $value) === 1) {
            return false;
        }

        // C0 controls except TAB/LF/CR, plus DEL (0x7F). Bytes >=
        // 0x80 are UTF-8 lead/continuation bytes (validity proven
        // above); C1 controls encoded as UTF-8 (U+0080..U+009F)
        // are rejected by the explicit range check.
        if (preg_match("/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/", $value) === 1) {
            return false;
        }

        if (preg_match('/[\xC2-\xC2][\x80-\x9F]/', $value) === 1) {
            return false;
        }

        return true;
    }

    /**
     * Canonicalize a trusted-proxy textarea after the control-byte
     * gate: CRLF becomes LF (the one permitted normalization),
     * then the value must survive sanitize_textarea_field()
     * byte-identical (reject-if-changed), so markup, controls, or
     * encoding tricks can never be repaired into valid entries.
     * Per-entry validation stays with TrustedProxyConfiguration.
     *
     * @return string|null Canonical LF string, '' when empty, else null.
     */
    private static function proxies(string $value, int $max_length): ?string
    {
        if (!self::proxies_are_clean($value)) {
            return null;
        }

        // RC11 (D-B02-01): legitimate surrounding whitespace
        // (space/tab edges, trailing newline) is canonicalized
        // BEFORE the sanitizer equality check, so WordPress'
        // whole-string trim no longer rejects valid formatting.
        // Prohibited bytes were already rejected above; the
        // reject-if-changed comparison is otherwise preserved.
        $canonical = trim(str_replace("\r\n", "\n", $value), " \t\n");

        if ($canonical === '') {
            return '';
        }

        if (function_exists('sanitize_textarea_field')) {
            $sanitized = sanitize_textarea_field($canonical);

            if ($sanitized !== $canonical || strlen($sanitized) > $max_length) {
                return null;
            }

            return $sanitized;
        }

        if (defined('KUMARO_SHIELD_TESTING')) {
            return $canonical;
        }

        return null;
    }

    /**
     * Integer-shaped string under reject-if-changed sanitization:
     * sanitization must not alter the trimmed value, and the result
     * must be an optional minus followed by digits only.
     *
     * @param mixed $value Untrusted request value (already unslashed).
     */
    private static function digits($value, int $max_length): ?string
    {
        if (is_int($value)) {
            $value = (string) $value;
        }

        if (!is_string($value) || $value === '') {
            return null;
        }

        // RC12 (D-R01-01): raw length enforced BEFORE
        // canonicalization, mirroring text(). Padding must not
        // let an oversized raw value pass because its trimmed
        // core is short.
        if (strlen($value) > $max_length) {
            return null;
        }

        // RC11 token contract: prohibited bytes rejected before
        // sanitization; only space/tab outer padding stripped.
        $core = self::token_core($value);

        if ($core === null || $core === '') {
            return null;
        }

        $sanitized = self::text($core, $max_length);

        if ($sanitized === null) {
            return null;
        }

        if (preg_match('/^-?\d+$/', $sanitized) !== 1) {
            return null;
        }

        return $sanitized;
    }
}
