<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Builtin v1 heuristic set (M5.8 foundation).
 *
 * Three characteristic families, each requiring combinations,
 * density, or scale — never a bare function token (bare eval or
 * decode uses occur throughout legitimate code and are
 * refusal-tested by the false-positive corpus instead).
 *
 * Threshold research (M5.8 §47, disposable scans, no network):
 * WordPress core wp-includes 1059 files peaks at a 91 byte
 * base64-like run; wp-admin 242 files peaks at 87; TT25 99
 * files peak near short literals; Kumaro Shield src 319 files
 * peaks at 51. Zero files in that 1719 file corpus reach 512,
 * so the H1 blob floor carries a greater than fivefold margin
 * and the H3 floor a greater than twentyfold margin. The strict
 * H2 cluster (decode plus a second primitive in one window)
 * is silent across the same corpus, while the naive two-of-any
 * variant fires on three legitimate HTTP decompression helpers
 * — which is why v1 requires the decode member.
 *
 * Self-reference hygiene: parameter lists carry bare names
 * without call shapes, and prose names primitives without
 * trailing call punctuation, so this definition file holds no
 * complete call shape contiguously and cannot trigger its own
 * engine. No path exemption exists anywhere: Kumaro Shield
 * files scan like any others, and stay silent because the
 * measured characteristics are absent, not because the scanner
 * looks away.
 *
 * Per-heuristic rationale (observable property, why it is
 * unusual, legitimate triggers, syntax-blind limitation) lives
 * in each description. Deferred families (not evidence gaps,
 * just unbuilt): entropy windows (poor precision on minified
 * and compressed-legitimate blobs), long-line alone (minified
 * code), request-input plus execution (M5.7 owns the narrow
 * deterministic shapes), and wider-spacing tiers (kept bounded
 * by the 16 whitespace rule).
 */
final class BuiltinHeuristicRegistry
{
    public const HEURISTIC_SET_VERSION = 'm5.8-v1';

    /**
     * @var string[] All v1 script extensions (uniform scope: an
     *   unusual characteristic in `.inc` is equally reviewable).
     */
    private static $script_extensions = [
        '.php', '.phtml', '.php3', '.php4', '.php5', '.php7', '.php8', '.inc',
    ];

    public static function heuristic_set_version(): string
    {
        return self::HEURISTIC_SET_VERSION;
    }

    public static function create(): HeuristicRegistry
    {
        return HeuristicRegistry::create([
            HeuristicDefinition::create(
                'encoded_blob_near_dynamic_execution',
                1,
                'Encoded blob near dynamic execution indicator',
                'Observable: a contiguous base64-alphabet run of at least 512 bytes occurring within 1024 bytes of a dynamic-execution call shape from eval, assert, call_user_func, or create_function. Rationale: legitimate sources rarely place large encoded-like blobs adjacent to such call shapes in the same region; layered loader shapes do. Legitimate triggers: documentation examples, test fixtures carrying synthetic blobs, or data-URI style literals coincidentally near unrelated helpers. Limitation: the analyzer is syntax-blind and cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or test data, so every observation from this heuristic is characteristic evidence and requires review.',
                HeuristicCategory::ENCODED_EXECUTION_CONTEXT,
                HeuristicDefinition::SEVERITY_HIGH,
                HeuristicDefinition::CONFIDENCE_MEDIUM,
                HeuristicProvenance::KUMARO_BUILTIN,
                [
                    'blob_min_length' => 512,
                    'proximity_bytes' => 1024,
                    'exec_names'      => ['eval', 'assert', 'call_user_func', 'create_function'],
                ],
                self::$script_extensions
            ),
            HeuristicDefinition::create(
                'layered_obfuscation_function_cluster',
                1,
                'Layered decoding function cluster indicator',
                'Observable: the base64_decode shape plus one of gzinflate, gzuncompress, gzdecode, or str_rot13 within a 1024 byte window. Rationale: legitimate code rarely layers decoding and decompression primitives in one small region; HTTP decompression helpers use the gz family without base64_decode, which is why requiring base64_decode keeps those helpers quiet. Legitimate triggers: backup or export helpers handling several encodings, compatibility shims probing several decoders, or documentation listing several helpers together. Limitation: the analyzer is syntax-blind and cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or test data, so every observation from this heuristic is characteristic evidence and requires review.',
                HeuristicCategory::OBFUSCATION_CLUSTER,
                HeuristicDefinition::SEVERITY_HIGH,
                HeuristicDefinition::CONFIDENCE_LOW,
                HeuristicProvenance::KUMARO_BUILTIN,
                [
                    'proximity_bytes'      => 1024,
                    'primary_decode_name'  => 'base64_decode',
                    'secondary_names'      => ['gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13'],
                ],
                self::$script_extensions
            ),
            HeuristicDefinition::create(
                'abnormally_long_encoded_literal',
                1,
                'Abnormally long encoded-like literal indicator',
                'Observable: a single contiguous base64-alphabet run of at least 2048 bytes. Rationale: measured benign sources peak near 91 bytes for such runs, so 2048 carries a wide margin above ordinary code, strings, and identifiers. Legitimate triggers: embedded data URIs, certificate style blobs, generated fixtures, or documentation carrying long sample blobs. Limitation: the analyzer is syntax-blind and cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or test data, so every observation from this heuristic is weak characteristic evidence and requires review.',
                HeuristicCategory::LONG_ENCODED_LITERAL,
                HeuristicDefinition::SEVERITY_MEDIUM,
                HeuristicDefinition::CONFIDENCE_LOW,
                HeuristicProvenance::KUMARO_BUILTIN,
                [
                    'min_run_length' => 2048,
                ],
                self::$script_extensions
            ),
        ]);
    }
}
