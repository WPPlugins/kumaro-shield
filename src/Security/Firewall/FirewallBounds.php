<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Centralized resource ceilings for the M6 firewall request layer.
 *
 * Every bound lives here so limits cannot drift between parsers.
 * Values are architecture constants (M6.1 §35/M6.2): not
 * administrator-configurable, never derived from client input, and
 * never used to size an allocation — they only cap how much is
 * inspected before inspection is declared incomplete.
 */
final class FirewallBounds
{
    /**
     * Maximum percent-decode passes applied to any representation.
     * Never decode-until-stable; post-budget shapes stay encoded.
     */
    public const MAX_DECODE_PASSES = 2;

    /**
     * Maximum raw query bytes inspected before parsing.
     */
    public const MAX_QUERY_BYTES = 65536;

    /**
     * Maximum total header bytes inspected across allowlisted headers.
     */
    public const MAX_HEADER_BYTES_INSPECTED = 16384;

    /**
     * Maximum request body bytes inspected.
     */
    public const MAX_BODY_BYTES_INSPECTED = 262144;

    /**
     * Maximum parameters counted across sources before stopping.
     */
    public const MAX_PARAMETER_COUNT = 256;

    /**
     * Maximum bytes inspected per parameter value.
     */
    public const MAX_PARAMETER_VALUE_BYTES = 8192;

    /**
     * Maximum bytes retained per parameter key.
     */
    public const MAX_PARAMETER_KEY_BYTES = 256;

    /**
     * Maximum parameter keys recorded per structure view.
     */
    public const MAX_KEYS_RECORDED = 64;

    /**
     * Maximum duplicate keys recorded per structure view.
     */
    public const MAX_DUPLICATE_KEYS_RECORDED = 16;

    /**
     * Maximum JSON nesting depth accepted by the bounded parser.
     */
    public const MAX_JSON_DEPTH = 8;

    /**
     * Maximum JSON object/array nodes visited while counting keys.
     */
    public const MAX_JSON_NODES_VISITED = 4096;

    /**
     * Maximum top-level JSON keys recorded.
     */
    public const MAX_JSON_KEYS_RECORDED = 64;

    /**
     * Maximum request path bytes inspected.
     */
    public const MAX_PATH_BYTES = 8192;

    /**
     * Maximum HTTP method token length.
     */
    public const MAX_METHOD_LENGTH = 32;

    /**
     * Maximum Host value length.
     */
    public const MAX_HOST_LENGTH = 253;

    /**
     * Maximum media-type length retained.
     */
    public const MAX_MEDIA_TYPE_BYTES = 128;

    /**
     * Maximum single allowlisted header value retained.
     */
    public const MAX_HEADER_VALUE_BYTES = 1024;

    /**
     * Maximum headers recorded.
     */
    public const MAX_HEADERS_RECORDED = 64;

    /**
     * Maximum cookie names recorded.
     */
    public const MAX_COOKIE_NAMES_RECORDED = 64;

    /**
     * Maximum uploaded-file entries recorded per request.
     */
    public const MAX_FILES_RECORDED = 32;

    /**
     * Maximum filename bytes retained (display-safe, no paths).
     */
    public const MAX_FILENAME_BYTES = 255;

    /**
     * Maximum request identifier length.
     */
    public const MAX_REQUEST_ID_LENGTH = 64;

    /**
     * Maximum incompleteness reasons retained per context.
     */
    public const MAX_COMPLETENESS_REASONS = 8;

    /**
     * Maximum Content-Length digit string accepted before rejection.
     * Longer digit strings cannot fit a real allocation intent and
     * are treated as invalid without integer conversion.
     */
    public const MAX_CONTENT_LENGTH_DIGITS = 18;

    /**
     * Architecture ceiling for builtin registry size. The M6.3
     * validation set is deliberately tiny; this ceiling only
     * prevents unbounded future growth, never sizes anything.
     */
    public const MAX_BUILTIN_RULES = 256;

    /**
     * Maximum observations retained per evaluation. Overflow is
     * dropped with truncated=true, never buffered invisibly.
     */
    public const MAX_OBSERVATIONS_PER_REQUEST = 32;

    /**
     * Maximum ephemeral inspection values admitted per surface.
     * Intake stops boundedly past this point and reports
     * incomplete rather than growing memory with input size.
     */
    public const MAX_INSPECTION_VALUES = 512;

    /**
     * Maximum observations a single rule may contribute before
     * the evaluator stops accepting from that rule.
     */
    public const MAX_OBSERVATIONS_PER_RULE = 8;

    /**
     * Maximum rule-ID length in bytes.
     */
    public const MAX_RULE_ID_LENGTH = 64;

    /**
     * Maximum evidence-code length in bytes.
     */
    public const MAX_EVIDENCE_CODE_LENGTH = 64;

    /**
     * Maximum inspection targets declared per rule.
     */
    public const MAX_INSPECTION_TARGETS = 12;

    /**
     * Maximum rule title/description length in bytes.
     */
    public const MAX_RULE_TEXT_LENGTH = 1024;

    /**
     * Maximum metadata entries per observation.
     */
    public const MAX_OBSERVATION_META_KEYS = 16;

    /**
     * Maximum metadata key/value string length in bytes.
     */
    public const MAX_OBSERVATION_META_STRING = 256;

    /**
     * Maximum failed rule IDs retained per evaluation result.
     */
    public const MAX_FAILED_RULE_IDS = 8;

    /**
     * This class is a constant container and is never instantiated.
     */
    private function __construct()
    {
    }
}
