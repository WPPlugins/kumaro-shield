<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Ephemeral inspection-surface builder (M6.3 foundation).
 *
 * Resolves the M6.2 $_GET observation explicitly: raw request
 * values enter ONLY this surface — never the RequestContext —
 * through explicit caller-supplied arrays (ports, never
 * superglobals). Intake per source:
 *
 * - PATH: the three precomputed M6.2 path views. No new
 *   decoding happens here; a rule that decoded again would be
 *   an unbounded-decode loop by another name.
 * - GET / POST_FORM: top-level scalars plus one nested level
 *   with bracket key paths (`parent[child]`), depth-capped and
 *   visit-capped iteratively. Values pre-bounded via
 *   ParameterValue; sensitive names withheld entirely.
 * - JSON: scalar leaves with key paths, only when the context
 *   declares a JSON content type and the caller supplies the
 *   raw body. PHP's decoder erases duplicate keys (M6.2
 *   limitation, documented, unchanged).
 * - HEADER: a small allowlist of non-sensitive headers only.
 *   Authorization, cookies, proxy credentials, and token-shaped
 *   names are dropped unconditionally — presence already lives
 *   in the context, values never do.
 * - COOKIE / FILES_METADATA: no values admitted. Cookies stay
 *   metadata/presence-only; upload evidence comes from context
 *   file metadata, never file contents.
 *
 * Intake stops at MAX_INSPECTION_VALUES with an incomplete
 * reason; over-limit input is incomplete, never malicious.
 */
final class InspectionSurfaceProvider
{
    /**
     * @var array<int,string>
     */
    private static $header_allowlist = [
        'user-agent',
        'accept',
        'accept-language',
        'accept-encoding',
        'referer',
        'origin',
        'x-requested-with',
    ];

    /**
     * @var array<int,string>
     */
    private static $header_denylist = [
        'authorization',
        'cookie',
        'cookie2',
        'proxy-authenticate',
        'proxy-authorization',
        'set-cookie',
        'set-cookie2',
    ];

    private function __construct()
    {
    }

    /**
     * Build the ephemeral surface for one evaluation.
     *
     * Recognized $inputs keys (all optional): get, post, headers
     * (name => value maps) and json_raw (raw JSON body string).
     * PATH views come from the context. A null budget reuses the
     * context budget.
     *
     * @param array<string,mixed> $inputs Explicit raw-input arrays.
     */
    public static function from_inputs(
        RequestContext $context,
        array $inputs,
        ?InspectionBudget $budget = null
    ): InspectionSurface {
        $limits       = $budget !== null ? $budget : $context->budget();
        $completeness = InspectionCompleteness::complete();
        $values       = [];

        $state = ['count' => 0];

        self::intake_path($context, $values, $state);
        $completeness = self::intake_map($inputs, 'get', RequestSource::GET, $limits, $values, $state, $completeness);
        $completeness = self::intake_map($inputs, 'post', RequestSource::POST_FORM, $limits, $values, $state, $completeness);
        $completeness = self::intake_headers($inputs, $values, $state, $completeness);
        $completeness = self::intake_json($context, $inputs, $limits, $values, $state, $completeness);

        return new InspectionSurface($values, $completeness);
    }

    /**
     * @param array<int,InspectionValue> $values
     * @param array{count:int} $state
     */
    private static function intake_path(RequestContext $context, array &$values, array &$state): void
    {
        $path = $context->path();

        $views = [
            RequestRepresentation::RAW                  => $path->raw(),
            RequestRepresentation::NORMALIZED           => $path->normalized(),
            RequestRepresentation::NORMALIZED_SECOND_PASS => $path->second_pass(),
        ];

        foreach ($views as $representation => $text) {
            if (!self::claim_slot($state)) {
                return;
            }

            $bounded = ParameterValue::from_raw_with_limit($text, FirewallBounds::MAX_PATH_BYTES);

            $values[] = InspectionValue::create(
                RequestSource::PATH,
                '',
                $representation,
                $bounded->text(),
                $bounded->truncated(),
                $path->is_valid() && !$path->was_truncated() && !$path->has_invalid_encoding()
            );
        }
    }

    /**
     * @param array<string,mixed> $inputs
     * @param array<int,InspectionValue> $values
     * @param array{count:int} $state
     */
    private static function intake_map(
        array $inputs,
        string $input_key,
        string $source,
        InspectionBudget $limits,
        array &$values,
        array &$state,
        InspectionCompleteness $completeness
    ): InspectionCompleteness {
        if (!isset($inputs[$input_key]) || $inputs[$input_key] === []) {
            return $completeness;
        }

        $data = $inputs[$input_key];

        if (!is_array($data)) {
            return $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING);
        }

        $node_stack = [$data];
        $path_stack = [''];

        while (!empty($node_stack) && !empty($path_stack)) {
            $node = array_pop($node_stack);
            $path = array_pop($path_stack);

            foreach ($node as $key => $raw) {
                $name = $path === '' ? (string) $key : $path . '[' . (string) $key . ']';

                if (is_array($raw)) {
                    if (self::path_depth($name) >= 2) {
                        $completeness = $completeness->and_reason(
                            InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT
                        );

                        continue;
                    }

                    $node_stack[] = $raw;
                    $path_stack[] = $name;

                    continue;
                }

                if (SensitiveKeyPolicy::is_sensitive((string) $key)) {
                    continue;
                }

                $bounded = ParameterValue::from_raw_with_limit($raw, $limits->max_parameter_value_bytes());

                if (!$bounded->is_scalar()) {
                    continue;
                }

                if (!self::claim_slot($state)) {
                    return $completeness->and_reason(
                        InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT
                    );
                }

                $values[] = self::make_value($source, $name, $bounded);
            }
        }

        return $completeness;
    }

    /**
     * @param array<string,mixed> $inputs
     * @param array<int,InspectionValue> $values
     * @param array{count:int} $state
     */
    private static function intake_headers(
        array $inputs,
        array &$values,
        array &$state,
        InspectionCompleteness $completeness
    ): InspectionCompleteness {
        if (!isset($inputs['headers']) || $inputs['headers'] === []) {
            return $completeness;
        }

        $headers = $inputs['headers'];

        if (!is_array($headers)) {
            return $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING);
        }

        foreach ($headers as $name => $value) {
            if (!is_string($name)) {
                continue;
            }

            $lower = strtolower($name);

            if (in_array($lower, self::$header_denylist, true)
                || SensitiveKeyPolicy::is_sensitive($lower)
                || !in_array($lower, self::$header_allowlist, true)) {
                continue;
            }

            if (!is_string($value)) {
                continue;
            }

            if (!self::claim_slot($state)) {
                return $completeness->and_reason(
                    InspectionCompleteness::INCOMPLETE_HEADER_LIMIT
                );
            }

            $bounded = ParameterValue::from_raw_with_limit($value, FirewallBounds::MAX_HEADER_VALUE_BYTES);

            $values[] = InspectionValue::create(
                RequestSource::HEADER,
                $lower,
                RequestRepresentation::RAW,
                $bounded->text(),
                $bounded->truncated(),
                true
            );
        }

        return $completeness;
    }

    /**
     * @param array<string,mixed> $inputs
     * @param array<int,InspectionValue> $values
     * @param array{count:int} $state
     */
    private static function intake_json(
        RequestContext $context,
        array $inputs,
        InspectionBudget $limits,
        array &$values,
        array &$state,
        InspectionCompleteness $completeness
    ): InspectionCompleteness {
        if (!$context->content_type()->is_json()) {
            return $completeness;
        }

        if (!isset($inputs['json_raw']) || !is_string($inputs['json_raw']) || $inputs['json_raw'] === '') {
            return $completeness;
        }

        $raw = $inputs['json_raw'];

        if (strlen($raw) > $limits->max_body_bytes()) {
            return $completeness->and_reason(InspectionCompleteness::INCOMPLETE_BODY_LIMIT);
        }

        $decoded = json_decode($raw, true, FirewallBounds::MAX_JSON_DEPTH);

        if (!is_array($decoded)) {
            if (json_last_error() === JSON_ERROR_DEPTH) {
                return $completeness->and_reason(InspectionCompleteness::INCOMPLETE_JSON_DEPTH);
            }

            return $completeness;
        }

        $node_stack = [$decoded];
        $path_stack = [''];

        while (!empty($node_stack) && !empty($path_stack)) {
            $node = array_pop($node_stack);
            $path = array_pop($path_stack);

            foreach ($node as $key => $raw_value) {
                $name = $path === '' ? (string) $key : $path . '[' . (string) $key . ']';

                if (is_array($raw_value)) {
                    if (self::path_depth($name) >= FirewallBounds::MAX_JSON_DEPTH) {
                        continue;
                    }

                    $node_stack[] = $raw_value;
                    $path_stack[] = $name;

                    continue;
                }

                if (SensitiveKeyPolicy::is_sensitive((string) $key)) {
                    continue;
                }

                $bounded = ParameterValue::from_raw_with_limit($raw_value, $limits->max_parameter_value_bytes());

                if (!$bounded->is_scalar()) {
                    continue;
                }

                if (!self::claim_slot($state)) {
                    return $completeness->and_reason(
                        InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT
                    );
                }

                $values[] = self::make_value(RequestSource::JSON, $name, $bounded);
            }
        }

        return $completeness;
    }

    private static function make_value(string $source, string $name, ParameterValue $bounded): InspectionValue
    {
        $key      = $name;
        $complete = true;

        if (strlen($key) > FirewallBounds::MAX_PARAMETER_KEY_BYTES) {
            $key      = substr($key, 0, FirewallBounds::MAX_PARAMETER_KEY_BYTES);
            $complete = false;
        }

        return InspectionValue::create(
            $source,
            $key,
            RequestRepresentation::RAW,
            $bounded->text(),
            $bounded->truncated(),
            $complete
        );
    }

    private static function path_depth(string $path): int
    {
        if ($path === '') {
            return 0;
        }

        return substr_count($path, '[') + 1;
    }

    /**
     * Claim one of the MAX_INSPECTION_VALUES slots.
     *
     * @param array{count:int} $state
     */
    private static function claim_slot(array &$state): bool
    {
        if ($state['count'] >= FirewallBounds::MAX_INSPECTION_VALUES) {
            return false;
        }

        $state['count']++;

        return true;
    }
}
