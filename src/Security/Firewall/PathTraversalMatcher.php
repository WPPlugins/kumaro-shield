<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Dot-segment traversal evidence matcher (M6.3, hardened in M6.9A).
 *
 * Compound-signal strategy: a literal '..' segment alone is
 * documentation as often as attack, so PATH evidence additionally
 * requires the normalization gap (raw collapses under M6.2
 * normalization) plus encoding or mixed-separator corroboration
 * for HIGH; bare collapsible structure stays MEDIUM. Encoded-dot
 * shapes ('%2e' family) that move between the first and second
 * pass prove layered evasion and carry HIGH without any literal.
 * Parameter values use the same segment logic on their decoded
 * server-parsed form. Never flags plain paths, plain encoded
 * characters, or ellipsis segments.
 *
 * M6.9A revision-2 grade (PATH only): when a PATH view already
 * yields HIGH evidence above AND the normalized path targets a
 * sensitive file, one additional HIGH observation with the
 * `sensitive_target_traversal` code is recorded. Value sources
 * (GET/POST/JSON) keep revision-1 semantics exactly — content
 * carrying traversal-looking text must never become
 * enforcement-grade evidence. Truncated views are excluded
 * from the grade (an incomplete target cannot identify one).
 * The matched token itself is never copied into metadata.
 */
final class PathTraversalMatcher implements RuleMatcher
{
    /**
     * @var array<int,string> Small explicit sensitive-target
     *     vocabulary (final path segments, matched
     *     case-insensitively). Security-relevant file targets
     *     only — never WordPress-legit names (wp-content,
     *     uploads, plugins, themes), never generic suffixes.
     */
    private static $sensitive_targets = [
        'wp-config.php',
        '.env',
        'passwd',
        'shadow',
        'id_rsa',
    ];
    /**
     * @return array<int,WafObservation>
     */
    public function matches(
        WafRule $rule,
        RequestContext $context,
        InspectionSurface $surface
    ): array {
        $found = [];

        $path = $context->path();

        if ($path->is_valid()) {
            foreach ($surface->values_for(RequestSource::PATH) as $value) {
                $observation = $this->match_path_view($rule, $context, $path, $value);

                if ($observation !== null) {
                    $found[] = $observation;

                    if (count($found) >= FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                        return $found;
                    }

                    $graded = $this->match_sensitive_target($rule, $context, $path, $value, $observation);

                    if ($graded !== null) {
                        $found[] = $graded;
                    }
                }

                if (count($found) >= FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                    return $found;
                }
            }
        }

        foreach ([RequestSource::GET, RequestSource::POST_FORM, RequestSource::JSON] as $source) {
            foreach ($surface->values_for($source, RequestRepresentation::RAW) as $value) {
                $observation = $this->match_value($rule, $context, $source, $value);

                if ($observation !== null) {
                    $found[] = $observation;
                }

                if (count($found) >= FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                    return $found;
                }
            }
        }

        return $found;
    }

    private function match_path_view(
        WafRule $rule,
        RequestContext $context,
        RequestPath $path,
        InspectionValue $value
    ): ?WafObservation {
        $text = $value->text();
        $rep  = $value->representation();

        if ($rep === RequestRepresentation::RAW) {
            if ($path->normalized() === $path->raw()) {
                // No normalization gap: nothing collapses, so no
                // traversal evidence — literals that survive
                // canonicalization are inert here.
                return null;
            }

            $classified = self::classify_text($text);

            if ($classified === null) {
                return null;
            }

            return $this->observe(
                $rule,
                $context,
                RequestSource::PATH,
                $rep,
                $classified[0],
                $classified[1] ? WafRule::CONFIDENCE_HIGH : WafRule::CONFIDENCE_MEDIUM,
                $value,
                true
            );
        }

        if ($rep === RequestRepresentation::NORMALIZED) {
            if (!self::has_encoded_dots($text)) {
                return null;
            }

            if ($path->second_pass() === $text) {
                // Stable across passes: single-encoded residue with
                // no deeper layer — MEDIUM, still worth recording.
                return $this->observe(
                    $rule,
                    $context,
                    RequestSource::PATH,
                    $rep,
                    'encoded_traversal_sequence',
                    WafRule::CONFIDENCE_MEDIUM,
                    $value,
                    true
                );
            }

            return $this->observe(
                $rule,
                $context,
                RequestSource::PATH,
                $rep,
                'encoded_traversal_sequence',
                WafRule::CONFIDENCE_HIGH,
                $value,
                true
            );
        }

        return null;
    }

    private static function has_encoded_dots(string $text): bool
    {
        $lower = MatcherText::lower($text);

        return MatcherText::contains($lower, '%2e')
            || MatcherText::contains($lower, '%c0%ae')
            || MatcherText::contains($lower, '%252e');
    }

    /**
     * Revision-2 enforcement grade (M6.9A, PATH only): a HIGH
     * PATH observation whose normalized target is a sensitive
     * file earns one additional HIGH observation under a
     * dedicated evidence code. Bare traversal, MEDIUM evidence,
     * truncated views, and all value sources are ineligible by
     * construction — the grade compounds collapse, evasion,
     * and target, never any one of them alone.
     */
    private function match_sensitive_target(
        WafRule $rule,
        RequestContext $context,
        RequestPath $path,
        InspectionValue $value,
        WafObservation $path_observation
    ): ?WafObservation {
        if ($path_observation->confidence() !== WafRule::CONFIDENCE_HIGH) {
            return null;
        }

        if ($value->truncated()) {
            return null;
        }

        $segments = MatcherText::path_segments($path->normalized());
        $base     = end($segments);

        if (!is_string($base) || $base === '') {
            return null;
        }

        if (!in_array(MatcherText::lower($base), self::$sensitive_targets, true)) {
            return null;
        }

        return $this->observe(
            $rule,
            $context,
            RequestSource::PATH,
            $value->representation(),
            'sensitive_target_traversal',
            WafRule::CONFIDENCE_HIGH,
            $value,
            true
        );
    }

    private function match_value(        WafRule $rule,
        RequestContext $context,
        string $source,
        InspectionValue $value
    ): ?WafObservation {
        $classified = self::classify_text($value->text());

        if ($classified === null) {
            return null;
        }

        return $this->observe(
            $rule,
            $context,
            $source,
            RequestRepresentation::RAW,
            $classified[0],
            $classified[1] ? WafRule::CONFIDENCE_HIGH : WafRule::CONFIDENCE_MEDIUM,
            $value,
            false
        );
    }

    /**
     * Classify one decoded text view. Returns [evidence_code,
     * is_high] or null. Literal '..' segments alone are MEDIUM
     * documentation-grade evidence; any percent-encoding or
     * mixed-separator riding alongside — or freestanding
     * encoded-dot shapes — proves deliberate evasion (HIGH).
     * Ellipsis runs ('...') and dot-fragments without separators
     * ('a..b') match nothing.
     *
     * @return array{0:string,1:bool}|null
     */
    private static function classify_text(string $text): ?array
    {
        $segments = MatcherText::path_segments($text);
        $literal  = MatcherText::has_dot_segment($segments);

        $dots_and_percent = MatcherText::contains($text, '..') && MatcherText::contains($text, '%');
        $encoded_dots     = self::has_encoded_dots($text);

        if (!$literal && !$dots_and_percent && !$encoded_dots) {
            return null;
        }

        $encoded = MatcherText::contains($text, '%')
            || MatcherText::contains($text, '\\')
            || $encoded_dots;

        if ($encoded) {
            return ['encoded_traversal_sequence', true];
        }

        return ['literal_traversal_sequence', false];
    }

    private function observe(
        WafRule $rule,
        RequestContext $context,
        string $source,
        string $representation,
        string $evidence,
        string $confidence,
        InspectionValue $value,
        bool $path_changed
    ): WafObservation {
        return WafObservation::create(
            $rule->rule_id(),
            $rule->revision(),
            $rule->category(),
            $rule->severity(),
            $confidence,
            $source,
            $representation,
            $evidence,
            $context->request_id()->value(),
            [
                'path_changed' => $path_changed,
                'value_length' => strlen($value->text()),
                'truncated'    => $value->truncated(),
            ]
        );
    }
}
