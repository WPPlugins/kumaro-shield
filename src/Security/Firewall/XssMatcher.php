<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Executable-markup evidence matcher (M6.3).
 *
 * Parser-condition strategy over tag structure: a script
 * element (`<script …>`), an event-handler attribute inside a
 * tag (`<… onload= …>`), or a javascript: URI carried by a link
 * attribute. A bare `<script>` string elsewhere is not enough —
 * the brackets must parse as structure in the same value — and
 * even then confidence tops out at MEDIUM, because editors,
 * builders, and tutorials legitimately carry markup. In
 * authenticated content-editor routes the same evidence is
 * downgraded to LOW: administrators editing code are expected
 * content, not attacks — though still not exempt, since
 * sessions can be compromised.
 */
final class XssMatcher implements RuleMatcher
{
    /**
     * @var array<int,string>
     */
    private static $events = [
        'onclick', 'ondblclick', 'onload', 'onunload', 'onerror',
        'onmouseover', 'onmouseout', 'onmouseenter', 'onfocus',
        'onblur', 'onsubmit', 'onchange', 'onkeydown', 'onkeyup',
        'onscroll', 'oninput',
    ];

    /**
     * @return array<int,WafObservation>
     */
    public function matches(
        WafRule $rule,
        RequestContext $context,
        InspectionSurface $surface
    ): array {
        $found      = [];
        $downgrade  = self::is_editor_context($context);
        $confidence = $downgrade ? WafRule::CONFIDENCE_LOW : WafRule::CONFIDENCE_MEDIUM;

        $sources = [
            [RequestSource::GET, RequestRepresentation::RAW],
            [RequestSource::POST_FORM, RequestRepresentation::RAW],
            [RequestSource::JSON, RequestRepresentation::RAW],
            [RequestSource::PATH, RequestRepresentation::RAW],
            [RequestSource::PATH, RequestRepresentation::NORMALIZED],
        ];

        foreach ($sources as $target) {
            foreach ($surface->values_for($target[0], $target[1]) as $value) {
                $structure = self::detect($value->text());

                if ($structure === null) {
                    continue;
                }

                $found[] = WafObservation::create(
                    $rule->rule_id(),
                    $rule->revision(),
                    $rule->category(),
                    $rule->severity(),
                    $confidence,
                    $target[0],
                    $target[1],
                    $structure,
                    $context->request_id()->value(),
                    [
                        'structure'           => $structure === 'script_element_structure' ? 'script'
                            : ($structure === 'event_handler_structure' ? 'handler' : 'uri'),
                        'context_downgraded'  => $downgrade,
                        'value_length'        => strlen($value->text()),
                        'truncated'           => $value->truncated(),
                    ]
                );

                if (count($found) >= FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                    return $found;
                }
            }
        }

        return $found;
    }

    /**
     * @return string|null Evidence code or null when no executable
     *     markup structure is present.
     */
    private static function detect(string $text): ?string
    {
        $lower = MatcherText::lower($text);

        $script_at = strpos($lower, '<script');

        if ($script_at !== false && strpos($lower, '>', $script_at + 7) !== false) {
            return 'script_element_structure';
        }

        if (self::has_handler($lower)) {
            return 'event_handler_structure';
        }

        if (MatcherText::contains($lower, 'javascript:')
            && (MatcherText::contains($lower, 'href=')
                || MatcherText::contains($lower, 'src=')
                || MatcherText::contains($lower, '<a'))) {
            return 'javascript_uri_structure';
        }

        return null;
    }

    /**
     * Event-handler attribute strictly inside one tag: on<event>=
     * between a '<' and its closing '>'. Bounded tag walk (32
     * tags) so pathological bracket floods stay cheap.
     */
    private static function has_handler(string $lower): bool
    {
        $offset = 0;
        $tags   = 0;

        while ($tags < 32 && ($open = strpos($lower, '<', $offset)) !== false) {
            $tags++;
            $close = strpos($lower, '>', $open + 1);

            if ($close === false) {
                return false;
            }

            $tag = substr($lower, $open, $close - $open + 1);

            foreach (self::$events as $event) {
                if (strpos($tag, $event . '=') !== false) {
                    return true;
                }
            }

            $offset = $close + 1;
        }

        return false;
    }

    private static function is_editor_context(RequestContext $context): bool
    {
        $route = $context->route_class();

        if ($route !== RouteClass::WP_ADMIN && $route !== RouteClass::REST && $route !== RouteClass::AJAX) {
            return false;
        }

        if (!$context->wordpress()->is_authenticated()) {
            return false;
        }

        $role = $context->wordpress()->role_class();

        return $role === RoleClass::ADMINISTRATOR || $role === RoleClass::CONTENT_EDITOR;
    }
}
