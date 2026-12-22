<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Shell-operator-sequence evidence matcher (M6.3).
 *
 * Substring-combination strategy: shell punctuation alone
 * (`;`, `|`, `&`) is tutorial vocabulary, and command words
 * alone are documentation — evidence requires both a shell
 * operator substring AND a separate command-vocabulary token in
 * the same bounded value. Confidence stays MEDIUM: without a
 * live execution sink the engine cannot prove the string
 * reaches a shell, and tutorials routinely pair both shapes.
 */
final class CommandInjectionMatcher implements RuleMatcher
{
    /**
     * @var array<int,string>
     */
    private static $commands = [
        'cat', 'ls', 'dir', 'whoami', 'id', 'uname', 'hostname',
        'wget', 'curl', 'bash', 'sh', 'dash', 'zsh', 'nc',
        'netcat', 'python', 'perl', 'ruby', 'php', 'chmod',
        'chown', 'rm', 'mv', 'cp', 'mkdir', 'echo', 'kill',
        'ps', 'env', 'export', 'sudo', 'su', 'apt', 'yum',
        'gcc', 'base64', 'openssl', 'powershell', 'cmd',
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

        foreach ([RequestSource::GET, RequestSource::POST_FORM, RequestSource::JSON] as $source) {
            foreach ($surface->values_for($source, RequestRepresentation::RAW) as $value) {
                $operator = self::find_operator($value->text());

                if ($operator === null) {
                    continue;
                }

                $tokens = MatcherText::tokens(MatcherText::lower($value->text()));
                $hits   = 0;

                foreach ($tokens as $token) {
                    if (in_array($token, self::$commands, true)) {
                        $hits++;
                    }
                }

                if ($hits === 0) {
                    continue;
                }

                $found[] = WafObservation::create(
                    $rule->rule_id(),
                    $rule->revision(),
                    $rule->category(),
                    $rule->severity(),
                    WafRule::CONFIDENCE_MEDIUM,
                    $source,
                    RequestRepresentation::RAW,
                    'shell_operator_sequence',
                    $context->request_id()->value(),
                    [
                        'operator'     => $operator,
                        'vocab_hits'   => $hits,
                        'value_length' => strlen($value->text()),
                        'truncated'    => $value->truncated(),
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
     * @return string|null Fixed operator label or null.
     */
    private static function find_operator(string $text): ?string
    {
        $labels = [
            ';'  => ';',
            '|'  => '|',
            '&&' => '&&',
            '`'  => 'backtick',
            '$(' => 'dollar_paren',
        ];

        foreach ($labels as $needle => $label) {
            if (strpos($text, $needle) !== false) {
                return $label;
            }
        }

        return null;
    }
}
