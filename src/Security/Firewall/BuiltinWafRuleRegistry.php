<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * The M6.3 builtin validation ruleset (small by design).
 *
 * Six rules across six categories — enough to prove the
 * architecture end to end, deliberately not a commercial
 * ruleset. Every rule is MONITOR_ONLY capability: metadata
 * only, no rule performs action. PHP injection has no rule
 * here (§30 allows deferral): blocking `<?php` shapes without
 * executable-upload context proved unjustifiable against the
 * admin-editing false-positive class, so the slot stays empty
 * rather than shipping a noisy rule.
 */
final class BuiltinWafRuleRegistry
{
    private function __construct()
    {
    }

    public static function defaults(): WafRuleRegistry
    {
        return WafRuleRegistry::from_entries([
            [
                'rule'    => WafRule::create(
                    'waf.path_traversal.dot_segment_sequence',
                    2,
                    WafCategory::PATH_TRAVERSAL,
                    'Dot-segment traversal with encoding or separator evasion',
                    'Reports collapsible dot-segment structure in request paths and parameter values when layered encoding or mixed separators suggest deliberate evasion. Plain relative paths without evasion evidence stay lower confidence; ordinary paths match nothing. Revision 2 additionally records a HIGH sensitive-target grade when collapsible PATH traversal aims at a sensitive file; value sources keep revision-1 semantics exactly.',
                    WafRule::SEVERITY_HIGH,
                    WafRule::CONFIDENCE_HIGH,
                    [
                        ['source' => RequestSource::PATH, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::PATH, 'representation' => RequestRepresentation::NORMALIZED],
                        ['source' => RequestSource::PATH, 'representation' => RequestRepresentation::NORMALIZED_SECOND_PASS],
                        ['source' => RequestSource::GET, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::POST_FORM, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::JSON, 'representation' => RequestRepresentation::RAW],
                    ],
                    WafRule::STRATEGY_COMPOUND_SIGNAL,
                    WafRule::CAPABILITY_MONITOR_ONLY,
                    WafProvenance::BUILTIN,
                    WafRule::RISK_MEDIUM
                ),
                'matcher' => new PathTraversalMatcher(),
            ],
            [
                'rule'    => WafRule::create(
                    'waf.sqli.operator_sequence',
                    1,
                    WafCategory::SQL_INJECTION,
                    'Compound SQL operator sequence',
                    'Reports values combining quote characters, SQL keyword tokens, and comment or stacking structures. Bare SQL words without quotes or comments are discussion vocabulary and match nothing.',
                    WafRule::SEVERITY_HIGH,
                    WafRule::CONFIDENCE_MEDIUM,
                    [
                        ['source' => RequestSource::GET, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::POST_FORM, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::JSON, 'representation' => RequestRepresentation::RAW],
                    ],
                    WafRule::STRATEGY_TOKEN_SEQUENCE,
                    WafRule::CAPABILITY_MONITOR_ONLY,
                    WafProvenance::BUILTIN,
                    WafRule::RISK_MEDIUM
                ),
                'matcher' => new SqliMatcher(),
            ],
            [
                'rule'    => WafRule::create(
                    'waf.xss.executable_markup',
                    1,
                    WafCategory::XSS,
                    'Executable markup structure',
                    'Reports script elements, in-tag event-handler attributes, and javascript: link URIs parsed as tag structure. Loose angle brackets and tutorial text without structure match nothing; authenticated editor routes downgrade to low confidence.',
                    WafRule::SEVERITY_HIGH,
                    WafRule::CONFIDENCE_MEDIUM,
                    [
                        ['source' => RequestSource::GET, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::POST_FORM, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::JSON, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::PATH, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::PATH, 'representation' => RequestRepresentation::NORMALIZED],
                    ],
                    WafRule::STRATEGY_PARSER_CONDITION,
                    WafRule::CAPABILITY_MONITOR_ONLY,
                    WafProvenance::BUILTIN,
                    WafRule::RISK_HIGH
                ),
                'matcher' => new XssMatcher(),
            ],
            [
                'rule'    => WafRule::create(
                    'waf.cmdi.operator_sequence',
                    1,
                    WafCategory::COMMAND_INJECTION,
                    'Shell operator with command vocabulary',
                    'Reports values pairing a shell operator substring with a separate command-vocabulary token. Bare punctuation and bare command words are tutorial vocabulary and match nothing.',
                    WafRule::SEVERITY_HIGH,
                    WafRule::CONFIDENCE_MEDIUM,
                    [
                        ['source' => RequestSource::GET, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::POST_FORM, 'representation' => RequestRepresentation::RAW],
                        ['source' => RequestSource::JSON, 'representation' => RequestRepresentation::RAW],
                    ],
                    WafRule::STRATEGY_SUBSTRING_COMBINATION,
                    WafRule::CAPABILITY_MONITOR_ONLY,
                    WafProvenance::BUILTIN,
                    WafRule::RISK_HIGH
                ),
                'matcher' => new CommandInjectionMatcher(),
            ],
            [
                'rule'    => WafRule::create(
                    'waf.upload.executable_extension',
                    1,
                    WafCategory::UPLOAD_ANOMALY,
                    'Executable extension on upload metadata',
                    'Reports uploaded-file envelope metadata carrying an executable final extension. This is anomaly evidence only and does not indicate malicious file contents, which only dedicated content analysis can assess.',
                    WafRule::SEVERITY_MEDIUM,
                    WafRule::CONFIDENCE_MEDIUM,
                    [
                        ['source' => RequestSource::FILES_METADATA, 'representation' => RequestRepresentation::RAW],
                    ],
                    WafRule::STRATEGY_PARSER_CONDITION,
                    WafRule::CAPABILITY_MONITOR_ONLY,
                    WafProvenance::BUILTIN,
                    WafRule::RISK_MEDIUM
                ),
                'matcher' => new UploadAnomalyMatcher(),
            ],
            [
                'rule'    => WafRule::create(
                    'waf.request.duplicate_parameter',
                    1,
                    WafCategory::REQUEST_ANOMALY,
                    'Duplicate query parameter structure',
                    'Reports repeated query keys surviving server parsing as explicit shape facts. Duplicates are routine as often as probing, so this stays low confidence anomaly evidence.',
                    WafRule::SEVERITY_LOW,
                    WafRule::CONFIDENCE_LOW,
                    [
                        ['source' => RequestSource::GET, 'representation' => RequestRepresentation::RAW],
                    ],
                    WafRule::STRATEGY_PARSER_CONDITION,
                    WafRule::CAPABILITY_MONITOR_ONLY,
                    WafProvenance::BUILTIN,
                    WafRule::RISK_LOW
                ),
                'matcher' => new DuplicateParameterMatcher(),
            ],
        ]);
    }
}
