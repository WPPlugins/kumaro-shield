<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Executable-upload-extension anomaly matcher (M6.3).
 *
 * Metadata-only parser condition over context file metadata:
 * an executable final extension on an uploaded file is anomaly
 * evidence — nothing more. It is NOT a malware verdict, NOT a
 * compromise claim, and NEVER content analysis (file bytes are
 * the M5 scanner's responsibility and are unreadable from
 * here). Conceptually adjacent to M5 suspicious placement, but
 * operating on request metadata at inspection time rather than
 * filesystem state. Confidence stays MEDIUM: installers,
 * archives, and developer workflows legitimately upload such
 * names.
 */
final class UploadAnomalyMatcher implements RuleMatcher
{
    /**
     * @var array<int,string>
     */
    private static $executable_extensions = [
        'php', 'php3', 'php4', 'php5', 'php7', 'phps', 'phtml',
        'phar', 'asp', 'aspx', 'ashx', 'jsp', 'jspx', 'cgi',
        'pl', 'py', 'sh', 'exe', 'dll', 'bat', 'cmd',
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

        foreach ($context->files() as $file) {
            if (!in_array($file->extension(), self::$executable_extensions, true)) {
                continue;
            }

            $found[] = WafObservation::create(
                $rule->rule_id(),
                $rule->revision(),
                $rule->category(),
                $rule->severity(),
                WafRule::CONFIDENCE_MEDIUM,
                RequestSource::FILES_METADATA,
                RequestRepresentation::RAW,
                'executable_upload_extension',
                $context->request_id()->value(),
                [
                    'field'     => $file->field(),
                    'extension' => $file->extension(),
                    'size'      => $file->size(),
                ]
            );

            if (count($found) >= FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                return $found;
            }
        }

        return $found;
    }
}
