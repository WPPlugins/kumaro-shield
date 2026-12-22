<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Core automatic-updates inspector (M4.1 detection foundation).
 *
 * Desired posture is automatic core updates enabled (the WordPress
 * default of minor updates counts as enabled). The assessment
 * reflects updater-disabled configuration only — never whether
 * updates succeed, and never forcing anything on. Ambiguous or
 * unreadable configuration yields indeterminate.
 */
final class CoreAutomaticUpdatesInspector extends BaseHardeningInspector
{
    public const CURRENT_ENABLED  = 'core_auto_updates_enabled';
    public const CURRENT_DISABLED = 'core_auto_updates_disabled';
    public const CURRENT_UNKNOWN  = 'unknown';

    public function inspect(): HardeningAssessment
    {
        try {
            if ($this->environment()->core_auto_update_enabled()) {
                return $this->assess_compliant(
                    self::CURRENT_ENABLED,
                    'WordPress core automatic updates are enabled.'
                );
            }

            return $this->assess_non_compliant(
                self::CURRENT_DISABLED,
                'WordPress core automatic updates are disabled.'
            );
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'Automatic-update inspection does not apply here.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current automatic-update state could not be determined.'
            );
        }
    }
}
