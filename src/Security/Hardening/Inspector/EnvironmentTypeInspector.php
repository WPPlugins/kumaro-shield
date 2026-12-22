<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Application-environment inspector (M4.1 detection foundation).
 *
 * Desired posture is a production environment type. Any explicit
 * non-production type reads as non-compliant with an explanation
 * that avoids repeating the raw value, keeping assessments
 * bounded. Installations where the environment-type concept does
 * not exist report unsupported rather than a failure.
 */
final class EnvironmentTypeInspector extends BaseHardeningInspector
{
    public const CURRENT_PRODUCTION     = 'environment_production';
    public const CURRENT_NON_PRODUCTION = 'environment_non_production';
    public const CURRENT_UNKNOWN        = 'unknown';

    public function inspect(): HardeningAssessment
    {
        try {
            if ($this->environment()->environment_type() === 'production') {
                return $this->assess_compliant(
                    self::CURRENT_PRODUCTION,
                    'The WordPress environment type is production.'
                );
            }

            return $this->assess_non_compliant(
                self::CURRENT_NON_PRODUCTION,
                'The WordPress environment type is not production.'
            );
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'The environment type is not available in this WordPress version.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current environment type could not be determined.'
            );
        }
    }
}
