<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Debug-display exposure inspector (M4.1 detection foundation).
 *
 * Unsafe production exposure means debug mode and on-screen debug
 * output are both active at once. Either flag off — or debug mode
 * absent entirely — counts as safe, matching WordPress semantics
 * where display output only matters while debugging. Unreadable
 * constants yield indeterminate, never a security claim.
 */
final class DebugDisplayInspector extends BaseHardeningInspector
{
    public const CURRENT_ON      = 'debug_display_on';
    public const CURRENT_OFF     = 'debug_display_off';
    public const CURRENT_UNKNOWN = 'unknown';

    public function inspect(): HardeningAssessment
    {
        try {
            $debug   = $this->is_truthy($this->read_constant('WP_DEBUG'));
            $display = $this->is_truthy($this->read_constant('WP_DEBUG_DISPLAY'));

            if ($debug && $display) {
                return $this->assess_non_compliant(
                    self::CURRENT_ON,
                    'WordPress debug display is on.'
                );
            }

            return $this->assess_compliant(
                self::CURRENT_OFF,
                'WordPress debug display is off.'
            );
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'Debug display inspection does not apply here.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current debug display state could not be determined.'
            );
        }
    }

    /**
     * Undefined constants read as disabled, matching the WordPress
     * default. Only a genuine read failure propagates.
     *
     * @return mixed
     */
    private function read_constant(string $name)
    {
        if (!$this->environment()->is_constant_defined($name)) {
            return false;
        }

        return $this->environment()->constant_value($name);
    }

    /**
     * @param mixed $value
     */
    private function is_truthy($value): bool
    {
        return (bool) $value;
    }
}
