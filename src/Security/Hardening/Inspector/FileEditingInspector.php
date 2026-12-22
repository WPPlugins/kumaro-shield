<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * File-editing inspector (M4.1 detection foundation).
 *
 * Desired production posture is a disabled built-in file editor:
 * the control is compliant only while the file-edit lock is
 * effectively enabled. An absent lock means editing is available,
 * matching the WordPress default. Nothing is written here — the
 * lock itself is never created by inspection.
 */
final class FileEditingInspector extends BaseHardeningInspector
{
    public const CURRENT_DISABLED = 'file_editing_disabled';
    public const CURRENT_ENABLED  = 'file_editing_enabled';
    public const CURRENT_UNKNOWN  = 'unknown';

    public function inspect(): HardeningAssessment
    {
        try {
            $locked = $this->environment()->is_constant_defined('DISALLOW_FILE_EDIT')
                && (bool) $this->environment()->constant_value('DISALLOW_FILE_EDIT');

            if ($locked) {
                return $this->assess_compliant(
                    self::CURRENT_DISABLED,
                    'WordPress file editing is disabled.'
                );
            }

            return $this->assess_non_compliant(
                self::CURRENT_ENABLED,
                'WordPress file editing is enabled.'
            );
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'File-editing inspection does not apply here.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current file-editing state could not be determined.'
            );
        }
    }
}
