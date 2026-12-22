<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Authenticated XML-RPC methods inspector (M4.1 detection
 * foundation, M4.9A semantic correction).
 *
 * Desired posture is disabled XML-RPC methods requiring
 * authentication. Detection reads the effective WordPress
 * filter state only — the same signal core itself consults
 * for authenticated methods — and states that partial scope
 * honestly: pingback, other unauthenticated, and custom
 * XML-RPC methods are outside this control, as is the
 * xmlrpc.php endpoint itself. Nothing here disables
 * anything.
 */
final class XmlRpcInspector extends BaseHardeningInspector
{
    public const CURRENT_ENABLED  = 'authenticated_xmlrpc_enabled';
    public const CURRENT_DISABLED = 'authenticated_xmlrpc_disabled';
    public const CURRENT_UNKNOWN  = 'unknown';

    public function inspect(): HardeningAssessment
    {
        try {
            $enabled = (bool) $this->environment()->filtered_value('xmlrpc_enabled', true);

            if (!$enabled) {
                return $this->assess_compliant(
                    self::CURRENT_DISABLED,
                    'Authenticated XML-RPC methods are disabled.'
                );
            }

            return $this->assess_non_compliant(
                self::CURRENT_ENABLED,
                'Authenticated XML-RPC methods are enabled.'
            );
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'Authenticated XML-RPC method inspection does not apply here.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current authenticated XML-RPC method state could not be determined.'
            );
        }
    }
}
