<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * XML-RPC reconciliation policy (M4.5 reasoning).
 *
 * The filter signal is partial: server rules or extensions may
 * block the interface independently, so the observed value can
 * never prove the effective network posture. Automated
 * restoration is not eligible.
 */
final class XmlRpcRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'xmlrpc_interface';
    public const BEFORE_KEY = 'xmlrpc_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['xmlrpc_enabled', 'xmlrpc_disabled'],
            ['xmlrpc_disabled'],
            HardeningRecoveryEligibility::not_eligible(),
            true
        );
    }
}
