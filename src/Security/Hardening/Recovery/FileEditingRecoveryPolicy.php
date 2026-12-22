<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * File-editing reconciliation policy (M4.5 reasoning).
 *
 * Configuration-file driven like debug display: the editor
 * lock lives in constants that external authority may own, so
 * automated restoration could overwrite administrator intent.
 * Human review only.
 */
final class FileEditingRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'file_editing';
    public const BEFORE_KEY = 'file_editing_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['file_editing_enabled', 'file_editing_disabled'],
            ['file_editing_disabled'],
            HardeningRecoveryEligibility::manual_review_only(),
            true
        );
    }
}
