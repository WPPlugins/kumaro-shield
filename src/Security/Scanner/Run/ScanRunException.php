<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Scan-run programming/invariant violation (M5.3 foundation).
 *
 * Thrown for caller bugs (unknown scope roots, illegal direct
 * construction, CAS/lease conflicts inside the repository). Carries
 * a bounded ScanErrorCode so the runner can convert it to a result
 * code — exceptions never serve as ordinary batch-control flow.
 */
final class ScanRunException extends \RuntimeException
{
    /**
     * @var string
     */
    private $error_code;

    public function __construct(string $message, string $error_code = ScanErrorCode::INTERNAL_INVARIANT)
    {
        parent::__construct($message);

        $this->error_code = $error_code;
    }

    public function error_code(): string
    {
        return $this->error_code;
    }
}
