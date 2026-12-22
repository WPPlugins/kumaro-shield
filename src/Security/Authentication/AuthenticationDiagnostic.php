<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Typed operational diagnostic for the authentication protection
 * status view (M3.4 visibility).
 *
 * A machine-safe code plus a human-readable message and a level —
 * never scattered warning strings inside HTML. Codes are stable and
 * deterministic; messages carry no raw option values, request data,
 * headers, SQL, paths, or stack traces. Diagnostics describe; they
 * never drive authentication decisions.
 */
final class AuthenticationDiagnostic
{
    /**
     * Authentication protection is switched off.
     */
    public const PROTECTION_DISABLED = 'protection_disabled';

    /**
     * Stored settings were invalid, so safe defaults are in effect.
     */
    public const CONFIGURATION_DEFAULTED = 'configuration_defaulted';

    /**
     * Event history could not be read (repository absent or failing).
     */
    public const RUNTIME_UNAVAILABLE = 'runtime_unavailable';

    /**
     * Informational diagnostic (no action required).
     */
    public const INFO = 'info';

    /**
     * Warning diagnostic (administrator attention advised).
     */
    public const WARNING = 'warning';

    /**
     * @var string One of the PROTECTION_DISABLED/CONFIGURATION_DEFAULTED/RUNTIME_UNAVAILABLE codes.
     */
    private $code;

    /**
     * @var string One of INFO/WARNING.
     */
    private $level;

    /**
     * @var string Plain-language explanation (already safe to escape-display).
     */
    private $message;

    private function __construct(string $code, string $level, string $message)
    {
        $this->code    = $code;
        $this->level   = $level;
        $this->message = $message;
    }

    public static function warning(string $code, string $message): self
    {
        return new self($code, self::WARNING, $message);
    }

    public static function info(string $code, string $message): self
    {
        return new self($code, self::INFO, $message);
    }

    public function code(): string
    {
        return $this->code;
    }

    public function level(): string
    {
        return $this->level;
    }

    public function is_warning(): bool
    {
        return $this->level === self::WARNING;
    }

    public function message(): string
    {
        return $this->message;
    }
}
