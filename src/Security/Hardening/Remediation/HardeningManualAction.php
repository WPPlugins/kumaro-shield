<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Structured manual remediation (M4.2 planning).
 *
 * Immutable value object carrying a title, bounded administrator
 * instructions, and a re-verification step. Instructions describe
 * a manual change only: no shell commands, no secrets, no
 * user-specific filesystem paths, no executable snippets, and no
 * automatic execution — with a clear step that proves the control
 * is compliant afterwards.
 */
final class HardeningManualAction
{
    public const MAX_TITLE_LENGTH        = 120;
    public const MAX_INSTRUCTIONS_LENGTH = 1000;
    public const MAX_VERIFICATION_LENGTH = 500;

    /**
     * @var string
     */
    private $title;

    /**
     * @var string
     */
    private $instructions;

    /**
     * @var string
     */
    private $verification;

    private function __construct(string $title, string $instructions, string $verification)
    {
        $this->title        = $title;
        $this->instructions = $instructions;
        $this->verification = $verification;
    }

    /**
     * @throws \InvalidArgumentException When any field is unbounded.
     */
    public static function create(string $title, string $instructions, string $verification): self
    {
        if ($title === '' || strlen($title) > self::MAX_TITLE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid manual action title. Use 1-%d characters.',
                    self::MAX_TITLE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($instructions === '' || strlen($instructions) > self::MAX_INSTRUCTIONS_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid manual action instructions. Use 1-%d characters.',
                    self::MAX_INSTRUCTIONS_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($verification === '' || strlen($verification) > self::MAX_VERIFICATION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid manual action verification. Use 1-%d characters.',
                    self::MAX_VERIFICATION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($title, $instructions, $verification);
    }

    public function title(): string
    {
        return $this->title;
    }

    public function instructions(): string
    {
        return $this->instructions;
    }

    public function verification(): string
    {
        return $this->verification;
    }
}
