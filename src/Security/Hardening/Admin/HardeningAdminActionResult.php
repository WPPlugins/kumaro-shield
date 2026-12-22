<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

/**
 * Bounded hardening action result (M4.8 administration).
 *
 * Either the submission was not a hardening action at all
 * (ignored — e.g. the protection-settings form on the same
 * page), or it was handled with a bounded notice code plus
 * a display kind. Notice codes resolve to fixed strings
 * through HardeningAdminNotices; raw controller messages
 * never reach output.
 */
final class HardeningAdminActionResult
{
    public const KIND_SUCCESS = 'success';
    public const KIND_ERROR   = 'error';
    public const KIND_INFO    = 'info';

    /**
     * @var bool
     */
    private $handled;

    /**
     * @var string
     */
    private $notice_code;

    /**
     * @var string
     */
    private $notice_kind;

    private function __construct(bool $handled, string $notice_code, string $notice_kind)
    {
        $this->handled     = $handled;
        $this->notice_code = $notice_code;
        $this->notice_kind = $notice_kind;
    }

    public static function ignored(): self
    {
        return new self(false, '', self::KIND_INFO);
    }

    /**
     * @throws \InvalidArgumentException When the kind is unknown.
     */
    public static function done(string $notice_code, string $notice_kind): self
    {
        if ($notice_kind !== self::KIND_SUCCESS
            && $notice_kind !== self::KIND_ERROR
            && $notice_kind !== self::KIND_INFO
        ) {
            throw new \InvalidArgumentException(
                sprintf('Unknown hardening notice kind "%s".', $notice_kind) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return new self(true, $notice_code, $notice_kind);
    }

    public function was_handled(): bool
    {
        return $this->handled;
    }

    public function notice_code(): string
    {
        return $this->notice_code;
    }

    public function notice_kind(): string
    {
        return $this->notice_kind;
    }
}
