<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Controller outcome for one execution request (M4.3 safety).
 *
 * Denials and rejections carry no execution result — only an
 * executed request does. Messages are short, bounded, and free
 * of request data, so they are safe to display after escaping.
 */
final class HardeningExecutionControllerOutcome
{
    public const DENIED_UNAUTHORIZED      = 'denied_unauthorized';
    public const DENIED_INVALID_NONCE    = 'denied_invalid_nonce';
    public const DENIED_STALE            = 'denied_stale';
    public const REJECTED_UNKNOWN_CONTROL = 'rejected_unknown_control';
    public const EXECUTED                = 'executed';

    public const MAX_MESSAGE_LENGTH = 200;

    /**
     * @var string
     */
    private $status;

    /**
     * @var HardeningExecutionResult|null Present only for executed requests.
     */
    private $result;

    /**
     * @var string
     */
    private $message;

    private function __construct(string $status, ?HardeningExecutionResult $result, string $message)
    {
        $this->status  = $status;
        $this->result  = $result;
        $this->message = $message;
    }

    /**
     * @throws \InvalidArgumentException When the status is unknown or the result contract breaks.
     */
    public static function create(string $status, ?HardeningExecutionResult $result, string $message): self
    {
        if ($status !== self::DENIED_UNAUTHORIZED
            && $status !== self::DENIED_INVALID_NONCE
            && $status !== self::DENIED_STALE
            && $status !== self::REJECTED_UNKNOWN_CONTROL
            && $status !== self::EXECUTED
        ) {
            throw new \InvalidArgumentException(
                sprintf('Invalid execution controller status "%s".', $status) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($status === self::EXECUTED && $result === null) {
            throw new \InvalidArgumentException(
                'Executed controller outcomes require an execution result.'
            );
        }

        if ($status !== self::EXECUTED && $result !== null) {
            throw new \InvalidArgumentException(
                'Denied controller outcomes carry no execution result.'
            );
        }

        if ($message === '' || strlen($message) > self::MAX_MESSAGE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid controller message. Use 1-%d characters.',
                    self::MAX_MESSAGE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($status, $result, $message);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function result(): ?HardeningExecutionResult
    {
        return $this->result;
    }

    public function message(): string
    {
        return $this->message;
    }

    public function was_executed(): bool
    {
        return $this->status === self::EXECUTED;
    }
}
