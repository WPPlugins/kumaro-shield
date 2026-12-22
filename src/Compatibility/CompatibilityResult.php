<?php

declare(strict_types=1);

namespace Kumaro\Shield\Compatibility;

/**
 * Immutable structured compatibility result (M1.3 foundation).
 *
 * Carries everything future reporting/UI needs without ambiguity:
 * which requirement ran, whether it passed, a short
 * machine-readable reason code, and a plain-text human message.
 *
 * Messages contain no HTML and are untranslated; escaping and
 * translation stay at the presentation boundary. Results never
 * carry secrets or server-sensitive data — only the requirement
 * outcome and the runtime facts it compared.
 */
final class CompatibilityResult
{
    /**
     * @var string
     */
    private $id;

    /**
     * @var bool
     */
    private $passed;

    /**
     * @var string Machine-readable reason code, e.g. 'satisfied'.
     */
    private $reason;

    /**
     * @var string Plain-text human description, no HTML.
     */
    private $message;

    private function __construct(string $id, bool $passed, string $reason, string $message)
    {
        $this->id      = $id;
        $this->passed  = $passed;
        $this->reason  = $reason;
        $this->message = $message;
    }

    public static function pass(string $id, string $reason, string $message): self
    {
        return new self($id, true, $reason, $message);
    }

    public static function fail(string $id, string $reason, string $message): self
    {
        return new self($id, false, $reason, $message);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function passed(): bool
    {
        return $this->passed;
    }

    public function reason(): string
    {
        return $this->reason;
    }

    public function message(): string
    {
        return $this->message;
    }
}
