<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Server-side expected-automation trust marker (M7.6).
 *
 * Trust NEVER comes from the request: no header, query,
 * cookie, UA string, or path can construct a trusted value
 * — the only producers are explicit server-side
 * configuration (local cron allowance, registered webhook
 * identifiers, configured integration names), matched by
 * future runtime code against routing facts it derives
 * itself. Unregistered lookalikes, however convincing,
 * stay NONE.
 *
 * There is no dynamic trust revocation in M7.6: trust is a
 * per-decision input, and anomalous trusted behavior is
 * recorded (not erased) by the classifier. Revocation
 * design belongs to a future milestone.
 */
final class ExpectedAutomation
{
    public const NONE                  = 'none';
    public const CRON_LOOPBACK         = 'cron_loopback';
    public const REGISTERED_WEBHOOK    = 'registered_webhook';
    public const CONFIGURED_INTEGRATION = 'configured_integration';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::NONE,
        self::CRON_LOOPBACK,
        self::REGISTERED_WEBHOOK,
        self::CONFIGURED_INTEGRATION,
    ];

    public const MAX_SOURCE_LENGTH = 64;

    /**
     * @var string
     */
    private $kind;

    /**
     * @var string Bounded configuration label (e.g.
     *     "local-config:cron"), never request data.
     */
    private $source;

    private function __construct(string $kind, string $source)
    {
        $this->kind   = $kind;
        $this->source = $source;
    }

    /**
     * @throws \InvalidArgumentException On unknown kinds or
     *     malformed sources.
     */
    public static function create(string $kind, string $source = 'local-config'): self
    {
        if (!in_array($kind, self::ALL, true)) {
            throw new \InvalidArgumentException('Expected automation kind is not recognized.');
        }

        if ($source === '' || strlen($source) > self::MAX_SOURCE_LENGTH
            || preg_match('/^[A-Za-z0-9:_.-]+$/', $source) !== 1) {
            throw new \InvalidArgumentException('Expected automation source is malformed.');
        }

        return new self($kind, $source);
    }

    public static function none(): self
    {
        return new self(self::NONE, 'local-config');
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public function kind(): string
    {
        return $this->kind;
    }

    public function source(): string
    {
        return $this->source;
    }

    public function is_trusted(): bool
    {
        return $this->kind !== self::NONE;
    }
}
