<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

/**
 * Local baseline entry SHAPE (M5.5 architecture-only, no
 * persistence).
 *
 * `LOCAL_COMPONENT_BASELINE_IMPLEMENTATION = DEFERRED`: durable
 * baseline storage, approval UI, scheduling and re-verification
 * deserve their own trust gate, so this class stores nothing and
 * touches no database, option, transient, file or network. It pins
 * the future record shape (component identity, version, relative
 * path, strong local SHA-256 digest, provenance, creation time,
 * approver, approval reason, source) plus the one transition the
 * architecture will ever allow out of FIRST_SEEN: explicit human
 * approval carrying actor and reason.
 *
 * There is deliberately no time-based promotion: FIRST_SEEN never
 * ages into ADMIN_APPROVED_LOCAL, no matter how long a file sits
 * unchanged. A baseline taken over pre-existing compromise
 * fossilizes it, so the poisoning model stays attached to the
 * shape: compromised-before-baseline, administrator approves a
 * malicious state, DB attacker rewrites entries, filesystem
 * attacker changes files and DB together. A local baseline is
 * change detection against a human-approved moment — never
 * independent proof of safety.
 */
final class LocalBaselineEntry
{
    public const SOURCE_SCAN    = 'scan';
    public const SOURCE_PACKAGE = 'package';
    public const SOURCE_IMPORT  = 'import';

    public const MAX_ACTOR_LENGTH  = 128;
    public const MAX_REASON_LENGTH = 512;
    public const MAX_PATH_LENGTH   = 512;

    /**
     * @var string Component cache key at approval time.
     */
    private $component_key;

    /**
     * @var string Component version at approval time.
     */
    private $version;

    /**
     * @var string Component-relative path.
     */
    private $relative;

    /**
     * @var string Kumaro-owned SHA-256 digest (64 lowercase hex).
     */
    private $digest;

    /**
     * @var string FIRST_SEEN or ADMIN_APPROVED_LOCAL only.
     */
    private $provenance;

    /**
     * @var int Creation timestamp (UTC epoch seconds).
     */
    private $created_at;

    /**
     * @var string|null Approving actor (approved entries only).
     */
    private $approved_by;

    /**
     * @var string|null Approval reason (approved entries only).
     */
    private $approval_reason;

    /**
     * @var string SOURCE_*.
     */
    private $source;

    private function __construct(
        string $component_key,
        string $version,
        string $relative,
        string $digest,
        string $provenance,
        int $created_at,
        ?string $approved_by,
        ?string $approval_reason,
        string $source
    ) {
        $this->component_key   = $component_key;
        $this->version         = $version;
        $this->relative        = $relative;
        $this->digest          = $digest;
        $this->provenance      = $provenance;
        $this->created_at      = $created_at;
        $this->approved_by     = $approved_by;
        $this->approval_reason = $approval_reason;
        $this->source          = $source;
    }

    /**
     * Record a first observation. Observation is not approval: the
     * entry carries FIRST_SEEN, no actor, no reason — and no
     * wording built on it may imply verification.
     *
     * @throws \InvalidArgumentException On malformed entry data.
     */
    public static function first_seen(
        string $component_key,
        string $version,
        string $relative,
        string $digest,
        int $created_at,
        string $source
    ): self {
        self::assert_shape($component_key, $version, $relative, $digest, $source);

        if ($created_at < 0) {
            throw new \InvalidArgumentException('Baseline timestamp must be non-negative.');
        }

        return new self($component_key, $version, $relative, $digest, ComponentProvenance::FIRST_SEEN, $created_at, null, null, $source);
    }

    /**
     * The single lawful promotion: an explicit approval carrying a
     * named actor and a reason, at a stated time. Anything else —
     * elapsed time, repeated observation, silence — leaves
     * FIRST_SEEN exactly where it is.
     *
     * @throws \InvalidArgumentException On missing actor/reason or
     *   on approving an already-approved entry (re-approval is a
     *   new privileged action, not a mutation of this record).
     */
    public function approve(string $actor, string $reason, int $approved_at): self
    {
        if ($this->provenance !== ComponentProvenance::FIRST_SEEN) {
            throw new \InvalidArgumentException('Only first-seen entries can be approved.');
        }

        if ($actor === '' || strlen($actor) > self::MAX_ACTOR_LENGTH || strpos($actor, "\0") !== false) {
            throw new \InvalidArgumentException('Approval requires a bounded actor.');
        }

        if ($reason === '' || strlen($reason) > self::MAX_REASON_LENGTH || strpos($reason, "\0") !== false) {
            throw new \InvalidArgumentException('Approval requires a bounded reason.');
        }

        if ($approved_at < $this->created_at) {
            throw new \InvalidArgumentException('Approval cannot predate observation.');
        }

        return new self(
            $this->component_key,
            $this->version,
            $this->relative,
            $this->digest,
            ComponentProvenance::ADMIN_APPROVED_LOCAL,
            $this->created_at,
            $actor,
            $reason,
            $this->source
        );
    }

    /**
     * @throws \InvalidArgumentException On malformed entry data.
     */
    private static function assert_shape(string $component_key, string $version, string $relative, string $digest, string $source): void
    {
        if ($component_key === '' || strpos($component_key, "\0") !== false) {
            throw new \InvalidArgumentException('Baseline component key must be non-empty and NUL-free.');
        }

        if ($version === '' || !ComponentIdentity::is_valid_version($version)) {
            throw new \InvalidArgumentException('Baseline version must be bindable.');
        }

        if ($relative === ''
            || strlen($relative) > self::MAX_PATH_LENGTH
            || strpos($relative, "\0") !== false
            || strpos($relative, '\\') !== false
            || $relative[0] === '/'
            || substr($relative, -1) === '/'
            || strpos($relative, '//') !== false) {
            throw new \InvalidArgumentException('Baseline path must be a safe relative identity.');
        }

        $segments = explode('/', $relative);

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                throw new \InvalidArgumentException('Baseline path must not contain dot segments.');
            }
        }

        if (preg_match('/^[0-9a-f]{64}$/', $digest) !== 1) {
            throw new \InvalidArgumentException('Baseline digest must be SHA-256 lowercase hex.');
        }

        if ($source !== self::SOURCE_SCAN && $source !== self::SOURCE_PACKAGE && $source !== self::SOURCE_IMPORT) {
            throw new \InvalidArgumentException('Invalid baseline source.');
        }
    }

    public function component_key(): string
    {
        return $this->component_key;
    }

    public function version(): string
    {
        return $this->version;
    }

    public function relative(): string
    {
        return $this->relative;
    }

    public function digest(): string
    {
        return $this->digest;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    public function created_at(): int
    {
        return $this->created_at;
    }

    public function approved_by(): ?string
    {
        return $this->approved_by;
    }

    public function approval_reason(): ?string
    {
        return $this->approval_reason;
    }

    public function source(): string
    {
        return $this->source;
    }
}
