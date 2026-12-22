<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded reputation aggregate (M7.7).
 *
 * The only reputation memory that exists: four capped
 * family levels, lifecycle timestamps, one bounded
 * window-identity token, the store revision, and verbatim
 * passthrough for unrelated columns. No retained
 * chronicle, no label sequences, no raw tallies —
 * history is a decayed aggregate or it is nothing.
 *
 * Store reuse (no new tables, no migrations, no version
 * bump): reputation lives in the existing M7.3 behavioral
 * row on the reputation window, which M7.4/M7.5
 * deliberately never touch. On reputation rows the
 * columns are reinterpreted by this documented contract:
 * - request_frequency  => FREQUENCY family level 0..30
 * - missing_resource_probing => PROBING family level 0..30
 * - auth_failure_activity => AUTHENTICATION level 0..20
 * - waf_signal_activity => WAF level 0..20
 * - automation_pattern => last-applied evidence token
 *   (burst bucket id: window identity, not a count)
 * - the remaining six counters MUST stay zero on
 *   reputation rows; nonzero values are preserved
 *   verbatim (never destroyed) but ignored for scoring
 *   and mark the state saturated (uncertainty explicit).
 *
 * first_seen anchors history maturity; last_update is the
 * decay clock origin (injected time only — no hidden
 * clock anywhere in this file); expiry is the absolute
 * backstop (at/after expiry the row reads as absent, and
 * a fresh lifecycle starts — never a resurrection).
 */
final class ReputationState
{
    /**
     * @var array<string,string> Family => signal-code column.
     */
    private const LEVEL_COLUMNS = [
        EvidenceFamily::FREQUENCY      => AbuseSignalCode::REQUEST_FREQUENCY,
        EvidenceFamily::PROBING        => AbuseSignalCode::MISSING_RESOURCE_PROBING,
        EvidenceFamily::AUTHENTICATION => AbuseSignalCode::AUTH_FAILURE_ACTIVITY,
        EvidenceFamily::WAF            => AbuseSignalCode::WAF_SIGNAL_ACTIVITY,
    ];

    private const TOKEN_COLUMN = AbuseSignalCode::AUTOMATION_PATTERN;

    /**
     * @var ActorKey
     */
    private $actor_key;

    /**
     * @var array<string,int> Family => capped level.
     */
    private $levels;

    /**
     * @var int
     */
    private $first_seen;

    /**
     * @var int
     */
    private $last_update;

    /**
     * @var int Absolute expiry (UTC seconds).
     */
    private $expiry;

    /**
     * @var int Burst bucket id of the last applied
     *     evidence window (deduplication identity).
     */
    private $last_token;

    /**
     * @var int Store-managed CAS generation.
     */
    private $revision;

    /**
     * @var bool A stored value exceeded its cap or a
     *     foreign column was nonzero: precision reduced,
     *     never authority.
     */
    private $saturated;

    /**
     * @var array<string,int> Unrelated columns, verbatim.
     */
    private $passthrough;

    /**
     * @param array<string,int> $levels
     * @param array<string,int> $passthrough
     */
    private function __construct(
        ActorKey $actor_key,
        array $levels,
        int $first_seen,
        int $last_update,
        int $expiry,
        int $last_token,
        int $revision,
        bool $saturated,
        array $passthrough
    ) {
        $this->actor_key   = $actor_key;
        $this->levels      = $levels;
        $this->first_seen  = $first_seen;
        $this->last_update = $last_update;
        $this->expiry      = $expiry;
        $this->last_token  = $last_token;
        $this->revision    = $revision;
        $this->saturated   = $saturated;
        $this->passthrough = $passthrough;
    }

    /**
     * @param mixed $levels Family => level within caps.
     * @param mixed $first_seen
     * @param mixed $last_update
     * @param mixed $expiry
     * @param mixed $last_token
     * @param mixed $revision
     * @param mixed $saturated
     * @param mixed $passthrough Unrelated columns, verbatim.
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        ActorKey $actor_key,
        $levels,
        $first_seen,
        $last_update,
        $expiry,
        $last_token,
        $revision = 0,
        $saturated = false,
        $passthrough = []
    ): self {
        $caps = ReputationModel::family_caps();

        if (!is_array($levels)) {
            throw new \InvalidArgumentException('Reputation state levels must be an array.');
        }

        $validated = [];

        foreach ($caps as $family => $cap) {
            if (!array_key_exists($family, $levels)) {
                throw new \InvalidArgumentException('Reputation state is missing a family level.');
            }

            $value = $levels[$family];

            if (!is_int($value) || $value < 0 || $value > $cap) {
                throw new \InvalidArgumentException('Reputation state family level is out of range.');
            }

            $validated[$family] = $value;
        }

        if (!is_int($first_seen) || !is_int($last_update) || !is_int($expiry)) {
            throw new \InvalidArgumentException('Reputation state times must be integers.');
        }

        AbuseWindow::assert_sane_timestamp($first_seen);
        AbuseWindow::assert_sane_timestamp($last_update);
        AbuseWindow::assert_sane_timestamp($expiry);

        if ($first_seen > $last_update) {
            throw new \InvalidArgumentException('Reputation state cannot start after its last update.');
        }

        if ($expiry <= $last_update) {
            throw new \InvalidArgumentException('Reputation state expiry must extend past the last update.');
        }

        if (!is_int($last_token) || $last_token < 0) {
            throw new \InvalidArgumentException('Reputation state token is out of range.');
        }

        if (!is_int($revision) || $revision < 0) {
            throw new \InvalidArgumentException('Reputation state revision is out of range.');
        }

        $clean_passthrough = [];

        if (!is_array($passthrough)) {
            throw new \InvalidArgumentException('Reputation passthrough must be an array.');
        }

        foreach ($passthrough as $code => $value) {
            if (!is_string($code) || !AbuseSignalCode::is_valid($code)) {
                throw new \InvalidArgumentException('Reputation passthrough column is not recognized.');
            }

            if (!is_int($value) || !AbuseCounter::is_valid_value($value)) {
                throw new \InvalidArgumentException('Reputation passthrough value is out of range.');
            }

            $clean_passthrough[$code] = $value;
        }

        return new self(
            $actor_key,
            $validated,
            $first_seen,
            $last_update,
            $expiry,
            $last_token,
            $revision,
            (bool) $saturated,
            $clean_passthrough
        );
    }

    /**
     * Hydrate from a reputation-window snapshot, clamping
     * over-cap values and flagging saturation. Wrong
     * windows are rejected: only reputation rows carry
     * reputation meaning.
     *
     * @throws \InvalidArgumentException On non-reputation windows.
     */
    public static function from_snapshot(AbuseStateSnapshot $snapshot): self
    {
        if ($snapshot->window() !== AbuseWindow::REPUTATION) {
            throw new \InvalidArgumentException('Reputation state hydrates from reputation rows only.');
        }

        $caps      = ReputationModel::family_caps();
        $levels    = [];
        $saturated = false;

        foreach (self::LEVEL_COLUMNS as $family => $code) {
            $raw = $snapshot->counter_value($code);

            if ($raw > $caps[$family]) {
                $saturated = true;

                $levels[$family] = $caps[$family];
            } else {
                $levels[$family] = $raw;
            }
        }

        $token = $snapshot->counter_value(self::TOKEN_COLUMN);

        $passthrough = [];

        foreach (AbuseSignalCode::all() as $code) {
            if (in_array($code, self::LEVEL_COLUMNS, true) || $code === self::TOKEN_COLUMN) {
                continue;
            }

            $raw = $snapshot->counter_value($code);

            if ($raw !== 0) {
                $saturated = true;
            }

            $passthrough[$code] = $raw;
        }

        return new self(
            $snapshot->actor_key(),
            $levels,
            $snapshot->first_seen(),
            $snapshot->last_seen(),
            $snapshot->expiry(),
            $token,
            $snapshot->revision(),
            $saturated,
            $passthrough
        );
    }

    /**
     * Emit the reputation-window snapshot carrying this
     * state at the next revision (revision + 1), for a
     * single compare-and-swap. The caller supplies the
     * reputation bucket id (a pure function of the write
     * time); lifecycle continuity across day boundaries
     * is the updater's decision, never silent here.
     *
     * @throws \InvalidArgumentException On negative buckets.
     */
    public function to_snapshot(int $bucket_id): AbuseStateSnapshot
    {
        if ($bucket_id < 0) {
            throw new \InvalidArgumentException('Reputation snapshot bucket id is out of range.');
        }

        $counters = [];

        foreach (self::LEVEL_COLUMNS as $family => $code) {
            $counters[$code] = $this->levels[$family];
        }

        $counters[self::TOKEN_COLUMN] = $this->last_token;

        foreach ($this->passthrough as $code => $value) {
            $counters[$code] = $value;
        }

        return AbuseStateSnapshot::create(
            $this->actor_key,
            AbuseWindow::REPUTATION,
            $bucket_id,
            $counters,
            $this->first_seen,
            $this->last_update,
            $this->expiry,
            $this->revision + 1
        );
    }

    public function actor_key(): ActorKey
    {
        return $this->actor_key;
    }

    /**
     * @return array<string,int> Defensive copy.
     */
    public function levels(): array
    {
        $copy = [];

        foreach ($this->levels as $family => $value) {
            $copy[$family] = $value;
        }

        return $copy;
    }

    public function level(string $family): int
    {
        return isset($this->levels[$family]) ? $this->levels[$family] : 0;
    }

    public function first_seen(): int
    {
        return $this->first_seen;
    }

    public function last_update(): int
    {
        return $this->last_update;
    }

    public function expiry(): int
    {
        return $this->expiry;
    }

    public function last_token(): int
    {
        return $this->last_token;
    }

    public function revision(): int
    {
        return $this->revision;
    }

    public function is_saturated(): bool
    {
        return $this->saturated;
    }

    public function is_expired(int $now): bool
    {
        return $now >= $this->expiry;
    }

    public function model_version(): int
    {
        return ReputationModel::REPUTATION_MODEL_VERSION;
    }

    /**
     * @return array<string,int> Family => decayed level at $now.
     */
    public function decayed_levels(int $now): array
    {
        AbuseWindow::assert_sane_timestamp($now);

        $elapsed = $now - $this->last_update;

        if ($elapsed < 0) {
            $elapsed = 0;
        }

        $decayed = [];

        foreach ($this->levels as $family => $value) {
            $decayed[$family] = ReputationModel::decay_level($value, $elapsed);
        }

        return $decayed;
    }

    /**
     * Bounded safe metadata: presence flag (never the key
     * value), levels, lifecycle, lineage. No addresses, no
     * payload, no identity material.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'actor_key_present' => true,
            'levels'            => $this->levels(),
            'score'             => ReputationModel::score_levels($this->levels),
            'first_seen'        => $this->first_seen,
            'last_update'       => $this->last_update,
            'expiry'            => $this->expiry,
            'last_token'        => $this->last_token,
            'model_version'     => $this->model_version(),
            'revision'          => $this->revision,
            'saturated'         => $this->saturated,
        ];
    }
}
