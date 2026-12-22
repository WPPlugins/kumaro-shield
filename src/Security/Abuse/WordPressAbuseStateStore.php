<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * Production WordPress behavioral state store (M7.3).
 *
 * Implements the M7.2 AbuseStateStore contract over one
 * bounded table (AbuseStateSchema) through the existing M2
 * DatabaseConnection seam — no ORM, no new abstraction, no
 * request runtime wiring (nothing constructs this on the
 * request path yet; M7.4+ will).
 *
 * Atomicity: every increment is ONE INSERT ... ON DUPLICATE
 * KEY UPDATE statement. The expired-vs-live decision, the
 * counter saturation (LEAST), and the first/last/expiry
 * maintenance all happen DB-side inside that statement, so
 * concurrent requests serialize on the row lock and no
 * increment is silently lost. There is deliberately no
 * SELECT → increment-in-PHP → UPDATE path anywhere here.
 * Statement order matters: `expiry` is assigned LAST because
 * MySQL evaluates assignments left to right and every IF()
 * condition must read the pre-update expiry.
 *
 * Cardinality: after an insert (affected-rows === 1 only),
 * expired rows are pruned (bounded) and the live site count
 * is compared to the cap. Past the cap, a provably-fresh own
 * row is removed again — intelligence degrades, the request
 * continues. Existing rows are never evicted for newcomers.
 * Transient overshoot under racing creators is bounded by
 * the concurrency window and reclaimed by pruning.
 *
 * Expiry policy: absolute per-row expiry from the caller TTL.
 * Recommended caller policy (M7.4 obligation) is
 * ttl = bucket_end - now + window duration, which anchors
 * expiry to the deterministic bucket instead of sliding it
 * with attacker activity. The store itself stays
 * TTL-agnostic per the M7.2 contract.
 *
 * Failure: PersistenceException propagates unchanged from
 * every method (the M7.2 contract's documented failure
 * signal). Callers must catch and continue the request —
 * no failure here produces verdict, score, or action, and
 * nothing here may convert a DB error into abuse evidence.
 * No retries, no transactions (single-statement atomicity
 * needs none), no logging of keys or addresses.
 */
final class WordPressAbuseStateStore implements AbuseStateStore
{
    /**
     * Site-level live-row cap. Worst-case storage ≈ 50,000
     * rows × ~400 bytes ≈ 20 MB; live COUNT(*) over the
     * (site_scope, expiry) index stays sub-millisecond; 50k
     * distinct actor/window/bucket rows far exceed legitimate
     * single-site concurrency, so refusal past the cap almost
     * certainly means rotation abuse or misconfiguration —
     * both safe to degrade on.
     */
    public const MAX_ROWS_PER_SITE = 50000;

    /**
     * Bounded prune batch used by cap enforcement.
     */
    public const PRUNE_LIMIT = 500;

    public const MIN_PRUNE_LIMIT = 1;

    public const MAX_PRUNE_LIMIT = 10000;

    /**
     * Closed signal-code => static column map. Identifiers
     * never derive from request data: codes are validated
     * against AbuseSignalCode first, then mapped here.
     *
     * @var array<string,string>
     */
    private const CODE_COLUMNS = [
        AbuseSignalCode::REQUEST_FREQUENCY        => 'c_requests',
        AbuseSignalCode::BURST_ACTIVITY           => 'c_burst',
        AbuseSignalCode::ROUTE_DIVERSITY          => 'c_routes',
        AbuseSignalCode::ERROR_FREQUENCY          => 'c_errors',
        AbuseSignalCode::AUTH_FAILURE_ACTIVITY    => 'c_auth_failures',
        AbuseSignalCode::WAF_SIGNAL_ACTIVITY      => 'c_waf_signals',
        AbuseSignalCode::RESOURCE_ENUMERATION     => 'c_enumeration',
        AbuseSignalCode::MISSING_RESOURCE_PROBING => 'c_probing',
        AbuseSignalCode::AUTOMATION_PATTERN       => 'c_automation',
        AbuseSignalCode::REPETITIVE_REQUEST       => 'c_repetition',
        AbuseSignalCode::METHOD_ANOMALY           => 'c_method_anomaly',
    ];

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string
     */
    private $table;

    /**
     * @var string Site scope binding this instance (M7.2 scope
     *     contract). One instance per site; multisite isolates
     *     by table prefix AND scope column.
     */
    private $site_scope;

    /**
     * @var int
     */
    private $max_rows;

    /**
     * @var int
     */
    private $prune_limit;

    /**
     * @throws \InvalidArgumentException On out-of-contract wiring.
     */
    public function __construct(
        DatabaseConnection $connection,
        string $table,
        string $site_scope,
        int $max_rows = self::MAX_ROWS_PER_SITE,
        int $prune_limit = self::PRUNE_LIMIT
    ) {
        if ($table === '') {
            throw new \InvalidArgumentException('Abuse state store requires a table name.');
        }

        if (!WordPressActorSiteScopeProvider::is_valid_scope($site_scope)) {
            throw new \InvalidArgumentException('Abuse state store site scope is malformed.');
        }

        if ($max_rows < 1) {
            throw new \InvalidArgumentException('Abuse state row cap must be positive.');
        }

        if ($prune_limit < self::MIN_PRUNE_LIMIT || $prune_limit > self::MAX_PRUNE_LIMIT) {
            throw new \InvalidArgumentException('Abuse state prune limit is out of range.');
        }

        $this->connection  = $connection;
        $this->table       = $table;
        $this->site_scope  = $site_scope;
        $this->max_rows    = $max_rows;
        $this->prune_limit = $prune_limit;
    }

    public function increment(
        ActorKey $actor,
        string $window,
        int $bucket_id,
        string $counter,
        int $amount,
        int $now,
        int $ttl_seconds
    ): void {
        $this->assert_writable_inputs($actor, $window, $bucket_id, $counter, $amount, $now, $ttl_seconds);

        $column = self::CODE_COLUMNS[$counter];

        // INSERT columns always follow the canonical signal-code
        // order (stable statement shape); only the UPDATE
        // assignments below put the target counter first.
        $counters_all = AbuseSignalCode::all();
        $ordered      = array_merge([$counter], array_values(array_diff($counters_all, [$counter])));

        $insert_columns = ['`site_scope`', '`actor_key`', '`window_code`', '`bucket_id`', '`state_version`', '`classifier_version`'];
        $insert_marks   = ['%s', '%s', '%s', '%d', '%d', '%d'];
        $insert_params  = [$this->site_scope, $actor->value(), $window, $bucket_id, AbuseVersions::STATE_VERSION, AbuseVersions::CLASSIFIER_VERSION];

        foreach ($counters_all as $code) {
            $insert_columns[] = '`' . self::CODE_COLUMNS[$code] . '`';
            $insert_marks[]   = '%d';
            $insert_params[]  = $code === $counter ? $amount : 0;
        }

        $insert_columns[] = '`first_seen`';
        $insert_columns[] = '`last_seen`';
        $insert_columns[] = '`expiry`';
        $insert_marks[]   = '%d';
        $insert_marks[]   = '%d';
        $insert_marks[]   = '%d';
        $insert_params[]  = $now;
        $insert_params[]  = $now;
        $insert_params[]  = $now + $ttl_seconds;

        $assignments   = [];
        $update_params = [];

        foreach ($ordered as $code) {
            $column_name = self::CODE_COLUMNS[$code];

            if ($code === $counter) {
                $assignments[]   = '`' . $column_name . '` = IF(`expiry` <= %d, LEAST(' . AbuseCounter::MAX_VALUE . ', %d), LEAST(' . AbuseCounter::MAX_VALUE . ', `' . $column_name . '` + %d))';
                $update_params[] = $now;
                $update_params[] = $amount;
                $update_params[] = $amount;
            } else {
                $assignments[]   = '`' . $column_name . '` = IF(`expiry` <= %d, 0, `' . $column_name . '`)';
                $update_params[] = $now;
            }
        }

        $assignments[]   = '`first_seen` = IF(`expiry` <= %d, %d, `first_seen`)';
        $update_params[] = $now;
        $update_params[] = $now;

        $assignments[]   = '`last_seen` = IF(`expiry` <= %d, GREATEST(`last_seen`, %d), `last_seen`)';
        $update_params[] = $now;
        $update_params[] = $now;

        $assignments[]   = '`revision` = IF(`expiry` <= %d, 0, `revision`)';
        $update_params[] = $now;

        $assignments[]   = '`expiry` = IF(`expiry` <= %d, %d, GREATEST(`expiry`, %d))';
        $update_params[] = $now;
        $update_params[] = $now + $ttl_seconds;
        $update_params[] = $now + $ttl_seconds;

        unset($column);

        $sql = 'INSERT INTO `' . $this->table . '` ('
            . implode(', ', $insert_columns)
            . ') VALUES ('
            . implode(', ', $insert_marks)
            . ') ON DUPLICATE KEY UPDATE '
            . implode(', ', $assignments);

        $affected = $this->connection->execute($sql, array_merge($insert_params, $update_params));

        if ($affected === 1) {
            $this->enforce_cap_after_insert($actor, $window, $bucket_id, $counter, $amount, $now, $ttl_seconds);
        }
    }

    public function snapshot(ActorKey $actor, string $window, int $bucket_id, int $now): ?AbuseStateSnapshot
    {
        $this->assert_actor($actor);
        $this->assert_window($window);
        $this->assert_bucket($bucket_id);
        AbuseWindow::assert_sane_timestamp($now);

        $columns = ['`site_scope`', '`actor_key`', '`window_code`', '`bucket_id`', '`state_version`', '`classifier_version`'];

        foreach (AbuseSignalCode::all() as $code) {
            $columns[] = '`' . self::CODE_COLUMNS[$code] . '`';
        }

        $columns[] = '`first_seen`';
        $columns[] = '`last_seen`';
        $columns[] = '`expiry`';
        $columns[] = '`revision`';

        $sql = 'SELECT ' . implode(', ', $columns)
            . ' FROM `' . $this->table . '`'
            . ' WHERE `site_scope` = %s AND `actor_key` = %s AND `window_code` = %s'
            . ' AND `bucket_id` = %d AND `state_version` = %d AND `expiry` > %d'
            . ' LIMIT 1';

        $row = $this->connection->fetch_one(
            $sql,
            [$this->site_scope, $actor->value(), $window, $bucket_id, AbuseVersions::STATE_VERSION, $now]
        );

        if ($row === null) {
            return null;
        }

        try {
            return $this->row_to_snapshot($actor, $row);
        } catch (\InvalidArgumentException $corrupt) {
            return null;
        }
    }

    public function compare_and_swap(AbuseStateSnapshot $expected, AbuseStateSnapshot $updated): bool
    {
        if (!$expected->actor_key()->equals($updated->actor_key())
            || $expected->window() !== $updated->window()
            || $expected->bucket_id() !== $updated->bucket_id()
            || $expected->state_version() !== $updated->state_version()) {
            throw new \InvalidArgumentException('Abuse CAS snapshots address different records.');
        }

        if ($updated->revision() !== $expected->revision() + 1) {
            throw new \InvalidArgumentException('Abuse CAS update must advance the revision by exactly one.');
        }

        $assignments = [];
        $params      = [];

        foreach (AbuseSignalCode::all() as $code) {
            $assignments[] = '`' . self::CODE_COLUMNS[$code] . '` = %d';
            $params[]      = $updated->counter_value($code);
        }

        $assignments[] = '`first_seen` = %d';
        $assignments[] = '`last_seen` = %d';
        $assignments[] = '`expiry` = %d';
        $assignments[] = '`revision` = `revision` + 1';
        $assignments[] = '`classifier_version` = %d';

        $params[] = $updated->first_seen();
        $params[] = $updated->last_seen();
        $params[] = $updated->expiry();
        $params[] = $updated->classifier_version();

        $sql = 'UPDATE `' . $this->table . '` SET ' . implode(', ', $assignments)
            . ' WHERE `site_scope` = %s AND `actor_key` = %s AND `window_code` = %s'
            . ' AND `bucket_id` = %d AND `state_version` = %d AND `revision` = %d AND `expiry` > %d';

        $params[] = $this->site_scope;
        $params[] = $expected->actor_key()->value();
        $params[] = $expected->window();
        $params[] = $expected->bucket_id();
        $params[] = $expected->state_version();
        $params[] = $expected->revision();
        $params[] = $updated->last_seen();

        return $this->connection->execute($sql, $params) === 1;
    }

    public function prune_expired(int $now, int $limit = 100): int
    {
        AbuseWindow::assert_sane_timestamp($now);

        if ($limit < self::MIN_PRUNE_LIMIT || $limit > self::MAX_PRUNE_LIMIT) {
            throw new \InvalidArgumentException('Abuse prune limit is out of range.');
        }

        $sql = 'DELETE FROM `' . $this->table . '`'
            . ' WHERE `site_scope` = %s AND `expiry` <= %d'
            . ' ORDER BY `expiry` ASC LIMIT %d';

        return $this->connection->execute($sql, [$this->site_scope, $now, $limit]);
    }

    public function count(int $now): int
    {
        AbuseWindow::assert_sane_timestamp($now);

        $row = $this->connection->fetch_one(
            'SELECT COUNT(*) AS `row_count` FROM `' . $this->table . '`'
            . ' WHERE `site_scope` = %s AND `expiry` > %d',
            [$this->site_scope, $now]
        );

        if ($row === null || !array_key_exists('row_count', $row)) {
            throw new PersistenceException('Abuse state count read failed.');
        }

        $count = $row['row_count'];

        if (is_int($count)) {
            $parsed = $count;
        } elseif (is_string($count) && preg_match('/^\d+$/', $count) === 1) {
            $parsed = (int) $count;
        } else {
            throw new PersistenceException('Abuse state count returned an unexpected shape.');
        }

        if ($parsed < 0) {
            throw new PersistenceException('Abuse state count returned an unexpected shape.');
        }

        return $parsed;
    }

    /**
     * Cap enforcement for a just-inserted row: prune expired
     * first; if still over cap, remove the row again only when
     * it is provably our own untouched fresh row (same second,
     * revision 0, exact single-increment shape). Anything else
     * is left alone — someone else owns it now.
     */
    private function enforce_cap_after_insert(
        ActorKey $actor,
        string $window,
        int $bucket_id,
        string $counter,
        int $amount,
        int $now,
        int $ttl_seconds
    ): void {
        $this->prune_expired($now, $this->prune_limit);

        if ($this->count($now) <= $this->max_rows) {
            return;
        }

        $fresh = $this->snapshot($actor, $window, $bucket_id, $now);

        if ($fresh === null
            || $fresh->revision() !== 0
            || $fresh->first_seen() !== $now
            || $fresh->last_seen() !== $now
            || $fresh->expiry() !== $now + $ttl_seconds) {
            return;
        }

        $expected_target = $amount > AbuseCounter::MAX_VALUE ? AbuseCounter::MAX_VALUE : $amount;

        foreach (AbuseSignalCode::all() as $code) {
            $want = $code === $counter ? $expected_target : 0;

            if ($fresh->counter_value($code) !== $want) {
                return;
            }
        }

        $sql = 'DELETE FROM `' . $this->table . '`'
            . ' WHERE `site_scope` = %s AND `actor_key` = %s AND `window_code` = %s'
            . ' AND `bucket_id` = %d AND `state_version` = %d AND `revision` = 0 AND `first_seen` = %d'
            . ' LIMIT 1';

        $this->connection->execute(
            $sql,
            [$this->site_scope, $actor->value(), $window, $bucket_id, AbuseVersions::STATE_VERSION, $now]
        );
    }

    /**
     * @throws \InvalidArgumentException On out-of-contract input.
     */
    private function assert_writable_inputs(
        ActorKey $actor,
        string $window,
        int $bucket_id,
        string $counter,
        int $amount,
        int $now,
        int $ttl_seconds
    ): void {
        $this->assert_actor($actor);
        $this->assert_window($window);
        $this->assert_bucket($bucket_id);

        if (!AbuseSignalCode::is_valid($counter)) {
            throw new \InvalidArgumentException('Abuse state counter name is not recognized.');
        }

        if ($amount < 0) {
            throw new \InvalidArgumentException('Abuse increment amount cannot be negative.');
        }

        AbuseWindow::assert_sane_timestamp($now);

        if ($ttl_seconds < 1) {
            throw new \InvalidArgumentException('Abuse record TTL must be positive.');
        }
    }

    /**
     * @throws \InvalidArgumentException On foreign-version keys:
     *     wrong-version records must never merge.
     */
    private function assert_actor(ActorKey $actor): void
    {
        if ($actor->version() !== ActorKey::VERSION) {
            throw new \InvalidArgumentException('Abuse state actor key version is not supported.');
        }
    }

    /**
     * @throws \InvalidArgumentException On unknown windows.
     */
    private function assert_window(string $window): void
    {
        if (!AbuseWindow::is_valid($window)) {
            throw new \InvalidArgumentException('Abuse state window is not recognized.');
        }
    }

    /**
     * @throws \InvalidArgumentException On negative buckets.
     */
    private function assert_bucket(int $bucket_id): void
    {
        if ($bucket_id < 0) {
            throw new \InvalidArgumentException('Abuse state bucket id is out of range.');
        }
    }

    /**
     * Map a fetched row to a snapshot. Driver values arrive as
     * strings or ints depending on the mysqlnd mode — both are
     * parsed strictly; anything else is corruption.
     *
     * @param array<string,mixed> $row
     * @throws PersistenceException On unreadable column shapes.
     * @throws \InvalidArgumentException On out-of-contract values.
     */
    private function row_to_snapshot(ActorKey $actor, array $row): AbuseStateSnapshot
    {
        $window = isset($row['window_code']) && is_string($row['window_code']) ? $row['window_code'] : '';

        $counters = [];

        foreach (AbuseSignalCode::all() as $code) {
            $column = self::CODE_COLUMNS[$code];

            if (!array_key_exists($column, $row)) {
                throw new PersistenceException('Abuse state row is missing a counter column.');
            }

            $counters[$code] = $this->parse_db_int($row[$column], $column);
        }

        return AbuseStateSnapshot::create(
            $actor,
            $window,
            $this->parse_db_int(isset($row['bucket_id']) ? $row['bucket_id'] : null, 'bucket_id'),
            $counters,
            $this->parse_db_int(isset($row['first_seen']) ? $row['first_seen'] : null, 'first_seen'),
            $this->parse_db_int(isset($row['last_seen']) ? $row['last_seen'] : null, 'last_seen'),
            $this->parse_db_int(isset($row['expiry']) ? $row['expiry'] : null, 'expiry'),
            $this->parse_db_int(isset($row['revision']) ? $row['revision'] : null, 'revision')
        );
    }

    /**
     * @param mixed $value
     * @throws PersistenceException On unreadable shapes.
     */
    private function parse_db_int($value, string $column): int
    {
        if (is_int($value)) {
            $parsed = $value;
        } elseif (is_string($value) && preg_match('/^\d+$/', $value) === 1) {
            $parsed = (int) $value;
        } else {
            throw new PersistenceException('Abuse state column has an unreadable shape.');
        }

        if ($parsed < 0) {
            throw new PersistenceException('Abuse state column has an unreadable shape.');
        }

        unset($column);

        return $parsed;
    }
}
