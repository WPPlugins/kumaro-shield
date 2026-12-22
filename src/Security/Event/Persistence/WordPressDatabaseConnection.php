<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * WordPress database adapter (M2.2 foundation).
 *
 * Wraps $wpdb behind the narrow DatabaseConnection seam so the
 * repository never touches driver globals and stays unit-testable.
 * Every variable value goes through $wpdb->prepare(); failures
 * reported via return values are converted to PersistenceException
 * (a `false`/unexpected result is never mistaken for success), with
 * $wpdb->last_error appended for developer diagnosis — never secret
 * payloads, never user-facing output.
 */
final class WordPressDatabaseConnection implements DatabaseConnection
{
    /**
     * @var \wpdb
     */
    private $wpdb;

    public function __construct(\wpdb $wpdb)
    {
        $this->wpdb = $wpdb;
    }

    /**
     * @param array<string,string|int|float|bool|null> $row
     * @throws PersistenceException
     */
    public function insert(string $table, array $row): void
    {
        // No formats passed: every persisted column is a string, so the
        // default %s binding is exactly correct — no per-value guessing.
        $result = $this->wpdb->insert($table, $row);

        if ($result === false) {
            throw new PersistenceException(
                sprintf('Security event database insert failed%s.', $this->error_suffix()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- DB-driver diagnostic incl. $wpdb->last_error, contained to the admin-only escaped activation wp_die, debug.log, or the fatal handler; kept for install diagnostics.
            );
        }
    }

    /**
     * @param array<int,string|int|float|bool|null> $params
     * @return array<string,mixed>|null
     * @throws PersistenceException
     */
    public function fetch_one(string $sql, array $params): ?array
    {
        $row = $this->wpdb->get_row($this->prepare($sql, $params), 'ARRAY_A'); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.NotPrepared -- FP: values are bound through the private prepare() wrapper into $wpdb->prepare(); the sniff cannot see through the indirection. SQL is fixed composition (literals plus prefix/constant table plus constant columns); values travel via $params only.

        if ($row === null) {
            return null;
        }

        return $this->string_keyed_row($row, 'fetch');
    }

    /**
     * @param array<int,string|int|float|bool|null> $params
     * @return array<int,array<string,mixed>>
     * @throws PersistenceException
     */
    public function fetch_all(string $sql, array $params): array
    {
        $rows = $this->wpdb->get_results($this->prepare($sql, $params), 'ARRAY_A'); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.NotPrepared -- FP: values are bound through the private prepare() wrapper into $wpdb->prepare(); the sniff cannot see through the indirection. SQL is fixed composition (literals plus prefix/constant table plus constant columns); values travel via $params only.

        if ($rows === null) {
            throw new PersistenceException(
                sprintf('Security event database read failed%s.', $this->error_suffix()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- DB-driver diagnostic incl. $wpdb->last_error, contained to the admin-only escaped activation wp_die, debug.log, or the fatal handler; kept for install diagnostics.
            );
        }

        $clean = [];

        foreach ($rows as $row) {
            $clean[] = $this->string_keyed_row($row, 'fetch');
        }

        return $clean;
    }

    /**
     * WordPress driver contract: $wpdb->query() returns false on
     * error, true for successful statements without a meaningful
     * row count (CREATE/ALTER/TRUNCATE/DROP and other whole-table
     * operations), and an integer affected/selected row count
     * otherwise. Only an explicit false means failure — integer 0
     * is a valid success (e.g. DELETE matching nothing, UPDATE
     * changing nothing), so generic truthiness is never consulted.
     * A successful true normalizes to 0 per the interface promise
     * ("Affected rows (0 for DDL)"); any other unexpected driver
     * shape fails safely instead of being guessed at.
     *
     * @param array<int,string|int|float|bool|null> $params
     * @throws PersistenceException
     */
    public function execute(string $sql, array $params): int
    {
        $result = $params === []
            ? $this->wpdb->query(self::parameterless_sql($sql)) // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.NotPrepared -- FP: zero-parameter branch only; every [] caller passes fixed DDL/transaction literals from schema installers (plus START/COMMIT/ROLLBACK literals), never values.
            : $this->wpdb->query($this->prepare($sql, $params)); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.NotPrepared -- FP: values are bound through the private prepare() wrapper into $wpdb->prepare(); the sniff cannot see through the indirection. SQL is fixed composition (literals plus prefix/constant table plus constant columns); values travel via $params only.

        if ($result === false) {
            throw new PersistenceException(
                sprintf('Security event database write failed%s.', $this->error_suffix()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- DB-driver diagnostic incl. $wpdb->last_error, contained to the admin-only escaped activation wp_die, debug.log, or the fatal handler; kept for install diagnostics.
            );
        }

        if ($result === true) {
            return 0;
        }

        if (is_int($result)) {
            return $result;
        }

        // Justification: the static WordPress stub declares
        // query() as int|bool, so this throw is unreachable in
        // analysis — but at runtime a custom $wpdb drop-in or
        // subclass (db.php replacements are explicitly supported
        // by WordPress) may return any other shape. An unexpected
        // driver result must fail safely here instead of widening
        // this interface or being guessed at.
        // @phpstan-ignore deadCode.unreachable
        throw new PersistenceException(
            sprintf('Security event database write returned an unexpected result%s.', $this->error_suffix()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- DB-driver diagnostic incl. $wpdb->last_error, contained to the admin-only escaped activation wp_die, debug.log, or the fatal handler; kept for install diagnostics.
        );
    }

    /**
     * @param array<int,string|int|float|bool|null> $params
     * @throws PersistenceException
     */
    private function prepare(string $sql, array $params): string
    {
        if ($params === []) {
            return self::parameterless_sql($sql);
        }

        // Justification: wpdb::prepare() demands literal-string, but the
        // table fragment is trusted fixed composition (DB prefix plus a
        // class-constant suffix) assembled by our own repository — it can
        // never carry request/user values, which travel only via $params.
        // @phpstan-ignore argument.type
        $prepared = $this->wpdb->prepare($sql, $params); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- FP: this line IS the $wpdb->prepare() call; $sql is trusted fixed composition assembled by our own repositories (prefix plus class-constant table), values travel via $params.

        if (!is_string($prepared) || $prepared === '') {
            throw new PersistenceException('Security event database statement preparation failed.');
        }

        return $prepared;
    }

    /**
     * Parameterless trusted SQL runs unprepared: wpdb::prepare()
     * with zero parameters raises a doing_it_wrong diagnostic
     * (BR-F06), while the driver executes the identical statement
     * either way. Any percent sign with zero parameters fails
     * closed — it may be a forgotten placeholder and must never
     * execute silently. Callers assemble table fragments from the
     * DB prefix plus class constants only; values travel via
     * $params and always take the prepared path above.
     *
     * @param string $sql Trusted placeholder-free statement.
     * @throws PersistenceException On a possible unresolved placeholder.
     */
    private static function parameterless_sql(string $sql): string
    {
        if (strpos($sql, '%') !== false) {
            throw new PersistenceException('Security event database statement has placeholders but no parameters.');
        }

        return $sql;
    }

    /**
     * Rebuild driver rows with guaranteed string keys — column names
     * are strings by construction, but driver shapes are never trusted.
     *
     * @param array<mixed> $row
     * @return array<string,mixed>
     * @throws PersistenceException
     */
    private function string_keyed_row(array $row, string $operation): array
    {
        $clean = [];

        foreach ($row as $key => $value) {
            if (!is_string($key)) {
                throw new PersistenceException(
                    sprintf('Security event database %s returned an unexpected column shape.', $operation) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $clean[$key] = $value;
        }

        return $clean;
    }

    private function error_suffix(): string
    {
        $error = $this->wpdb->last_error;

        return $error !== '' ? ' Database error: ' . $error : '';
    }
}
