<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Narrow database seam (M2.2 foundation).
 *
 * The only database capability the persistence layer may use: fixed
 * SQL strings with separately bound parameters. Implementations
 * prepare every variable value — never interpolate — and translate
 * driver failures into PersistenceException. Deliberately small:
 * four operations, no query builder, no generic framework.
 */
interface DatabaseConnection
{
    /**
     * Insert one row. All values are bound, never interpolated.
     *
     * @param array<string,string|int|float|bool|null> $row Column => value.
     * @throws PersistenceException On failure (including duplicate keys).
     */
    public function insert(string $table, array $row): void;

    /**
     * Fetch one row or null when absent.
     *
     * @param array<int,string|int|float|bool|null> $params Bound in order.
     * @return array<string,mixed>|null
     * @throws PersistenceException On failure.
     */
    public function fetch_one(string $sql, array $params): ?array;

    /**
     * Fetch all matching rows (possibly empty).
     *
     * @param array<int,string|int|float|bool|null> $params Bound in order.
     * @return array<int,array<string,mixed>>
     * @throws PersistenceException On failure.
     */
    public function fetch_all(string $sql, array $params): array;

    /**
     * Execute a write statement (DDL, DELETE). Empty params run raw;
     * non-empty params are prepared first.
     *
     * @param array<int,string|int|float|bool|null> $params Bound in order.
     * @return int Affected rows (0 for DDL).
     * @throws PersistenceException On failure.
     */
    public function execute(string $sql, array $params): int;
}
