<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Runtime;

use Kumaro\Shield\Security\Event\InMemorySecurityEventDispatcher;
use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\FixedDayRetentionPolicy;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventPersistenceListener;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventPruner;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventSchema;
use Kumaro\Shield\Security\Event\Persistence\WordPressSecurityEventRepository;

/**
 * Sole production composition root for the security pipeline (M2.3).
 *
 * Explicitly constructs, in dependency order: repository (over the
 * injected connection), dispatcher, persistence listener (registered
 * first, before any producer can dispatch), and pruner. Stateless
 * static construction — no singleton, no retained instances, no
 * globals. Performs zero I/O: no queries, no pruning, no migration.
 *
 * The factory is WordPress-free on purpose: callers adapt $wpdb to
 * the DatabaseConnection seam at the boundary (see bootstrap), which
 * keeps composition fully unit-testable.
 */
final class SecurityRuntimeFactory
{
    /**
     * Compose the full event runtime. The persistence listener is
     * registered before this method returns, so ordering never
     * depends on plugin callback order.
     */
    public static function create(DatabaseConnection $connection, string $table): SecurityRuntime
    {
        $repository = new WordPressSecurityEventRepository($connection, $table);
        $dispatcher = new InMemorySecurityEventDispatcher();
        $dispatcher->add_listener(new SecurityEventPersistenceListener($repository));

        return new SecurityRuntime($dispatcher, $repository, self::create_pruner_for($repository));
    }

    /**
     * Compose only the retention pipeline (cron path): no dispatcher,
     * no listeners, no module boot — pruning must stay independent
     * of unrelated security modules.
     */
    public static function create_pruner(DatabaseConnection $connection, string $table): SecurityEventPruner
    {
        return self::create_pruner_for(
            new WordPressSecurityEventRepository($connection, $table)
        );
    }

    /**
     * Table name for a WordPress prefix (trusted fixed composition).
     */
    public static function table_name(string $prefix): string
    {
        return SecurityEventSchema::table_name($prefix);
    }

    private static function create_pruner_for(WordPressSecurityEventRepository $repository): SecurityEventPruner
    {
        return new SecurityEventPruner($repository, new FixedDayRetentionPolicy());
    }
}
