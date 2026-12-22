<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Module\ModuleRegistry;
use Kumaro\Shield\Module\RuntimeModuleProvider;
use Kumaro\Shield\Security\Runtime\SecurityRuntime;

/**
 * First-party provider for the authentication module (M3.1, M3.3 configurable).
 *
 * Constructs the module with the shared dispatcher from the runtime
 * plus WordPress-backed attempt storage (injectable seams for
 * tests). A typed AuthenticationProtectionConfiguration is read once
 * here (never per request inside the module) and drives window,
 * threshold, tiers, quiet period, proxy trust, and the enable
 * switch. Registered explicitly by production composition — never
 * discovered, never conditional on user input.
 */
final class AuthenticationModuleProvider implements RuntimeModuleProvider
{
    /**
     * @var LoginAttemptStore|null
     */
    private $store;

    /**
     * @var callable|null Occurrence clock override for tests.
     */
    private $clock;

    /**
     * @var ClientAddress|null
     */
    private $client_address;

    /**
     * @var LockoutStore|null
     */
    private $lockout_store;

    /**
     * @var AuthenticationProtectionConfiguration|null
     */
    private $protection;

    /**
     * @param callable|null $clock (): \DateTimeImmutable.
     */
    public function __construct(
        ?LoginAttemptStore $store = null,
        ?callable $clock = null,
        ?ClientAddress $client_address = null,
        ?LockoutStore $lockout_store = null,
        ?AuthenticationProtectionConfiguration $protection = null
    ) {
        $this->store          = $store;
        $this->clock          = $clock;
        $this->client_address = $client_address;
        $this->lockout_store  = $lockout_store;
        $this->protection     = $protection;
    }

    public function register(ModuleRegistry $registry, SecurityRuntime $runtime): void
    {
        $protection = $this->protection;

        if ($protection === null) {
            try {
                $protection = (new WordPressAuthenticationProtectionConfiguration())->load();
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: protection settings unreadable; using safe defaults.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); safe-defaults fallback stays visible in production.
                $protection = AuthenticationProtectionConfiguration::defaults();
            }
        }

        $registry->register(
            new AuthenticationModule(
                $runtime->dispatcher(),
                $this->store ?? new WordPressTransientLoginAttemptStore($protection->observation_window_seconds()),
                $this->clock,
                $this->client_address ?? new ClientAddress(null, $protection->trusted_proxies()),
                $this->lockout_store ?? new WordPressTransientLockoutStore(
                    null,
                    null,
                    $protection->escalation_quiet_period_seconds()
                ),
                $protection
            )
        );
    }
}
