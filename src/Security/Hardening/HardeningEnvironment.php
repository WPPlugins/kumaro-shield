<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Read-only WordPress state boundary for hardening inspection
 * (M4.1 detection foundation).
 *
 * The single seam through which inspectors observe local
 * configuration: PHP constants, WordPress filter state, the
 * application environment type, and core automatic-update state.
 * Every method is a bounded local read — no remote requests, no
 * filesystem scans, no database queries, and no mutation of any
 * kind.
 *
 * Failure contract: methods throw HardeningInspectionException when
 * the state cannot be established safely, and
 * HardeningUnsupportedException when the underlying concept does
 * not exist in this environment. Inspectors map those to
 * indeterminate and unsupported assessments respectively.
 */
interface HardeningEnvironment
{
    /**
     * Whether the named PHP constant is currently available.
     */
    public function is_constant_defined(string $name): bool;

    /**
     * Current value of a PHP constant.
     *
     * @return mixed
     *
     * @throws HardeningInspectionException When the constant is unavailable or unreadable.
     */
    public function constant_value(string $name);

    /**
     * Effective value of a WordPress filter hook for an explicit default.
     *
     * @param mixed $default
     * @return mixed
     *
     * @throws HardeningInspectionException When filter evaluation is unavailable.
     */
    public function filtered_value(string $hook, $default);

    /**
     * Application environment type, e.g. production, staging, development, local.
     *
     * @throws HardeningUnsupportedException When the environment-type concept is absent.
     * @throws HardeningInspectionException When the type cannot be read safely.
     */
    public function environment_type(): string;

    /**
     * Whether WordPress core automatic updates are enabled.
     *
     * Enabled means no explicit opt-out is present (neither the
     * global updater kill-switch nor the core opt-out constant nor
     * the updater-disabled filter) and minor or major updates are
     * allowed — not whether updates succeed.
     *
     * @throws HardeningInspectionException When the state cannot be established safely.
     */
    public function core_auto_update_enabled(): bool;
}
