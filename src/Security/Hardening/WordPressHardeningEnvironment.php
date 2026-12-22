<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * WordPress-backed hardening environment adapter (M4.1 detection foundation).
 *
 * Isolates every procedural WordPress read the hardening engine
 * needs — constant lookups, filter evaluation, the environment
 * type, and core automatic-update state — so domain classes never
 * touch globals or pluggable functions directly. Read-only by
 * construction: this class exposes no writer of any kind.
 *
 * Testability: each seam accepts an optional injected callable, so
 * unit tests simulate defined/undefined constants, filter outcomes,
 * and failures without touching globals. Production passes no
 * callables and performs only bounded local reads.
 *
 * Unavailable machinery fails loudly with typed exceptions that
 * inspectors translate into indeterminate or unsupported
 * assessments — never into a false security claim.
 */
final class WordPressHardeningEnvironment implements HardeningEnvironment
{
    /**
     * @var callable|null Receives a constant name, returns bool.
     */
    private $is_defined_fn;

    /**
     * @var callable|null Receives a constant name, returns its value.
     */
    private $get_constant_fn;

    /**
     * @var callable|null Receives a hook name and default, returns the effective value.
     */
    private $apply_filter_fn;

    /**
     * @var callable|null Receives nothing, returns the environment type string.
     */
    private $environment_type_fn;

    /**
     * @var callable|null Receives an update type ('core'), returns bool.
     */
    private $auto_update_fn;

    /**
     * @param callable|null $is_defined_fn       (string $name): bool.
     * @param callable|null $get_constant_fn     (string $name): mixed.
     * @param callable|null $apply_filter_fn     (string $hook, mixed $default): mixed.
     * @param callable|null $environment_type_fn (): string.
     * @param callable|null $auto_update_fn      (string $type): bool.
     */
    public function __construct(
        ?callable $is_defined_fn = null,
        ?callable $get_constant_fn = null,
        ?callable $apply_filter_fn = null,
        ?callable $environment_type_fn = null,
        ?callable $auto_update_fn = null
    ) {
        $this->is_defined_fn       = $is_defined_fn;
        $this->get_constant_fn     = $get_constant_fn;
        $this->apply_filter_fn     = $apply_filter_fn;
        $this->environment_type_fn = $environment_type_fn;
        $this->auto_update_fn      = $auto_update_fn;
    }

    public function is_constant_defined(string $name): bool
    {
        $is_defined = $this->is_defined_fn;

        if ($is_defined !== null) {
            return (bool) call_user_func($is_defined, $name);
        }

        return defined($name);
    }

    /**
     * @return mixed
     */
    public function constant_value(string $name)
    {
        $get_constant = $this->get_constant_fn;

        if ($get_constant !== null) {
            return call_user_func($get_constant, $name);
        }

        if (!defined($name)) {
            throw new HardeningInspectionException(
                sprintf('Hardening inspection: constant "%s" is not available.', $name) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        try {
            return constant($name);
        } catch (\Throwable $e) {
            throw new HardeningInspectionException(
                sprintf('Hardening inspection: constant "%s" could not be read.', $name) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    public function filtered_value(string $hook, $default)
    {
        $apply_filter = $this->apply_filter_fn;

        if ($apply_filter !== null) {
            return call_user_func($apply_filter, $hook, $default);
        }

        if ($hook === '') {
            throw new HardeningInspectionException(
                'Hardening inspection: filter hook must not be empty.'
            );
        }

        if (!function_exists('apply_filters')) {
            throw new HardeningInspectionException(
                sprintf('Hardening inspection: filter "%s" cannot be evaluated here.', $hook) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        try {
            return apply_filters($hook, $default); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- FP: $hook carries only WordPress core filter names from literal call sites (application-passwords, login errors, xmlrpc, auto-updates); core names cannot carry the plugin prefix.
        } catch (\Throwable $e) {
            throw new HardeningInspectionException(
                sprintf('Hardening inspection: filter "%s" could not be evaluated.', $hook) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }

    public function environment_type(): string
    {
        $environment_type = $this->environment_type_fn;

        if ($environment_type !== null) {
            $injected = call_user_func($environment_type);

            if (!is_string($injected) || $injected === '') {
                throw new HardeningInspectionException(
                    'Hardening inspection: environment type could not be read.'
                );
            }

            return $injected;
        }

        if (function_exists('wp_get_environment_type')) {
            try {
                $type = wp_get_environment_type();
            } catch (\Throwable $e) {
                throw new HardeningInspectionException(
                    'Hardening inspection: environment type could not be read.'
                );
            }

            // Core guarantees a string here; only the empty edge is
            // checked locally. Anything else unexpected fails loudly
            // at the return boundary and still maps to indeterminate.
            if ($type === '') {
                throw new HardeningInspectionException(
                    'Hardening inspection: environment type could not be read.'
                );
            }

            return $type;
        }

        if (defined('WP_ENVIRONMENT_TYPE')) {
            try {
                $constant = constant('WP_ENVIRONMENT_TYPE');
            } catch (\Throwable $e) {
                throw new HardeningInspectionException(
                    'Hardening inspection: environment type could not be read.'
                );
            }

            if (is_string($constant) && $constant !== '') {
                return $constant;
            }

            throw new HardeningInspectionException(
                'Hardening inspection: environment type could not be read.'
            );
        }

        throw new HardeningUnsupportedException(
            'Hardening inspection: the environment type is not available in this WordPress version.'
        );
    }

    public function core_auto_update_enabled(): bool
    {
        $auto_update = $this->auto_update_fn;

        if ($auto_update !== null) {
            return (bool) call_user_func($auto_update, 'core');
        }

        // Explicit decision from documented opt-out primitives (the
        // same signals core consults): any present opt-out disables,
        // otherwise minor-or-major allowance enables. Unreadable
        // machinery stays indeterminate — an absent filter API must
        // not read as enabled.
        if ($this->is_constant_defined('AUTOMATIC_UPDATER_DISABLED')
            && (bool) $this->constant_value('AUTOMATIC_UPDATER_DISABLED')
        ) {
            return false;
        }

        if ($this->is_constant_defined('WP_AUTO_UPDATE_CORE')) {
            $flag = $this->constant_value('WP_AUTO_UPDATE_CORE');

            if ($flag === false) {
                return false;
            }
        }

        if ((bool) $this->filtered_value('automatic_updater_disabled', false)) {
            return false;
        }

        $minor = $this->filtered_value('allow_minor_auto_core_updates', true);
        $major = $this->filtered_value('allow_major_auto_core_updates', false);

        return (bool) $minor || (bool) $major;
    }
}
