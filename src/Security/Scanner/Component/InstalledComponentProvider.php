<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

/**
 * Installed-component inventory port (M5.5 foundation).
 *
 * The scanner never guesses component identity by wandering
 * directories: it asks the trusted WordPress runtime (via the
 * production adapter) what is installed, then treats the answer
 * as metadata to verify — never as trust. Each method returns the
 * components of one kind known to the runtime; unknown, headerless
 * or unparsable installs are simply absent (placement analysis in
 * a later milestone owns stray files, not this port).
 *
 * Implementations perform no verification, no hashing, no HTTP and
 * no persistence: discovery answers "what claims to be installed",
 * and every claim is re-resolved and re-proven before any byte is
 * hashed.
 */
interface InstalledComponentProvider
{
    /**
     * @return DiscoveredComponent[] Regular plugins (directory and single-file).
     */
    public function plugins(): array;

    /**
     * @return DiscoveredComponent[] Installed themes (parents and children).
     */
    public function themes(): array;

    /**
     * @return DiscoveredComponent[] Must-use plugins.
     */
    public function mu_plugins(): array;

    /**
     * @return DiscoveredComponent[] Drop-ins (e.g. object-cache.php).
     */
    public function drop_ins(): array;
}
