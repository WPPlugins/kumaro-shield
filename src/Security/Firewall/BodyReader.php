<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded request-body reader port (M6.2, §29/§52).
 *
 * Body access hides behind this port so the domain never touches
 * the raw request body stream directly and never performs repeated
 * reads. Implementations cap bytes read; over-cap input is
 * truncated with the truncation visible to the caller through
 * the returned length versus the source length.
 */
interface BodyReader
{
    /**
     * Read up to the implementation's bound. Safe to call once;
     * repeated calls must not re-read an exhausted stream.
     */
    public function read(): string;

    /**
     * Whether the source exceeded the bound (input was truncated).
     */
    public function truncated(): bool;
}
