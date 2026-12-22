<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

/**
 * Checksum source port (M5.4 foundation).
 *
 * Domain code fetches through this contract — never WordPress HTTP
 * directly — so orchestration stays testable and transport choices
 * stay behind one narrow seam. Returns a bounded typed result, never
 * raw JSON deeper into the scanner.
 */
interface CoreChecksumProvider
{
    public function fetch(WordPressCoreIdentity $identity): CoreChecksumResult;
}
