<?php

declare(strict_types=1);

// Exit unless called by WordPress during a genuine uninstall.
if (! defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// M2.2 uninstall policy: preserve everything, explicitly.
//
// The security-event table and both markers (`kumaro_shield_version`,
// `kumaro_shield_schema_version`) are intentionally retained on
// uninstall, extending the M1.1 caution against destructive removal
// without site-owner consent. Rationale: automatically erasing
// security evidence could destroy forensic data the owner still
// needs, while preserved data stays reversible (a site owner can
// remove the table manually). A formal cleanup policy — possibly
// with an explicit owner choice — belongs to a future milestone;
// no preference screen exists yet. This file must therefore keep
// performing zero writes, zero removals and zero database work.
//
// M2.3 scheduling note: the retention prune hook is already cleared
// at deactivation, which always precedes uninstall in the normal
// lifecycle — so no orphaned schedule work remains. Even on paths
// that skip deactivation, the hook callback no longer exists once
// the plugin files are gone, leaving any stray entry inert.
//
// M5.10 scheduling note: pending scan-continuation events follow
// the same lifecycle (cleared at deactivation, inert afterwards),
// and the scan-run table shares the forensic preservation policy
// above: paused or failed run state is evidence of what was
// observed, and no retention routine removes it automatically.
//
// M7.3 storage note: the abuse behavior-state table shares the
// same preservation policy (bounded counters and expiries only —
// no identities or payloads — retained as observed evidence,
// never removed automatically).
