<?php

// Kumaro Shield production autoloader (project-authored, deterministic).
// PSR-4 for the single production namespace Kumaro\Shield\ => src/.
// Generated at release-build time; no Composer runtime is shipped.

declare(strict_types=1);

require __DIR__ . '/composer/autoload_real.php';

return KumoShieldAutoloaderInit::getLoader();
