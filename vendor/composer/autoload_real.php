<?php

// Kumaro Shield production autoloader implementation (project-authored).
// Registers exactly one PSR-4 prefix. Unknown classes (including the
// Tests\ namespace, which is never mapped) resolve to false.

declare(strict_types=1);

final class KumoShieldAutoloaderInit
{
    /** @var callable|null */
    private static $loader = null;

    public static function getLoader()
    {
        if (self::$loader !== null) {
            return self::$loader;
        }
        $baseDir = \dirname(__DIR__, 2) . '/src/';
        self::$loader = function ($class) use ($baseDir) {
            $prefix = 'Kumaro\\Shield\\';
            if (strncmp($class, $prefix, \strlen($prefix)) !== 0) {
                return;
            }
            $relative = str_replace('\\', '/', substr($class, \strlen($prefix))) . '.php';
            if (strpos($relative, '..') === false) {
                $path = $baseDir . $relative;
                if (is_readable($path)) {
                    require $path;
                }
            }
        };
        spl_autoload_register(self::$loader, true, false);
        return self::$loader;
    }
}
