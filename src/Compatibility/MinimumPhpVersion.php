<?php

declare(strict_types=1);

namespace Kumaro\Shield\Compatibility;

use Kumaro\Shield\Environment\Environment;

/**
 * Minimum-PHP-version compatibility requirement (M1.3 foundation).
 *
 * Genuinely reusable foundation behavior (mirrors the M1.1 activation
 * prerequisite without inheriting it — activation stays conservative
 * and dependency-free; see report). Uses version_compare() semantics.
 */
final class MinimumPhpVersion implements CompatibilityRequirement
{
    /**
     * @var string
     */
    private $minimum;

    public function __construct(string $minimum)
    {
        $this->minimum = $minimum;
    }

    public function id(): string
    {
        return 'minimum_php_version_' . self::slug($this->minimum);
    }

    public function check(Environment $environment): CompatibilityResult
    {
        $current = $environment->php_version();

        if (version_compare($current, $this->minimum, '>=')) {
            return CompatibilityResult::pass(
                $this->id(),
                'satisfied',
                sprintf('PHP %s meets the minimum required version %s.', $current, $this->minimum)
            );
        }

        return CompatibilityResult::fail(
            $this->id(),
            'php_version_too_low',
            sprintf('PHP %s is below the minimum required version %s.', $current, $this->minimum)
        );
    }

    public function minimum(): string
    {
        return $this->minimum;
    }

    /**
     * Deterministic slug for identifier composition.
     */
    public static function slug(string $value): string
    {
        $slug = preg_replace('/[^a-z0-9]+/', '_', strtolower($value));

        return trim((string) $slug, '_');
    }
}
