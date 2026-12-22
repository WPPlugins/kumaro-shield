<?php

declare(strict_types=1);

namespace Kumaro\Shield\Compatibility;

use Kumaro\Shield\Environment\Environment;

/**
 * Minimum-WordPress-version compatibility requirement (M1.3 foundation).
 *
 * An undetectable WordPress version ('') is a normal diagnostic
 * failure, never a programmer error. Uses version_compare() semantics.
 */
final class MinimumWordPressVersion implements CompatibilityRequirement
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
        return 'minimum_wordpress_version_' . MinimumPhpVersion::slug($this->minimum);
    }

    public function check(Environment $environment): CompatibilityResult
    {
        $current = $environment->wordpress_version();

        if ($current !== '' && version_compare($current, $this->minimum, '>=')) {
            return CompatibilityResult::pass(
                $this->id(),
                'satisfied',
                sprintf('WordPress %s meets the minimum required version %s.', $current, $this->minimum)
            );
        }

        return CompatibilityResult::fail(
            $this->id(),
            'wordpress_version_too_low',
            sprintf(
                'WordPress %s is below the minimum required version %s.',
                $current === '' ? 'unknown' : $current,
                $this->minimum
            )
        );
    }

    public function minimum(): string
    {
        return $this->minimum;
    }
}
