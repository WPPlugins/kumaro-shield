<?php

declare(strict_types=1);

namespace Kumaro\Shield\Compatibility;

use Kumaro\Shield\Environment\Environment;

/**
 * Required-PHP-extension compatibility requirement (M1.3 foundation).
 *
 * The extension name is supplied explicitly by trusted code at
 * construction time. Presence is a normal diagnostic outcome.
 */
final class RequiredPhpExtension implements CompatibilityRequirement
{
    /**
     * @var string
     */
    private $extension;

    public function __construct(string $extension)
    {
        $this->extension = $extension;
    }

    public function id(): string
    {
        return 'required_php_extension_' . MinimumPhpVersion::slug($this->extension);
    }

    public function check(Environment $environment): CompatibilityResult
    {
        if ($environment->has_php_extension($this->extension)) {
            return CompatibilityResult::pass(
                $this->id(),
                'satisfied',
                sprintf("PHP extension '%s' is available.", $this->extension)
            );
        }

        return CompatibilityResult::fail(
            $this->id(),
            'extension_missing',
            sprintf("PHP extension '%s' is missing.", $this->extension)
        );
    }

    public function extension(): string
    {
        return $this->extension;
    }
}
