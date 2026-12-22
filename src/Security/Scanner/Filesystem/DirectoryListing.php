<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Bounded directory listing outcome (M5.2 foundation).
 *
 * Either an ordered name list (lexically sorted by the reader for
 * deterministic traversal) or a terminal status explaining why the
 * directory could not be listed. Lets the walker distinguish a live
 * race (disappeared) from a permission boundary (unreadable) without
 * exceptions for ordinary filesystem churn.
 */
final class DirectoryListing
{
    public const STATUS_OK          = 'ok';
    public const STATUS_UNREADABLE  = 'unreadable';
    public const STATUS_DISAPPEARED = 'disappeared';

    /**
     * @var string[]
     */
    private $names;

    /**
     * @var string STATUS_*.
     */
    private $status;

    /**
     * @param string[] $names
     */
    private function __construct(array $names, string $status)
    {
        $this->names  = $names;
        $this->status = $status;
    }

    /**
     * @param mixed[] $names Unsorted basenames; sorted here so every
     *   reader yields deterministic order without trusting scandir.
     */
    public static function ok(array $names): self
    {
        $clean = [];

        foreach ($names as $name) {
            if (!is_string($name) || $name === '' || $name === '.' || $name === '..') {
                continue;
            }

            $clean[] = $name;
        }

        sort($clean, SORT_STRING);

        return new self($clean, self::STATUS_OK);
    }

    public static function error(string $status): self
    {
        if ($status !== self::STATUS_UNREADABLE && $status !== self::STATUS_DISAPPEARED) {
            throw new \InvalidArgumentException('Invalid directory listing error status.');
        }

        return new self([], $status);
    }

    /**
     * @return string[]
     */
    public function names(): array
    {
        return $this->names;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_ok(): bool
    {
        return $this->status === self::STATUS_OK;
    }
}
