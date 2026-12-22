<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded upload-file metadata view (M6.2).
 *
 * The WAF never parses raw multipart bodies and never reads file
 * contents — that stays with the M5 scanner. Only PHP-provided
 * envelope data is represented: field identifier, display-safe
 * basename (no directories, no controls), lowercase extension,
 * declared MIME, size, and upload error. PHP's temporary absolute
 * path never enters this object, the context, or any evidence:
 * the factory does not read it at all.
 */
final class FileMetadata
{
    /**
     * @var string
     */
    private $field;

    /**
     * @var string
     */
    private $filename;

    /**
     * @var string
     */
    private $extension;

    /**
     * @var string
     */
    private $mime;

    /**
     * @var int
     */
    private $size;

    /**
     * @var int
     */
    private $error;

    /**
     * @var bool
     */
    private $valid_shape;

    private function __construct(
        string $field,
        string $filename,
        string $extension,
        string $mime,
        int $size,
        int $error,
        bool $valid_shape
    ) {
        $this->field       = $field;
        $this->filename    = $filename;
        $this->extension   = $extension;
        $this->mime        = $mime;
        $this->size        = $size;
        $this->error       = $error;
        $this->valid_shape = $valid_shape;
    }

    /**
     * @param mixed $field Untrusted field identifier.
     * @param mixed $entry Untrusted single-file $_FILES-shaped entry.
     */
    public static function from_entry($field, $entry): self
    {
        $safe_field = is_string($field) ? $field : '';

        if (!is_array($entry)) {
            return new self(self::bound_text($safe_field, 64), '', '', '', 0, 4, false);
        }

        $filename = '';
        $mime     = '';
        $size     = 0;
        $error    = 4;
        $valid    = true;

        if (isset($entry['name']) && is_string($entry['name'])) {
            $base = basename(str_replace('\\', '/', $entry['name']));
            $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $base);
            $filename = is_string($clean) ? $clean : '';

            if (strlen($filename) > FirewallBounds::MAX_FILENAME_BYTES) {
                $filename = substr($filename, 0, FirewallBounds::MAX_FILENAME_BYTES);
            }
        } else {
            $valid = false;
        }

        $extension = '';
        $dot = strrpos($filename, '.');

        if ($dot !== false && $dot < strlen($filename) - 1) {
            $extension = strtolower(substr($filename, $dot + 1));
        }

        if (isset($entry['type']) && is_string($entry['type']) && strlen($entry['type']) <= 128
            && preg_match('/[\x00-\x1F\x7F]/', $entry['type']) !== 1) {
            $mime = strtolower($entry['type']);
        }

        if (isset($entry['size'])) {
            if (is_int($entry['size']) && $entry['size'] >= 0) {
                $size = $entry['size'];
            } elseif (is_string($entry['size']) && preg_match('/^[0-9]{1,15}$/', $entry['size']) === 1) {
                $size = (int) $entry['size'];
            } else {
                $valid = false;
            }
        }

        if (isset($entry['error'])) {
            if (is_int($entry['error']) && $entry['error'] >= 0 && $entry['error'] <= 8) {
                $error = $entry['error'];
            } else {
                $valid = false;
            }
        }

        return new self(self::bound_text($safe_field, 64), $filename, $extension, $mime, $size, $error, $valid);
    }

    private static function bound_text(string $text, int $limit): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $text);

        if (!is_string($clean)) {
            return '';
        }

        if (strlen($clean) > $limit) {
            $cut = substr($clean, 0, $limit);

            return $cut;
        }

        return $clean;
    }

    public function field(): string
    {
        return $this->field;
    }

    public function filename(): string
    {
        return $this->filename;
    }

    public function extension(): string
    {
        return $this->extension;
    }

    public function mime(): string
    {
        return $this->mime;
    }

    public function size(): int
    {
        return $this->size;
    }

    public function error(): int
    {
        return $this->error;
    }

    public function valid_shape(): bool
    {
        return $this->valid_shape;
    }
}
