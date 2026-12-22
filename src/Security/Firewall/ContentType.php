<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded Content-Type view (M6.2).
 *
 * The media type is parsed separately from its parameters: only
 * the lowercased `type/subtype` token and parameter presence are
 * retained, plus a bounded `boundary` token when the sender
 * declares multipart (needed to spot boundary anomalies without
 * sniffing body bytes). The declared type is routing metadata,
 * never truth — parsers verify shapes independently.
 */
final class ContentType
{
    /**
     * @var bool
     */
    private $present;

    /**
     * @var string Lowercased media type, or '' when absent/invalid.
     */
    private $media_type;

    /**
     * @var bool
     */
    private $has_parameters;

    /**
     * @var string|null Bounded multipart boundary token, if declared.
     */
    private $boundary;

    /**
     * @var bool
     */
    private $valid;

    private function __construct(bool $present, string $media_type, bool $has_parameters, ?string $boundary, bool $valid)
    {
        $this->present        = $present;
        $this->media_type     = $media_type;
        $this->has_parameters = $has_parameters;
        $this->boundary       = $boundary;
        $this->valid          = $valid;
    }

    public static function absent(): self
    {
        return new self(false, '', false, null, true);
    }

    /**
     * @param mixed $raw Untrusted Content-Type header value.
     */
    public static function from_raw($raw): self
    {
        if ($raw === null || $raw === '') {
            return self::absent();
        }

        if (!is_string($raw) || strlen($raw) > 1024) {
            return new self(true, '', false, null, false);
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
            return new self(true, '', false, null, false);
        }

        $segments = explode(';', $raw);
        $media    = strtolower(trim($segments[0]));

        if ($media === '' || strlen($media) > FirewallBounds::MAX_MEDIA_TYPE_BYTES) {
            return new self(true, '', count($segments) > 1, null, false);
        }

        if (preg_match('/^[a-z0-9!$&^_.+-]+\\/[a-z0-9!$&^_.+-]+$/', $media) !== 1) {
            return new self(true, '', count($segments) > 1, null, false);
        }

        $boundary = null;

        if ($media === 'multipart/form-data' && count($segments) > 1) {
            foreach ($segments as $segment) {
                $pair = explode('=', trim($segment), 2);

                if (count($pair) === 2 && strtolower(trim($pair[0])) === 'boundary') {
                    $candidate = trim(trim($pair[1]), '"');

                    if ($candidate !== '' && strlen($candidate) <= FirewallBounds::MAX_MEDIA_TYPE_BYTES
                        && preg_match('/^[A-Za-z0-9\'()+_,.\/:?=-]+$/', $candidate) === 1) {
                        $boundary = $candidate;
                    }

                    break;
                }
            }
        }

        return new self(true, $media, count($segments) > 1, $boundary, true);
    }

    public function present(): bool
    {
        return $this->present;
    }

    public function media_type(): string
    {
        return $this->media_type;
    }

    public function has_parameters(): bool
    {
        return $this->has_parameters;
    }

    public function boundary(): ?string
    {
        return $this->boundary;
    }

    public function is_valid(): bool
    {
        return $this->valid;
    }

    public function is_json(): bool
    {
        return $this->media_type === 'application/json';
    }

    public function is_form(): bool
    {
        return $this->media_type === 'application/x-www-form-urlencoded';
    }

    public function is_multipart(): bool
    {
        return $this->media_type === 'multipart/form-data';
    }
}
