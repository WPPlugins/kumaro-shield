<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded behavioral signal (M7.2).
 *
 * A signal is a fact — never a verdict. By construction it
 * contains no malicious flag, no deny instruction, no rate
 * instruction, no reputation score, and no action field:
 * those concepts do not exist at this layer, so they cannot
 * leak into classifiers or review tooling later.
 *
 * Magnitude is an optional bounded strength hint (0 disables
 * it: presence of the signal is the information). Confidence
 * is a coarse low/medium/high grading of evidence quality,
 * not a probability and not authority.
 */
final class AbuseSignal
{
    public const CONFIDENCE_LOW    = 'low';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_HIGH   = 'high';

    public const MAX_MAGNITUDE = 1000000;

    /**
     * @var string
     */
    private $code;

    /**
     * @var int
     */
    private $timestamp;

    /**
     * @var string
     */
    private $window;

    /**
     * @var int
     */
    private $bucket_id;

    /**
     * @var int
     */
    private $magnitude;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var array<int,string>
     */
    private $reasons;

    /**
     * @param array<int,string> $reasons Closed reason codes (deduped, capped).
     */
    private function __construct(
        string $code,
        int $timestamp,
        string $window,
        int $bucket_id,
        int $magnitude,
        string $confidence,
        array $reasons
    ) {
        $this->code        = $code;
        $this->timestamp   = $timestamp;
        $this->window      = $window;
        $this->bucket_id   = $bucket_id;
        $this->magnitude   = $magnitude;
        $this->confidence  = $confidence;
        $this->reasons     = $reasons;
    }

    /**
     * @param mixed $code
     * @param mixed $timestamp
     * @param mixed $window
     * @param mixed $magnitude
     * @param mixed $confidence
     * @param mixed $reasons
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create($code, $timestamp, $window, $magnitude, $confidence, $reasons): self
    {
        if (!is_string($code) || !AbuseSignalCode::is_valid($code)) {
            throw new \InvalidArgumentException('Abuse signal code is not recognized.');
        }

        if (!is_int($timestamp)) {
            throw new \InvalidArgumentException('Abuse signal timestamp must be an integer.');
        }

        AbuseWindow::assert_sane_timestamp($timestamp);

        if (!is_string($window) || !AbuseWindow::is_valid($window)) {
            throw new \InvalidArgumentException('Abuse signal window is not recognized.');
        }

        if (!is_int($magnitude) || $magnitude < 0 || $magnitude > self::MAX_MAGNITUDE) {
            throw new \InvalidArgumentException('Abuse signal magnitude is out of range.');
        }

        if (!is_string($confidence) || !in_array($confidence, [self::CONFIDENCE_LOW, self::CONFIDENCE_MEDIUM, self::CONFIDENCE_HIGH], true)) {
            throw new \InvalidArgumentException('Abuse signal confidence is not recognized.');
        }

        $deduped = [];

        if (!is_array($reasons)) {
            throw new \InvalidArgumentException('Abuse signal reasons must be an array.');
        }

        foreach ($reasons as $reason) {
            if (!is_string($reason) || !AbuseSignalReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Abuse signal reason is not recognized.');
            }

            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }

            if (count($deduped) > AbuseSignalReason::MAX_REASONS) {
                throw new \InvalidArgumentException('Abuse signal carries too many reasons.');
            }
        }

        return new self(
            $code,
            $timestamp,
            $window,
            AbuseWindow::bucket_id($timestamp, $window),
            $magnitude,
            $confidence,
            $deduped
        );
    }

    public function code(): string
    {
        return $this->code;
    }

    public function timestamp(): int
    {
        return $this->timestamp;
    }

    public function window(): string
    {
        return $this->window;
    }

    public function bucket_id(): int
    {
        return $this->bucket_id;
    }

    public function magnitude(): int
    {
        return $this->magnitude;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    /**
     * @return array<int,string> Defensive copy; callers cannot
     *     mutate the signal through the returned array.
     */
    public function reasons(): array
    {
        $copy = [];

        foreach ($this->reasons as $reason) {
            $copy[] = $reason;
        }

        return $copy;
    }

    /**
     * Bounded safe metadata only: codes, bucket, magnitude,
     * confidence. No payload exists to leak.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'code'       => $this->code,
            'timestamp'  => $this->timestamp,
            'window'     => $this->window,
            'bucket_id'  => $this->bucket_id,
            'magnitude'  => $this->magnitude,
            'confidence' => $this->confidence,
            'reasons'    => $this->reasons(),
        ];
    }
}
