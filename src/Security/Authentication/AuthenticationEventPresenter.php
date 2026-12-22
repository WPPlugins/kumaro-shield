<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Security\Event\SecurityEvent;

/**
 * Privacy-safe presentation mapping for authentication events (M3.4).
 *
 * Pure mapping from durable SecurityEvent to display rows — no I/O,
 * no policy calculation, no user lookups, no external calls. Each
 * supported type declares an explicit context allowlist; anything
 * else (usernames, passwords, unexpected keys, full XFF chains) is
 * never surfaced. Unknown future types map to null so the view can
 * skip them rather than dump raw JSON. Returned strings are raw
 * values for the caller to escape in output context.
 */
final class AuthenticationEventPresenter
{
    /**
     * @var callable Formats an occurrence instant: (\DateTimeImmutable): string.
     */
    private $time_formatter;

    /**
     * @param callable|null $time_formatter Receives the UTC occurrence
     *     instant. Defaults to a deterministic UTC rendering (with the
     *     WordPress site-local renderer when available).
     */
    public function __construct(?callable $time_formatter = null)
    {
        $this->time_formatter = $time_formatter ?? static function (\DateTimeImmutable $at): string {
            if (function_exists('wp_date')) {
                $formatted = wp_date('Y-m-d H:i:s T', $at->getTimestamp());

                if (is_string($formatted) && $formatted !== '') {
                    return $formatted;
                }
            }

            return $at->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s') . ' UTC';
        };
    }

    /**
     * Map one event to a display row, or null when the type is not a
     * supported authentication type (caller skips it).
     *
     * @return array{title:string,severity:string,occurred_at:string,source_ip:string|null,detail:string|null}|null
     */
    public function present(SecurityEvent $event): ?array
    {
        $type     = $event->type()->value();
        $context  = $event->context();
        $source_ip = self::clean_source_ip(isset($context['source_ip']) ? $context['source_ip'] : null);

        if ($type === AuthenticationEventTypes::LOGIN_FAILED) {
            return [
                'title'       => 'Failed login observed',
                'severity'    => $event->severity()->value(),
                'occurred_at' => $this->format_time($event->occurred_at()),
                'source_ip'   => $source_ip,
                'detail'      => null,
            ];
        }

        if ($type === AuthenticationEventTypes::FAILURE_THRESHOLD) {
            $count  = isset($context['failure_count']) ? $context['failure_count'] : null;
            $detail = is_int($count) && $count > 0
                ? sprintf('%d failures within the observation window', $count)
                : null;

            return [
                'title'       => 'Repeated login failures detected',
                'severity'    => $event->severity()->value(),
                'occurred_at' => $this->format_time($event->occurred_at()),
                'source_ip'   => $source_ip,
                'detail'      => $detail,
            ];
        }

        if ($type === AuthenticationEventTypes::SOURCE_TEMPORARILY_LOCKED) {
            $seconds = isset($context['lockout_seconds']) ? $context['lockout_seconds'] : null;
            $detail  = is_int($seconds) && $seconds > 0
                ? sprintf('Temporary lockout: %s', self::human_duration($seconds))
                : null;

            return [
                'title'       => 'Source temporarily locked',
                'severity'    => $event->severity()->value(),
                'occurred_at' => $this->format_time($event->occurred_at()),
                'source_ip'   => $source_ip,
                'detail'      => $detail,
            ];
        }

        return null;
    }

    /**
     * Short human-readable duration ("5 minutes", "1 hour") for
     * policy summaries and lockout details. Deterministic; whole
     * hours/minutes only when exact, seconds otherwise.
     */
    public static function human_duration(int $seconds): string
    {
        if ($seconds < 0) {
            $seconds = 0;
        }

        if ($seconds >= 3600 && $seconds % 3600 === 0) {
            $hours = (int) ($seconds / 3600);

            return $hours === 1 ? '1 hour' : sprintf('%d hours', $hours);
        }

        if ($seconds >= 60 && $seconds % 60 === 0) {
            $minutes = (int) ($seconds / 60);

            return $minutes === 1 ? '1 minute' : sprintf('%d minutes', $minutes);
        }

        return $seconds === 1 ? '1 second' : sprintf('%d seconds', $seconds);
    }

    /**
     * @param mixed $value
     */
    private static function clean_source_ip($value): ?string
    {
        if (!is_string($value) || $value === '') {
            return null;
        }

        return filter_var($value, FILTER_VALIDATE_IP) === false ? null : $value;
    }

    private function format_time(\DateTimeImmutable $at): string
    {
        $formatted = call_user_func($this->time_formatter, $at);

        return is_string($formatted) && $formatted !== '' ? $formatted : $at->format('Y-m-d H:i:s');
    }
}
