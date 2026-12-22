<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Deterministic finding fingerprint (M5.9 foundation).
 *
 * The fingerprint is the evidence identity: SHA-256 over a
 * canonical length-prefixed encoding of the stable fingerprint
 * inputs (source type, path scope, detector rule identity and
 * revision, observation subtype, component identity where
 * relevant). It drives deduplication across scans and runs.
 *
 * Deliberately EXCLUDED (never identity): timestamps, occurrence
 * counts, run/scan IDs, absolute paths, byte offsets and window
 * positions, observed digests, and raw message wording. A minor
 * file edit shifting a match offset, or a re-scan at a new time,
 * yields the same fingerprint while the evidence is materially
 * the same; a detector revision change yields a new fingerprint
 * so old acknowledgements never silently cover new detector
 * semantics.
 *
 * Canonical encoding (unambiguous, never bare concatenation):
 * `KF1` + NUL + part count + per part `length ":" bytes ";"`
 * where length is the decimal byte length. Length-prefixing keeps
 * the encoding injective even when values contain digits,
 * colons, semicolons, or NUL bytes.
 */
final class FindingFingerprint
{
    public const ALGORITHM = 'sha256';

    public const FINGERPRINT_LENGTH = 64;

    private const ENCODING_PREFIX = 'KF1';

    /**
     * Compute the fingerprint for an ordered list of identity
     * parts. Part order is significant and fixed per source type
     * by the adapters — callers must not reorder.
     *
     * @param array<array-key,mixed> $parts Ordered string identity parts.
     * @throws \InvalidArgumentException On empty or non-string parts.
     */
    public static function from_parts(array $parts): string
    {
        $clean = [];

        foreach (array_values($parts) as $part) {
            if (!is_string($part) || $part === '' || strpos($part, "\0") !== false) {
                throw new \InvalidArgumentException('Fingerprint parts must be non-empty NUL-free strings.');
            }

            $clean[] = $part;
        }

        if ($clean === []) {
            throw new \InvalidArgumentException('Fingerprint requires at least one identity part.');
        }

        return hash(self::ALGORITHM, self::encode($clean));
    }

    /**
     * @param string[] $parts
     */
    public static function encode(array $parts): string
    {
        $out = self::ENCODING_PREFIX . "\0" . count($parts) . ';';

        foreach ($parts as $part) {
            $out .= strlen($part) . ':' . $part . ';';
        }

        return $out;
    }

    /**
     * @throws \InvalidArgumentException On malformed fingerprints.
     */
    public static function assert_valid(string $fingerprint): void
    {
        if (strlen($fingerprint) !== self::FINGERPRINT_LENGTH) {
            throw new \InvalidArgumentException('Finding fingerprint must be 64 characters.');
        }

        $length = strlen($fingerprint);

        for ($i = 0; $i < $length; $i++) {
            $byte = ord($fingerprint[$i]);
            $hex  = ($byte >= 48 && $byte <= 57)
                || ($byte >= 97 && $byte <= 102);

            if (!$hex) {
                throw new \InvalidArgumentException('Finding fingerprint must be lowercase hex.');
            }
        }
    }

    private function __construct()
    {
    }
}
