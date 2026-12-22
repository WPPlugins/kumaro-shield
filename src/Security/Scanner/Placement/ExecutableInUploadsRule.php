<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Placement;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;

/**
 * Executable-style files in uploads (M5.6 initial rule).
 *
 * Normal media uploads never need server-executed PHP, so a
 * PHP-shaped file under the uploads zone is objectively unusual
 * and worth review. The observation says exactly that — it never
 * claims compromise: server config may block execution entirely,
 * and multisite/date-based/custom upload paths change nothing
 * about the zone semantics (the rule keys on the trusted
 * `ZoneResolver` zone, never on a path substring, so custom
 * upload directories are covered and `uploads-evil` lookalikes
 * are not).
 *
 * Deliberately NOT covered (documented deferrals, not oversights):
 * core-managed extras (M5.4 owns them), component extras (M5.5
 * owns them), root files (core manifest + site config ambiguity),
 * cache (legitimate generated PHP), backups (copies are
 * expected), languages (pack conventions unconfirmed), custom
 * zones (application code is normal there). Plugin, theme,
 * mu-plugin, drop-in and vendor PHP is normal and never fires.
 *
 * Residual honesty: legacy Apache `mod_mime` configs can execute
 * even non-final extensions (`file.php.jpg`); this rule follows
 * the milestone's final-suffix semantics and does not claim to
 * model every legacy handler quirk.
 */
final class ExecutableInUploadsRule implements PlacementRule
{
    public const RULE_ID = 'executable_file_in_uploads';

    public const REASON_EXECUTABLE_EXTENSION_IN_UPLOADS = 'executable_extension_in_uploads';

    public function id(): string
    {
        return self::RULE_ID;
    }

    public function evaluate(FileInventoryEntry $entry): ?PlacementObservation
    {
        if ($entry->zone() !== ScanZone::UPLOADS) {
            return null;
        }

        if ($entry->type() !== FileInventoryEntry::TYPE_FILE || $entry->is_symlink()) {
            // Only ordinary files: directories surface through
            // their files, and symlinks/unsafe targets keep their
            // M5.2 safety semantics (never followed, never judged
            // by target content this layer cannot see).
            return null;
        }

        $classified = ExecutableExtension::classify($entry->relative());

        if ($classified === null) {
            return null;
        }

        list($severity, $confidence) = self::severity_for($classified['class']);

        $metadata = [
            'extension'       => $classified['extension'],
            'extension_class' => $classified['class'],
            'size'            => $entry->size(),
            'mtime'           => $entry->mtime(),
        ];

        try {
            return PlacementObservation::create(
                $entry->relative(),
                $entry->zone(),
                $entry->type(),
                self::RULE_ID,
                $severity,
                $confidence,
                self::REASON_EXECUTABLE_EXTENSION_IN_UPLOADS,
                'PHP-executable file in uploads',
                'A PHP-executable file was found in the uploads area. '
                . 'This placement is unusual and should be reviewed.',
                $metadata
            );
        } catch (\InvalidArgumentException $exception) {
            // Pathological entry metadata (e.g. overlong relative
            // paths no real walk can produce) fails closed: no
            // observation rather than a malformed one.
            return null;
        }
    }

    /**
     * Severity is impact-if-abused (host mapping dependent);
     * confidence is match certainty (deterministic suffix mechanics).
     *
     * @return array{0:string,1:string} Severity plus confidence.
     */
    private static function severity_for(string $class): array
    {
        if ($class === ExecutableExtension::CLASS_ARCHIVE) {
            // Archive-capable format whose stub runs only when the
            // server maps `.phar` to PHP: unusual placement, but
            // the executable reading needs the mapping caveat.
            return [PlacementObservation::SEVERITY_MEDIUM, PlacementObservation::CONFIDENCE_MEDIUM];
        }

        if ($class === ExecutableExtension::CLASS_LEGACY) {
            // Legacy family mappings persist on older/shared hosts
            // while modern stacks ignore them: certain match,
            // host-dependent impact.
            return [PlacementObservation::SEVERITY_MEDIUM, PlacementObservation::CONFIDENCE_HIGH];
        }

        return [PlacementObservation::SEVERITY_HIGH, PlacementObservation::CONFIDENCE_HIGH];
    }
}
