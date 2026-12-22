<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemPath;
use Kumaro\Shield\Security\Scanner\Filesystem\PathEscapeException;
use Kumaro\Shield\Security\Scanner\Filesystem\PathNormalizer;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FilesystemWalker;

/**
 * Resumable traversal position (M5.3 foundation).
 *
 * A single-chain spine of `{dir, after}` frames, root-first: each
 * frame names a root-relative directory and the greatest child
 * already completed within it (null when none), so the next batch
 * resumes strictly after it via deterministic relisting. The spine
 * additionally carries the scan scope and the seed index for
 * multi-root zone scans.
 *
 * A cursor is position, never authority: resume authority always
 * comes from the ScanRun (scope, seeds, root identity, budgets).
 * Forged cursors fail closed — traversal switches, root escapes,
 * zone escalation, and malformed frames all become CURSOR_INVALID
 * before any filesystem access. Never trust a persisted cursor
 * merely because Kumaro wrote it (database compromise is in the
 * threat model). Relative paths only; no absolutes, no contents,
 * no secrets, no credentials.
 */
final class ScanCursor
{
    /**
     * Maximum serialized cursor footprint in bytes (frames are tiny
     * in practice; the cap only stops tampered persistence).
     */
    public const MAX_SERIALIZED_BYTES = 65536;

    /**
     * @var ScanScope
     */
    private $scope;

    /**
     * @var int
     */
    private $seed_index;

    /**
     * @var array<int,array{dir:string,after:string|null}>
     */
    private $frames;

    /**
     * @param array<int,array{dir:string,after:string|null}> $frames
     */
    private function __construct(ScanScope $scope, int $seed_index, array $frames)
    {
        $this->scope      = $scope;
        $this->seed_index = $seed_index;
        $this->frames     = $frames;
    }

    /**
     * @param array<array-key,mixed> $data
     *
     * @throws ScanRunException On any malformed/tampered content.
     */
    public static function from_array(array $data, ScanRoot $root): self
    {
        if (!array_key_exists('scope', $data) || !is_array($data['scope'])) {
            throw new ScanRunException('Malformed scan cursor: scope.');
        }

        if (!array_key_exists('seed_index', $data) || !is_int($data['seed_index']) || $data['seed_index'] < 0) {
            throw new ScanRunException('Malformed scan cursor: seed index.');
        }

        if (!array_key_exists('frames', $data) || !is_array($data['frames'])) {
            throw new ScanRunException('Malformed scan cursor: frames.');
        }

        return self::create(ScanScope::from_array($data['scope']), $data['seed_index'], $data['frames'], $root);
    }

    /**
     * @param array<array-key,mixed> $frames
     *
     * @throws ScanRunException On any malformed/tampered content.
     */
    public static function create(ScanScope $scope, int $seed_index, array $frames, ScanRoot $root): self
    {
        if ($seed_index < 0) {
            throw new ScanRunException('Malformed scan cursor: seed index.');
        }

        if ($frames === [] || count($frames) > FilesystemWalker::MAX_SPINE_FRAMES) {
            throw new ScanRunException('Malformed scan cursor: frame count.');
        }

        $clean          = [];
        $previous_dir   = null;
        $previous_after = null;
        $bytes          = 0;

        foreach ($frames as $frame) {
            if (!is_array($frame) || !array_key_exists('dir', $frame) || !array_key_exists('after', $frame)) {
                throw new ScanRunException('Malformed scan cursor frame.');
            }

            $dir   = $frame['dir'];
            $after = $frame['after'];

            if (!is_string($dir) || ($after !== null && !is_string($after))) {
                throw new ScanRunException('Malformed scan cursor frame.');
            }

            if ($dir === '') {
                if ($previous_dir !== null) {
                    throw new ScanRunException('Malformed scan cursor: root frame position.');
                }
            } else {
                try {
                    FilesystemPath::from_relative($root, $dir);
                } catch (PathEscapeException $exception) {
                    throw new ScanRunException('Cursor directory escapes the authorized root.');
                } catch (\InvalidArgumentException $exception) {
                    throw new ScanRunException('Malformed scan cursor directory.');
                }

                if (strlen($dir) > 4096) {
                    throw new ScanRunException('Cursor directory too long.');
                }

                if ($previous_dir !== null) {
                    $prefix = $previous_dir === '' ? '' : $previous_dir . '/';

                    if (strpos($dir, $prefix) !== 0) {
                        throw new ScanRunException('Cursor spine is not a chain.');
                    }

                    $rest = substr($dir, strlen($prefix));

                    if ($rest === '' || strpos($rest, '/') !== false) {
                        throw new ScanRunException('Cursor spine must descend one level at a time.');
                    }

                    // Equality is the normal pause shape (spine child
                    // emitted, interior owned by the deeper frame);
                    // only a position strictly beyond the child is
                    // structurally impossible. Forged forward jumps
                    // within the lexical order remain equivalent to
                    // adversarial live deletion — documented as
                    // outside the enforceable boundary (a database
                    // writer owns the state either way); escape,
                    // confusion and size are what fail closed here.
                    if ($previous_after !== null && strcmp($previous_after, $rest) > 0) {
                        throw new ScanRunException('Cursor spine child is not pending.');
                    }
                }
            }

            if ($after !== null && !self::is_valid_after($after, $root)) {
                throw new ScanRunException('Invalid cursor resume position.');
            }

            $bytes += strlen($dir) + ($after === null ? 0 : strlen($after));

            if ($bytes > self::MAX_SERIALIZED_BYTES) {
                throw new ScanRunException('Cursor exceeds the size bound.');
            }

            $clean[]          = ['dir' => $dir, 'after' => $after];
            $previous_dir     = $dir;
            $previous_after   = $after;
        }

        return new self($scope, $seed_index, $clean);
    }

    private static function is_valid_after(string $after, ScanRoot $root): bool
    {
        if ($after === '' || $after === '.' || $after === '..') {
            return false;
        }

        if (strlen($after) > 255 || strpos($after, '/') !== false || strpos($after, "\0") !== false) {
            return false;
        }

        if ($root->flavor() === PathNormalizer::FLAVOR_WINDOWS
            && (strpos($after, '\\') !== false || strpos($after, ':') !== false)) {
            return false;
        }

        return true;
    }

    /**
     * @return array<string,mixed>
     */
    public function to_array(): array
    {
        $frames = [];

        foreach ($this->frames as $frame) {
            $frames[] = ['dir' => $frame['dir'], 'after' => $frame['after']];
        }

        return [
            'scope'      => $this->scope->to_array(),
            'seed_index' => $this->seed_index,
            'frames'     => $frames,
        ];
    }

    public function scope(): ScanScope
    {
        return $this->scope;
    }

    public function seed_index(): int
    {
        return $this->seed_index;
    }

    /**
     * @return array<int,array{dir:string,after:string|null}>
     */
    public function frames(): array
    {
        return $this->frames;
    }
}
