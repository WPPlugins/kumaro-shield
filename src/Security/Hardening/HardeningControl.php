<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

use Kumaro\Shield\Support\Identifier;

/**
 * Typed hardening-control definition (M4.1 detection foundation).
 *
 * Immutable value object describing one security hardening control
 * Kumaro Shield knows about: a stable identifier, a short title, a
 * plain-language description, a taxonomy category, and an
 * importance. It carries intent only — no inspection, no WordPress
 * access, no mutation.
 *
 * Control identifiers obey the shared project-identifier rules and
 * are never class names. Titles and descriptions are bounded so
 * assessments stay presentation-sized.
 */
final class HardeningControl
{
    public const MAX_TITLE_LENGTH       = 120;
    public const MAX_DESCRIPTION_LENGTH = 500;

    /**
     * @var string
     */
    private $id;

    /**
     * @var string
     */
    private $title;

    /**
     * @var string
     */
    private $description;

    /**
     * @var string One of the HardeningCategory values.
     */
    private $category;

    /**
     * @var string One of the HardeningSeverity values.
     */
    private $severity;

    private function __construct(
        string $id,
        string $title,
        string $description,
        string $category,
        string $severity
    ) {
        $this->id          = $id;
        $this->title       = $title;
        $this->description = $description;
        $this->category    = $category;
        $this->severity    = $severity;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(
        string $id,
        string $title,
        string $description,
        string $category,
        string $severity
    ): self {
        Identifier::assert_valid($id, 'hardening control identifier');

        if ($title === '' || strlen($title) > self::MAX_TITLE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening control title for "%s". Use 1-%d characters.',
                    $id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_TITLE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($description === '' || strlen($description) > self::MAX_DESCRIPTION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening control description for "%s". Use 1-%d characters.',
                    $id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_DESCRIPTION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if (!HardeningCategory::is_valid($category)) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening control category "%s" for "%s".',
                    $category, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $id // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if (!HardeningSeverity::is_valid($severity)) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening control severity "%s" for "%s".',
                    $severity, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $id // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($id, $title, $description, $category, $severity);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function title(): string
    {
        return $this->title;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function severity(): string
    {
        return $this->severity;
    }
}
