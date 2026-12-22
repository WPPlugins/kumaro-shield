<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Signature category vocabulary (M5.7 foundation).
 *
 * Categories describe the suspicious BEHAVIOR a pattern family
 * represents — never a compromise claim. A category is assigned
 * only when the matched bytes actually support it: direct
 * request-input execution is remote-code-execution-shaped,
 * layered encode-then-execute is loader-shaped, and indirect
 * dispatch through request-controlled callables is dynamic-
 * execution-shaped. When in doubt the weaker category wins;
 * sensational labels are a design defect, not marketing.
 */
final class SignatureCategory
{
    public const REMOTE_CODE_EXECUTION_PATTERN = 'remote_code_execution_pattern';
    public const WEBSHELL_PATTERN              = 'webshell_pattern';
    public const OBFUSCATED_LOADER_PATTERN     = 'obfuscated_loader_pattern';
    public const SUSPICIOUS_DYNAMIC_EXECUTION  = 'suspicious_dynamic_execution';

    /**
     * @throws \InvalidArgumentException On unknown categories.
     */
    public static function assert_valid(string $category): void
    {
        if ($category !== self::REMOTE_CODE_EXECUTION_PATTERN
            && $category !== self::WEBSHELL_PATTERN
            && $category !== self::OBFUSCATED_LOADER_PATTERN
            && $category !== self::SUSPICIOUS_DYNAMIC_EXECUTION) {
            throw new \InvalidArgumentException('Invalid signature category.');
        }
    }
}
