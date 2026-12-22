<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Builtin v1 signature set (M5.7 foundation, M5.7A semantics).
 *
 * Five fixed-byte families, each combining an execution
 * primitive with request-controlled input in one literal —
 * never a bare function name (bare `eval(`, `base64_decode(`,
 * `exec(` occur throughout legitimate code and are
 * refusal-tested by the false-positive corpus instead).
 * Every pattern is a PREFIX of the associated construct
 * (ending at the superglobal bracket), so quote style and
 * trailing whitespace need no alternates; two spacing tiers
 * (tight plus space-after-call-name) cover minified kits and
 * hand-spaced variants, with wider spacing and mixed case
 * documented as gaps rather than pretended away.
 *
 * Confidence is MEDIUM throughout (M5.7A): a context-blind
 * fixed-byte match proves a byte occurrence with a documented
 * association — comments, strings, docs, and pattern data
 * match identically — so none may claim high-strength
 * behavioral evidence. Severity stays HIGH: the associated
 * behavior would be serious if executable. Titles name byte
 * patterns, never findings.
 *
 * Self-reference hygiene: runtime patterns are assembled from
 * bounded fragments (`'eval(' . '$_POST['`) so this definition
 * file contains no complete signature as a contiguous literal
 * and cannot trigger its own engine. The fragments are
 * readability splits, not secrecy — runtime bytes are pinned
 * byte-identical to the intended patterns by test. No path
 * exemption exists anywhere: Kumaro Shield files scan like any
 * others, and stay silent because the bytes are absent, not
 * because the scanner looks away.
 *
 * Per-signature rationale (associated behavior, why legitimate
 * code should not match, known limits) lives in each
 * description. Deferred families (not evidence gaps, just
 * unbuilt): shell_exec/exec/passthru/backtick-with-superglobal
 * variants, wider-spacing tiers, mixed-case tiers,
 * preg_replace /e (removed in PHP 7+, dead pattern).
 */
final class BuiltinSignatureRegistry
{
    public const SIGNATURE_SET_VERSION = 'm5.7-v1';

    /**
     * @var string[] All v1 script extensions (uniform scope: a
     *   webshell-associated pattern in `.inc` is equally reviewable).
     */
    private static $script_extensions = [
        '.php', '.phtml', '.php3', '.php4', '.php5', '.php7', '.php8', '.inc',
    ];

    public static function signature_set_version(): string
    {
        return self::SIGNATURE_SET_VERSION;
    }

    public static function create(): SignatureRegistry
    {
        return SignatureRegistry::create([
            SignatureDefinition::create(
                'php_eval_superglobal_v1',
                1,
                'eval with request input byte pattern',
                'Byte pattern associated with direct execution of request-supplied input via eval(). Legitimate code essentially never places a request superglobal immediately inside an eval call, which is why this pattern is worth review; bare eval uses and bare superglobal reads do not match it. Limitation: the fixed-byte matcher cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or pattern data, so every observation from this signature is byte-occurrence evidence and requires review.',
                SignatureCategory::REMOTE_CODE_EXECUTION_PATTERN,
                SignatureDefinition::SEVERITY_HIGH,
                SignatureDefinition::CONFIDENCE_MEDIUM,
                SignatureProvenance::KUMARO_BUILTIN,
                SignatureDefinition::MATCH_FIXED_BYTES,
                [
                    'eval(' . '$_POST[', 'eval(' . '$_GET[',
                    'eval(' . '$_REQUEST[', 'eval(' . '$_COOKIE[',
                    'eval (' . '$_POST[', 'eval (' . '$_GET[',
                    'eval (' . '$_REQUEST[', 'eval (' . '$_COOKIE[',
                ],
                self::$script_extensions
            ),
            SignatureDefinition::create(
                'php_assert_superglobal_v1',
                1,
                'assert with request input byte pattern',
                'Byte pattern associated with request-supplied input passed to assert(), which executes string arguments on legacy runtimes. Same adjacency discipline as the eval family: bare assert uses and bare superglobal reads do not match. Limitation: the fixed-byte matcher cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or pattern data, so every observation from this signature is byte-occurrence evidence and requires review.',
                SignatureCategory::REMOTE_CODE_EXECUTION_PATTERN,
                SignatureDefinition::SEVERITY_HIGH,
                SignatureDefinition::CONFIDENCE_MEDIUM,
                SignatureProvenance::KUMARO_BUILTIN,
                SignatureDefinition::MATCH_FIXED_BYTES,
                [
                    'assert(' . '$_POST[', 'assert(' . '$_GET[',
                    'assert(' . '$_REQUEST[', 'assert(' . '$_COOKIE[',
                    'assert (' . '$_POST[', 'assert (' . '$_GET[',
                    'assert (' . '$_REQUEST[', 'assert (' . '$_COOKIE[',
                ],
                self::$script_extensions
            ),
            SignatureDefinition::create(
                'php_eval_base64_superglobal_v1',
                1,
                'eval with encoded request input byte pattern',
                'Byte pattern associated with layered decode-and-execute loading of request input. Legitimate nested decode-and-eval of request input is vanishingly rare, which is what makes this pattern worth review despite base64_decode appearing innocently elsewhere. Limitation: the fixed-byte matcher cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or pattern data, so every observation from this signature is byte-occurrence evidence and requires review.',
                SignatureCategory::OBFUSCATED_LOADER_PATTERN,
                SignatureDefinition::SEVERITY_HIGH,
                SignatureDefinition::CONFIDENCE_MEDIUM,
                SignatureProvenance::KUMARO_BUILTIN,
                SignatureDefinition::MATCH_FIXED_BYTES,
                [
                    'eval(base64_decode(' . '$_POST[', 'eval(base64_decode(' . '$_GET[',
                    'eval(base64_decode(' . '$_REQUEST[', 'eval(base64_decode(' . '$_COOKIE[',
                    'eval(base64_decode (' . '$_POST[', 'eval(base64_decode (' . '$_GET[',
                    'eval(base64_decode (' . '$_REQUEST[', 'eval(base64_decode (' . '$_COOKIE[',
                ],
                self::$script_extensions
            ),
            SignatureDefinition::create(
                'php_call_user_func_superglobal_v1',
                1,
                'request-controlled dispatch byte pattern',
                'Byte pattern associated with a request superglobal passed as the dispatch target of call_user_func(). A few legacy routers dispatch this way without malice; the bytes prove indirection, not intent, which is why review matters most here. Limitation: the fixed-byte matcher cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or pattern data, so every observation from this signature is byte-occurrence evidence and requires review.',
                SignatureCategory::SUSPICIOUS_DYNAMIC_EXECUTION,
                SignatureDefinition::SEVERITY_HIGH,
                SignatureDefinition::CONFIDENCE_MEDIUM,
                SignatureProvenance::KUMARO_BUILTIN,
                SignatureDefinition::MATCH_FIXED_BYTES,
                [
                    'call_user_func(' . '$_POST[', 'call_user_func(' . '$_GET[',
                    'call_user_func(' . '$_REQUEST[', 'call_user_func(' . '$_COOKIE[',
                    'call_user_func (' . '$_POST[', 'call_user_func (' . '$_GET[',
                    'call_user_func (' . '$_REQUEST[', 'call_user_func (' . '$_COOKIE[',
                ],
                self::$script_extensions
            ),
            SignatureDefinition::create(
                'php_system_superglobal_v1',
                1,
                'system with request input byte pattern',
                'Byte pattern associated with request-supplied input passed directly to system() for OS command execution — the shape of a canonical webshell body, which is what associates (not equates) this pattern with the webshell category. Legitimate code essentially never passes raw request input to system(). Limitation: the fixed-byte matcher cannot distinguish executable code from the same bytes inside comments, string literals, documentation, or pattern data, so every observation from this signature is byte-occurrence evidence and requires review.',
                SignatureCategory::WEBSHELL_PATTERN,
                SignatureDefinition::SEVERITY_HIGH,
                SignatureDefinition::CONFIDENCE_MEDIUM,
                SignatureProvenance::KUMARO_BUILTIN,
                SignatureDefinition::MATCH_FIXED_BYTES,
                [
                    'system(' . '$_POST[', 'system(' . '$_GET[',
                    'system(' . '$_REQUEST[', 'system(' . '$_COOKIE[',
                    'system (' . '$_POST[', 'system (' . '$_GET[',
                    'system (' . '$_REQUEST[', 'system (' . '$_COOKIE[',
                ],
                self::$script_extensions
            ),
        ]);
    }
}
