<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\HardeningCatalog;

/**
 * Generic login failure messages hardening adapter (M4.15
 * third automatic control).
 *
 * The single production implementation of the narrow
 * per-control mutation boundary for the login_error_disclosure
 * control, and the only production code allowed to touch that
 * control's state. It replaces specific failed-login messages
 * with one fixed generic message through two WordPress-owned
 * mechanisms and nothing else:
 *
 * - a dedicated site option holding the generic-message flag,
 *   which persists the intent across requests (current site
 *   only);
 * - the login-branch wp_login_errors filter, which takes
 *   effect in the current request and is re-applied from the
 *   stored flag on later requests.
 *
 * The seam is deliberately the WP_Error-object filter of the
 * login branch — never the shared rendered login_errors
 * filter. LocalWP validation proved the rendered filter is
 * shared by the password-reset, registration, and checkemail
 * forms: a blanket replacement there would wrongly rewrite
 * password-reset errors. The object filter fires only where
 * the login branch prepares its errors, so password-reset,
 * registration, XML-RPC, REST, and custom login systems are
 * provably outside this control.
 *
 * Deliberately narrow scope: this is a disclosure-reduction
 * presentation control, not an authentication decision
 * control. It never authenticates, never reads usernames or
 * passwords, never inspects login attempts or users, never
 * touches M3 abuse-protection state, and only ever rewrites
 * the message text of explicit credential-failure codes while
 * preserving their codes — so abuse-protection observation
 * and every code-based decision downstream keep working. It
 * detaches only the exact callback it installed.
 *
 * Multisite is a hard block: wp-login.php behavior is
 * effectively network/global while subsite policy ownership
 * would be ambiguous, so apply, rollback, capture, and
 * stored-state enforcement all refuse on multisite before any
 * option or filter change.
 *
 * The option name, hook name, callback, message, failure
 * codes, and priority are fixed literals: callers cannot
 * choose a target, an option name, a path, a value, a
 * message, a code list, or a callback. There is no file
 * writing, no configuration-file editing, no SQL, no shell,
 * no network, and no executable content anywhere in this
 * file.
 *
 * Failure discipline: apply() activates the runtime filter
 * before persisting, so any persistence trouble is compensated
 * by detaching the just-added filter before throwing. A throw
 * from apply() therefore always means no durable change was
 * made, which is exactly what the executor's failed path
 * records. Rollback restores the captured option value exactly
 * and reconciles the current-request filter with it.
 */
final class LoginErrorDisclosureHardeningAdapter implements HardeningMutationAdapter
{
    /**
     * The single control this adapter may mutate.
     */
    public const CONTROL_ID = HardeningCatalog::CONTROL_LOGIN_ERROR_DISCLOSURE;

    /**
     * Dedicated site option holding the generic-message flag.
     * Never read from or written to under any other name.
     */
    public const OPTION_NAME = 'kumaro_shield_generic_login_errors';

    /**
     * Stored flag value meaning generic messages are enabled.
     */
    public const DISABLED_VALUE = '1';

    /**
     * WordPress filter governing the login branch failure
     * errors, and the fixed callback plus priority replacing
     * credential-failure messages with the generic text.
     */
    public const FILTER_HOOK     = 'wp_login_errors';
    public const FILTER_PRIORITY = 100;

    /**
     * Fixed runtime callback method replacing credential
     * failure messages with the generic text.
     */
    public const FILTER_CALLBACK_METHOD = 'generic_login_errors';

    /**
     * Credential-failure error codes whose message text is
     * replaced. Explicit and closed: empty-submission codes,
     * cookie codes, informational messages, abuse-protection
     * denials, and every foreign code pass through untouched.
     * Codes are preserved — only message text changes — so
     * abuse-protection observation and code-based decisions
     * keep working.
     *
     * @var string[]
     */
    public const FAILURE_CODES = [
        'invalid_username',
        'incorrect_password',
        'invalid_email',
        'authentication_failed',
    ];

    /**
     * The generic message text set on replaced credential
     * failures. Fixed English by design: effective verification
     * compares output deterministically, which translated
     * variants would defeat. Contains no username and no
     * user-specific data of any kind. Stored without the
     * paragraph wrapper core adds at render time.
     */
    public const GENERIC_MESSAGE_TEXT = '<strong>Error:</strong> The username or password you entered is incorrect.';

    /**
     * The fully rendered generic message: exactly what core's
     * login header produces for one generic failure message,
     * and exactly what effective inspection compares against.
     */
    public const GENERIC_MESSAGE = '<p><strong>Error:</strong> The username or password you entered is incorrect.</p>';

    /**
     * Before-state keys. Exactly these two short scalar pairs
     * are captured, and exactly these two are durable-safe.
     */
    public const KEY_OPTION_EXISTS = 'option_existed';
    public const KEY_OPTION_VALUE  = 'option_value';

    /**
     * Sentinel stored when the option was absent.
     */
    public const VALUE_ABSENT = 'none';

    /**
     * @var callable Receives the option name, returns the stored value or null when absent.
     */
    private $option_reader;

    /**
     * @var callable Receives the option name and value, returns bool success.
     */
    private $option_writer;

    /**
     * @var callable Receives the option name, returns bool success.
     */
    private $option_deleter;

    /**
     * @var callable Receives hook, callback, and priority; registers the filter.
     */
    private $filter_adder;

    /**
     * @var callable Receives hook, callback, and priority; detaches the filter.
     */
    private $filter_remover;

    /**
     * @var callable|null Receives nothing, returns bool multisite state.
     */
    private $is_multisite_fn;

    /**
     * @param callable|null $option_reader  (string $name): mixed.
     * @param callable|null $option_writer  (string $name, mixed $value): bool.
     * @param callable|null $option_deleter (string $name): bool.
     * @param callable|null $filter_adder   (string $hook, mixed $callback, int $priority): void.
     * @param callable|null $filter_remover (string $hook, mixed $callback, int $priority): void.
     * @param callable|null $is_multisite_fn (): bool.
     */
    public function __construct(
        ?callable $option_reader = null,
        ?callable $option_writer = null,
        ?callable $option_deleter = null,
        ?callable $filter_adder = null,
        ?callable $filter_remover = null,
        ?callable $is_multisite_fn = null
    ) {
        $this->option_reader  = $option_reader !== null ? $option_reader : [self::class, 'read_option'];
        $this->option_writer  = $option_writer !== null ? $option_writer : [self::class, 'write_option'];
        $this->option_deleter = $option_deleter !== null ? $option_deleter : [self::class, 'delete_stored_option'];
        $this->filter_adder   = $filter_adder !== null ? $filter_adder : [self::class, 'add_generic_filter'];
        $this->filter_remover = $filter_remover !== null ? $filter_remover : [self::class, 'remove_generic_filter'];
        $this->is_multisite_fn = $is_multisite_fn;
    }

    public function control_id(): string
    {
        return self::CONTROL_ID;
    }

    /**
     * Fixed runtime callback replacing credential-failure
     * message text with the generic text. A named method
     * (rather than a string callback) keeps registration and
     * detachment provably paired. Only listed failure codes
     * with non-informational severity are rewritten, and their
     * codes are preserved — only message text changes.
     * Anything else (non-error input, foreign codes,
     * informational messages, unreadable state) passes through
     * untouched: an uninterpretable value never invents a
     * generic claim.
     *
     * @param mixed $errors Untrusted login-branch error value; rewritten narrowly or passed through.
     *
     * @return mixed The same error value with listed messages replaced, or the input unchanged.
     */
    public static function generic_login_errors($errors = null)
    {
        if (!$errors instanceof \WP_Error) {
            return $errors;
        }

        try {
            // Core guarantees the code list shape; any runtime
            // deviation throws out to the passthrough below
            // instead of inventing output.
            foreach ($errors->get_error_codes() as $code) {
                if (!is_string($code) || !in_array($code, self::FAILURE_CODES, true)) {
                    continue;
                }

                if ($errors->get_error_data($code) === 'message') {
                    continue;
                }

                $errors->remove($code);
                $errors->add($code, self::GENERIC_MESSAGE_TEXT);
            }
        } catch (\Throwable $e) {
            return $errors;
        }

        return $errors;
    }

    /**
     * @return callable The fixed filter callback pair.
     */
    public static function generic_callback(): callable
    {
        return [self::class, self::FILTER_CALLBACK_METHOD];
    }

    /**
     * The single explicit definition of an enabled stored
     * policy: a scalar normalizing to exactly the generic
     * flag. WordPress persists scalars string-at-rest, so
     * integer 1 and boolean true read back as '1' and count;
     * every other representation — including absent, empty,
     * foreign, and non-scalar values — counts as not enabled.
     * No loose truthiness is ever consulted: an ambiguous
     * persisted policy never invents administrator consent.
     *
     * @param mixed $value Raw stored option value.
     */
    public static function is_policy_enabled($value): bool
    {
        return is_scalar($value) && (string) $value === self::DISABLED_VALUE;
    }

    public function capture_before_state(): HardeningBeforeState
    {
        $this->refuse_multisite('Generic login message previous state must not be captured on multisite.');

        try {
            $stored = call_user_func($this->option_reader, self::OPTION_NAME);
        } catch (\Throwable $e) {
            throw new HardeningExecutionException(
                'Generic login message previous state could not be read safely.'
            );
        }

        if ($stored === null) {
            return HardeningBeforeState::create(
                self::CONTROL_ID,
                [self::KEY_OPTION_EXISTS => '0', self::KEY_OPTION_VALUE => self::VALUE_ABSENT]
            );
        }

        return HardeningBeforeState::create(
            self::CONTROL_ID,
            [self::KEY_OPTION_EXISTS => '1', self::KEY_OPTION_VALUE => self::encode($stored)]
        );
    }

    public function apply(): void
    {
        $this->refuse_multisite('Generic login messages must not be changed on multisite.');

        try {
            $current = call_user_func($this->option_reader, self::OPTION_NAME);
        } catch (\Throwable $e) {
            throw new HardeningExecutionException(
                'Generic login message state could not be read before applying.'
            );
        }

        // Only an exact stored flag skips persistence; anything
        // else (including an absent or foreign value, which
        // capture already approved or refused) goes through the
        // write-then-confirm path below.
        try {
            call_user_func($this->filter_adder, self::FILTER_HOOK, self::generic_callback(), self::FILTER_PRIORITY);
        } catch (\Throwable $e) {
            throw new HardeningExecutionException(
                'Generic login messages could not be enabled in this request.'
            );
        }

        if (self::is_policy_enabled($current)) {
            return;
        }

        try {
            $written = call_user_func($this->option_writer, self::OPTION_NAME, self::DISABLED_VALUE);
            $stored  = $written === true ? call_user_func($this->option_reader, self::OPTION_NAME) : null;
        } catch (\Throwable $e) {
            $stored = null;
        }

        // Capture already proved the previous value restorable;
        // only an exact stored flag counts as persisted here.
        $confirmed = is_scalar($stored) ? (string) $stored : '';

        if ($confirmed !== self::DISABLED_VALUE) {
            $this->compensate_filter();

            throw new HardeningExecutionException(
                'Generic login message flag could not be stored safely.'
            );
        }
    }

    public function rollback(HardeningBeforeState $before): void
    {
        $this->refuse_multisite('Generic login message previous state must not be restored on multisite.');

        if ($before->control_id() !== self::CONTROL_ID) {
            throw new HardeningExecutionException(
                'Generic login message rollback received state for another control.'
            );
        }

        $existed = $before->get(self::KEY_OPTION_EXISTS);
        $encoded = $before->get(self::KEY_OPTION_VALUE);

        if (($existed !== '0' && $existed !== '1') || $encoded === null) {
            throw new HardeningExecutionException(
                'Generic login message rollback received incomplete captured state.'
            );
        }

        $restored_enabled = false;

        try {
            if ($existed === '1') {
                $value = self::decode($encoded);

                if (!is_scalar($value)) {
                    throw new HardeningExecutionException(
                        'Generic login message captured state has no exact scalar meaning.'
                    );
                }

                // RC13: a false writer return is not conclusive.
                // MySQL reports already-equal no-op writes as
                // false with the correct state in place, so
                // persisted state is verified independently
                // before restoration is declared failed.
                $current = call_user_func($this->option_reader, self::OPTION_NAME);

                if (!self::restoration_matches($current, $value)) {
                    $written = false;

                    try {
                        $written = call_user_func($this->option_writer, self::OPTION_NAME, $value);
                    } catch (\Throwable $e) {
                        $written = false;
                    }

                    if ($written !== true) {
                        $check = call_user_func($this->option_reader, self::OPTION_NAME);

                        if (!self::restoration_matches($check, $value)) {
                            throw new HardeningExecutionException(
                                'Generic login message previous state could not be restored.'
                            );
                        }
                    }
                }

                $check = call_user_func($this->option_reader, self::OPTION_NAME);

                // WordPress persists options string-at-rest, so
                // confirmation compares string forms: the exact
                // flag survives the round trip either way.
                $confirmed = is_scalar($check) ? (string) $check : null;

                if ($confirmed === null || $confirmed !== (string) $value) {
                    throw new HardeningExecutionException(
                        'Generic login message previous state could not be confirmed.'
                    );
                }

                $restored_enabled = self::is_policy_enabled($value);
            } else {
                call_user_func($this->option_deleter, self::OPTION_NAME);

                $check = call_user_func($this->option_reader, self::OPTION_NAME);

                if ($check !== null) {
                    throw new HardeningExecutionException(
                        'Generic login message previous state could not be confirmed.'
                    );
                }
            }

            call_user_func($this->filter_remover, self::FILTER_HOOK, self::generic_callback(), self::FILTER_PRIORITY);

            if ($restored_enabled) {
                call_user_func($this->filter_adder, self::FILTER_HOOK, self::generic_callback(), self::FILTER_PRIORITY);
            }
        } catch (HardeningExecutionException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new HardeningExecutionException(
                'Generic login message previous state could not be restored safely.'
            );
        }
    }

    /**
     * Re-apply the stored generic flag after boot, so the
     * hardened state persists across requests. Reads one
     * dedicated option and, only when it holds the generic
     * flag on a single site, registers the fixed filter exactly
     * once (an already-registered callback is left untouched,
     * matching WordPress core, which likewise ignores exact
     * duplicate registrations). Never throws: unreadable state
     * — or multisite — simply leaves the behavior untouched.
     *
     * @param callable|null $option_reader (string $name): mixed.
     * @param callable|null $filter_adder  (string $hook, mixed $callback, int $priority): void.
     * @param callable|null $filter_checker (string $hook, mixed $callback, int $priority): bool.
     * @param callable|null $is_multisite_fn (): bool.
     */
    public static function ensure_stored_generic(
        ?callable $option_reader = null,
        ?callable $filter_adder = null,
        ?callable $filter_checker = null,
        ?callable $is_multisite_fn = null
    ): bool {
        try {
            if (self::is_multisite($is_multisite_fn)) {
                return false;
            }

            $reader  = $option_reader !== null ? $option_reader : [self::class, 'read_option'];
            $adder   = $filter_adder !== null ? $filter_adder : [self::class, 'add_generic_filter'];
            $checker = $filter_checker !== null ? $filter_checker : [self::class, 'is_generic_filter_registered'];

            $stored = call_user_func($reader, self::OPTION_NAME);

            if (!self::is_policy_enabled($stored)) {
                return false;
            }

            if (call_user_func($checker, self::FILTER_HOOK, self::generic_callback(), self::FILTER_PRIORITY) === true) {
                return true;
            }

            call_user_func($adder, self::FILTER_HOOK, self::generic_callback(), self::FILTER_PRIORITY);

            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * @throws HardeningExecutionException When running on multisite.
     */
    private function refuse_multisite(string $message): void
    {
        if (self::is_multisite($this->is_multisite_fn)) {
            throw new HardeningExecutionException($message); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: fixed-literal refusal text (private method, literal args only); reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }

    /**
     * Multisite probe with a production default. Never throws:
     * uncertainty reads as single-site here so that unit doubles
     * stay explicit, while production always supplies the real
     * WordPress answer through function_exists-guarded reads.
     *
     * @param callable|null $is_multisite_fn (): bool.
     */
    private static function is_multisite(?callable $is_multisite_fn): bool
    {
        if ($is_multisite_fn !== null) {
            try {
                return (bool) call_user_func($is_multisite_fn);
            } catch (\Throwable $e) {
                return false;
            }
        }

        if (!function_exists('is_multisite')) {
            return false;
        }

        try {
            return (bool) is_multisite();
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Best-effort detachment of the runtime filter after a
     * failed persistence step. Never throws.
     */
    private function compensate_filter(): void
    {
        try {
            call_user_func($this->filter_remover, self::FILTER_HOOK, self::generic_callback(), self::FILTER_PRIORITY);
        } catch (\Throwable $e) {
            // The throw below already reports the failure; a
            // lingering current-request filter is observed by
            // fresh verification instead of hidden.
        }
    }

    /**
     * Encode one stored scalar for the bounded string map.
     * Non-scalars cannot be restored exactly from strings, so
     * capturing them fails closed instead of approximating.
     *
     * @param mixed $value
     *
     * @throws HardeningExecutionException When the value is not an exactly encodable scalar.
     */
    private static function encode($value): string
    {
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        if (is_int($value)) {
            return (string) $value;
        }

        // RC13: floats (including INF, NAN and -0.0) and the
        // strings 'true'/'false' cannot be restored exactly
        // through the legacy text encoding. Capture fails
        // closed here — on the actual original value, before
        // encoding discards its type — so execution is refused
        // before any mutation instead of restoring a different
        // value. Boolean originals above remain encodable and
        // historical journal texts keep their legacy decoding.
        if (is_string($value) && $value !== '' && $value !== 'true' && $value !== 'false') {
            return $value;
        }

        throw new HardeningExecutionException(
            'Generic login message previous state is not a restorable scalar.'
        );
    }

    /**
     * @throws HardeningExecutionException When the encoding has no exact scalar meaning.
     *
     * @return mixed
     */
    private static function decode(string $encoded)
    {
        if ($encoded === 'true') {
            return true;
        }

        if ($encoded === 'false') {
            return false;
        }

        if ($encoded === '') {
            throw new HardeningExecutionException(
                'Generic login message captured state has no exact scalar meaning.'
            );
        }

        // RC12: only canonical integer representations (no
        // leading zeros, platform-representable) decode to int.
        // Every other captured text restores exactly as the
        // string it was captured from: oversized digit strings
        // saturating through (int) and leading-zero or
        // float-shaped strings changing form are both avoided.
        $negative = $encoded[0] === '-';
        $digits   = $negative ? substr($encoded, 1) : $encoded;

        if ($digits !== '' && ctype_digit($digits)
            && ($digits === '0' ? !$negative : $digits[0] !== '0')
            && self::int_representable($digits, $negative)
        ) {
            return (int) $encoded;
        }

        return $encoded;
    }

    /**
     * Whether persisted state already satisfies the restoration
     * contract for one decoded value: existence must match (an
     * absent option never matches) and the value must agree in
     * type family and string form. Booleans match only booleans;
     * integers match integers or their exact digit strings;
     * strings match identical strings only.
     *
     * @param mixed $current Currently stored option value.
     * @param mixed $value   Decoded restoration target.
     */
    private static function restoration_matches($current, $value): bool
    {
        if (is_bool($value)) {
            return is_bool($current) && $current === $value;
        }

        if (is_int($value)) {
            return (is_int($current) || is_string($current))
                && (string) $current === (string) $value;
        }

        return is_string($current) && $current === $value;
    }

    /**
     * Platform-derived representability of an unsigned digit
     * string: shorter than the bound always fits; equal length
     * fits only when lexicographically not above the bound.
     */
    private static function int_representable(string $digits, bool $negative): bool
    {
        $bound = $negative ? substr((string) PHP_INT_MIN, 1) : (string) PHP_INT_MAX;

        if (strlen($digits) !== strlen($bound)) {
            return strlen($digits) < strlen($bound);
        }

        return strcmp($digits, $bound) <= 0;
    }

    /**
     * Default option reader against the current site. Returns
     * null when WordPress is unavailable or the flag is absent.
     *
     * @param string $name
     *
     * @return mixed
     */
    private static function read_option($name)
    {
        if (!function_exists('get_option')) {
            return null;
        }

        return get_option($name, null);
    }

    /**
     * Default option writer for the current site only.
     *
     * @param mixed $value Already validated by the caller.
     */
    private static function write_option(string $name, $value): bool
    {
        if (!function_exists('update_option')) {
            return false;
        }

        return update_option($name, $value) !== false;
    }

    /**
     * Default option remover for the current site only.
     */
    private static function delete_stored_option(string $name): bool
    {
        if (!function_exists('delete_option')) {
            return false;
        }

        delete_option($name);

        return true;
    }

    /**
     * Whether the exact generic callback is already
     * registered. Never throws: uncertainty reads as absent so
     * registration stays deterministic.
     *
     * @param mixed $callback Already validated by the caller.
     */
    private static function is_generic_filter_registered(string $hook, $callback, int $priority): bool
    {
        if (!function_exists('has_filter') || !is_callable($callback)) {
            return false;
        }

        try {
            return has_filter($hook, $callback, $priority) !== false;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Default runtime filter registration.
     *
     * @param mixed $callback Already validated by the caller.
     */
    private static function add_generic_filter(string $hook, $callback, int $priority): void
    {
        if (!function_exists('add_filter') || !is_callable($callback)) {
            return;
        }

        add_filter($hook, $callback, $priority);
    }

    /**
     * Default runtime filter detachment.
     *
     * @param mixed $callback Already validated by the caller.
     */
    private static function remove_generic_filter(string $hook, $callback, int $priority): void
    {
        if (!function_exists('remove_filter') || !is_callable($callback)) {
            return;
        }

        remove_filter($hook, $callback, $priority);
    }
}
