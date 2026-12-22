<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded RequestContext assembler (M6.2, §50).
 *
 * The single entry point that turns explicit, already-snapshotted
 * input arrays into an immutable RequestContext. It receives data
 * through ports (plain arrays + value objects) for testability;
 * it never reads superglobals, streams, options, or the network.
 *
 * Client identity is consumed, never derived: the caller passes
 * the M3.3 resolver output (ClientAddress::resolve()) and the
 * factory only coerces it to canonical-IP-or-unknown. No forwarded
 * header parsing or trust logic exists anywhere in this namespace.
 *
 * No hooks, no blocking, no persistence, no events: construction
 * is side-effect free (DB writes = 0, HTTP = 0, filesystem
 * writes = 0, events = 0, blocking = 0).
 */
final class RequestContextFactory
{
    private function __construct()
    {
    }

    /**
     * Assemble a context from explicit inputs.
     *
     * Recognized $env keys (all optional; absent input becomes a
     * bounded invalid/absent state, never a fatal):
     * - server: array<string,mixed> server snapshot (REQUEST_METHOD,
     *   HTTPS, HTTP_HOST, REQUEST_URI, QUERY_STRING, SCRIPT_NAME,
     *   SERVER_ADDR, CONTENT_TYPE, CONTENT_LENGTH, HTTP_*).
     * - query_string: mixed raw query (falls back to REQUEST_URI).
     * - post/cookies/files: mixed parsed-input shapes.
     * - body: mixed body bytes (already reader-bounded upstream).
     * - body_truncated: bool reader truncation signal.
     * - remote_identity: mixed M3.3-resolved identity.
     * - wordpress: WordpressContext (default anonymous).
     * - request_id: RequestId|string|null (default generated).
     * - timestamp: mixed unix time (default now).
     * - budget: InspectionBudget (default architecture ceilings).
     *
     * $_GET values are deliberately not an input: query structure
     * comes from the raw query string, and query values never
     * enter even ephemeral context state.
     *
     * @param array<string,mixed> $env
     */
    public static function from_env(array $env): RequestContext
    {
        $budget = isset($env['budget']) && $env['budget'] instanceof InspectionBudget
            ? $env['budget']
            : InspectionBudget::defaults();

        $server = isset($env['server']) && is_array($env['server']) ? $env['server'] : [];

        $completeness = InspectionCompleteness::complete();

        $method = RequestMethod::from_raw(isset($server['REQUEST_METHOD']) ? $server['REQUEST_METHOD'] : null);
        $scheme = RequestScheme::from_https_flag(self::is_https($server));
        $host   = RequestHost::from_raw(isset($server['HTTP_HOST']) ? $server['HTTP_HOST'] : null);

        $path = self::build_path($server);
        $completeness = self::fold_path_completeness($completeness, $path);

        $query_result = QueryParser::parse_with_completeness(self::raw_query($server, $env), $budget);
        $query        = $query_result['structure'];
        $completeness = $completeness->merge($query_result['completeness']);

        $form_result  = FormData::from_array_with_completeness(isset($env['post']) ? $env['post'] : null, $budget);
        $form         = $form_result['form'];
        $completeness = $completeness->merge($form_result['completeness']);

        $content_type   = ContentType::from_raw(isset($server['CONTENT_TYPE']) ? $server['CONTENT_TYPE'] : null);
        $content_length = ContentLength::from_raw(isset($server['CONTENT_LENGTH']) ? $server['CONTENT_LENGTH'] : null);

        $header_result = HeaderView::from_map_with_completeness(self::header_map($server), $budget);
        $headers       = $header_result['view'];
        $completeness  = $completeness->merge($header_result['completeness']);

        $cookie_result = CookieView::from_array_with_completeness(isset($env['cookies']) ? $env['cookies'] : null, $budget);
        $cookies       = $cookie_result['view'];
        $completeness  = $completeness->merge($cookie_result['completeness']);

        $file_result  = self::build_files(isset($env['files']) ? $env['files'] : null, $budget);
        $files        = $file_result['files'];
        $completeness = $completeness->merge($file_result['completeness']);

        $body_info    = self::bound_body(isset($env['body']) ? $env['body'] : null, $env, $budget);
        $body         = $body_info['body'];
        $completeness = $completeness->merge($body_info['completeness']);

        $json = null;

        if ($body !== '' && $content_type->is_json()) {
            $json_result  = JsonInput::from_raw_with_completeness($body, $budget);
            $json         = $json_result['input'];
            $completeness = $completeness->merge($json_result['completeness']);
        }

        $route = RouteClassifier::base_class($path->normalized(), $server, self::coerce_identity(isset($env['remote_identity']) ? $env['remote_identity'] : null));

        $wordpress = isset($env['wordpress']) && $env['wordpress'] instanceof WordpressContext
            ? $env['wordpress']
            : WordpressContext::anonymous(self::coerce_site_id($server));

        return new RequestContext(
            self::coerce_request_id(isset($env['request_id']) ? $env['request_id'] : null),
            $method,
            $scheme,
            $host,
            $path,
            $query,
            $form,
            $json,
            $content_type,
            $content_length,
            self::coerce_identity(isset($env['remote_identity']) ? $env['remote_identity'] : null),
            $route,
            $wordpress,
            self::coerce_timestamp(isset($env['timestamp']) ? $env['timestamp'] : null),
            $budget,
            $completeness,
            $headers,
            $cookies,
            $files
        );
    }

    /**
     * @param array<mixed,mixed> $server
     */
    private static function is_https(array $server): bool
    {
        if (isset($server['HTTPS'])) {
            $flag = $server['HTTPS'];

            if ($flag === true) {
                return true;
            }

            if (is_string($flag)) {
                $lower = strtolower(trim($flag));

                if ($lower === 'on' || $lower === '1') {
                    return true;
                }
            }

            if (is_int($flag) && $flag === 1) {
                return true;
            }
        }

        if (isset($server['SERVER_PORT'])) {
            $port = $server['SERVER_PORT'];

            if ($port === 443 || $port === '443') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<mixed,mixed> $server
     */
    private static function build_path(array $server): RequestPath
    {
        if (!isset($server['REQUEST_URI']) || !is_string($server['REQUEST_URI'])) {
            return RequestPath::invalid();
        }

        $uri  = $server['REQUEST_URI'];
        $mark = strpos($uri, '?');
        $path = $mark === false ? $uri : substr($uri, 0, $mark);

        if ($path === '') {
            return RequestPath::invalid();
        }

        return RequestPath::from_raw($path);
    }

    private static function fold_path_completeness(InspectionCompleteness $completeness, RequestPath $path): InspectionCompleteness
    {
        if (!$path->is_valid()) {
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING);
        }

        if ($path->was_truncated()) {
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_PATH_LIMIT);
        } elseif ($path->has_invalid_encoding()) {
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING);
        }

        return $completeness;
    }

    /**
     * @param array<mixed,mixed> $server
     * @param array<string,mixed> $env
     * @return mixed
     */
    private static function raw_query(array $server, array $env)
    {
        if (array_key_exists('query_string', $env)) {
            return $env['query_string'];
        }

        if (isset($server['QUERY_STRING'])) {
            return $server['QUERY_STRING'];
        }

        if (isset($server['REQUEST_URI']) && is_string($server['REQUEST_URI'])) {
            $mark = strpos($server['REQUEST_URI'], '?');

            if ($mark !== false) {
                return substr($server['REQUEST_URI'], $mark + 1);
            }
        }

        return null;
    }

    /**
     * @param array<mixed,mixed> $server
     * @return array<string,mixed>
     */
    private static function header_map(array $server): array
    {
        $headers = [];

        foreach ($server as $key => $value) {
            if (!is_string($key)) {
                continue;
            }

            if (strpos($key, 'HTTP_') === 0) {
                $name = strtolower(str_replace('_', '-', substr($key, 5)));

                if ($name === '' || $name === 'host' || $name === 'cookie') {
                    // Host lives in RequestHost; raw Cookie values
                    // never enter even the header map (presence is
                    // derived separately without values).
                    continue;
                }

                $headers[$name] = $value;
            }
        }

        if (isset($server['CONTENT_TYPE'])) {
            $headers['content-type'] = $server['CONTENT_TYPE'];
        }

        if (isset($server['CONTENT_LENGTH'])) {
            $headers['content-length'] = $server['CONTENT_LENGTH'];
        }

        return $headers;
    }

    /**
     * @param mixed $files
     * @return array{files:array<int,FileMetadata>,completeness:InspectionCompleteness}
     */
    private static function build_files($files, InspectionBudget $budget): array
    {
        $completeness = InspectionCompleteness::complete();
        $collected    = [];

        if ($files === null || $files === []) {
            return ['files' => [], 'completeness' => $completeness];
        }

        if (!is_array($files)) {
            return [
                'files'        => [],
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING),
            ];
        }

        foreach ($files as $field => $entry) {
            if (count($collected) >= FirewallBounds::MAX_FILES_RECORDED) {
                $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_FILE_LIMIT);
                break;
            }

            if (is_array($entry) && isset($entry['name']) && is_array($entry['name'])) {
                // Multi-file field: one bounded level, deeper shapes ignored.
                $names  = $entry['name'];
                $types  = isset($entry['type']) && is_array($entry['type']) ? $entry['type'] : [];
                $sizes  = isset($entry['size']) && is_array($entry['size']) ? $entry['size'] : [];
                $errors = isset($entry['error']) && is_array($entry['error']) ? $entry['error'] : [];

                foreach (array_keys($names) as $index) {
                    if (count($collected) >= FirewallBounds::MAX_FILES_RECORDED) {
                        $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_FILE_LIMIT);
                        break 2;
                    }

                    $name_value = isset($names[$index]) ? $names[$index] : null;

                    $collected[] = FileMetadata::from_entry($field, [
                        'name'  => is_string($name_value) ? $name_value : null,
                        'type'  => isset($types[$index]) ? $types[$index] : null,
                        'size'  => isset($sizes[$index]) ? $sizes[$index] : null,
                        'error' => isset($errors[$index]) ? $errors[$index] : null,
                    ]);
                }

                continue;
            }

            $collected[] = FileMetadata::from_entry($field, $entry);
        }

        return ['files' => $collected, 'completeness' => $completeness];
    }

    /**
     * @param mixed $body
     * @param array<string,mixed> $env
     * @return array{body:string,completeness:InspectionCompleteness}
     */
    private static function bound_body($body, array $env, InspectionBudget $budget): array
    {
        $completeness = InspectionCompleteness::complete();

        if (!empty($env['body_truncated'])) {
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_BODY_LIMIT);
        }

        if ($body === null || $body === '') {
            return ['body' => '', 'completeness' => $completeness];
        }

        if (!is_string($body)) {
            return [
                'body'         => '',
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING),
            ];
        }

        if (strlen($body) > $budget->max_body_bytes()) {
            $cut = substr($body, 0, $budget->max_body_bytes());

            return [
                'body'         => $cut,
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_BODY_LIMIT),
            ];
        }

        return ['body' => $body, 'completeness' => $completeness];
    }

    /**
     * Consume the M3.3-resolved identity: canonical IP passes,
     * the UNKNOWN sentinel passes, everything else is unknown.
     *
     * @param mixed $identity
     */
    private static function coerce_identity($identity): string
    {
        if (!is_string($identity)) {
            return 'unknown';
        }

        $trimmed = trim($identity);

        if ($trimmed === 'unknown') {
            return 'unknown';
        }

        if (filter_var($trimmed, FILTER_VALIDATE_IP) === false) {
            return 'unknown';
        }

        $packed = @inet_pton($trimmed);

        if (!is_string($packed)) {
            return 'unknown';
        }

        $canonical = @inet_ntop($packed);

        return is_string($canonical) && $canonical !== '' ? $canonical : 'unknown';
    }

    /**
     * @param array<mixed,mixed> $server
     */
    private static function coerce_site_id(array $server): int
    {
        if (isset($server['BLOG_ID']) && is_int($server['BLOG_ID']) && $server['BLOG_ID'] >= 0) {
            return $server['BLOG_ID'];
        }

        return 0;
    }

    /**
     * @param mixed $candidate
     */
    private static function coerce_request_id($candidate): RequestId
    {
        if ($candidate instanceof RequestId) {
            return $candidate;
        }

        if (is_string($candidate)) {
            try {
                return RequestId::from_string($candidate);
            } catch (\InvalidArgumentException $exception) {
                return RequestId::generate();
            }
        }

        return RequestId::generate();
    }

    /**
     * @param mixed $candidate
     */
    private static function coerce_timestamp($candidate): int
    {
        if (is_int($candidate) && $candidate >= 0) {
            return $candidate;
        }

        return time();
    }
}
