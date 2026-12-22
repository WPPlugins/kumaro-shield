<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable bounded request representation (M6.2).
 *
 * One instance describes one inbound request for inspection. It
 * carries shapes, names, counts, and flags — never raw bodies,
 * parameter values, cookie values, credential headers, or upload
 * paths. All members are immutable value objects; the only
 * mutation-shaped operation is with_route_class(), which returns
 * a new instance so later WordPress routing can enrich the base
 * classification without lying before routing exists.
 *
 * describe() exposes a debug-safe metadata map: every nested
 * value is a scalar or a list of scalars drawn from the same
 * secret-free members, so secret query/body/cookie/header values
 * cannot appear in serialized diagnostics.
 */
final class RequestContext
{
    /**
     * @var RequestId
     */
    private $request_id;

    /**
     * @var RequestMethod
     */
    private $method;

    /**
     * @var RequestScheme
     */
    private $scheme;

    /**
     * @var RequestHost
     */
    private $host;

    /**
     * @var RequestPath
     */
    private $path;

    /**
     * @var QueryStructure
     */
    private $query;

    /**
     * @var FormData
     */
    private $form;

    /**
     * @var JsonInput|null
     */
    private $json;

    /**
     * @var ContentType
     */
    private $content_type;

    /**
     * @var ContentLength
     */
    private $content_length;

    /**
     * @var string Canonical client IP or 'unknown'.
     */
    private $remote_identity;

    /**
     * @var string
     */
    private $route_class;

    /**
     * @var WordpressContext
     */
    private $wordpress;

    /**
     * @var int
     */
    private $timestamp;

    /**
     * @var InspectionBudget
     */
    private $budget;

    /**
     * @var InspectionCompleteness
     */
    private $completeness;

    /**
     * @var HeaderView
     */
    private $headers;

    /**
     * @var CookieView
     */
    private $cookies;

    /**
     * @var array<int,FileMetadata>
     */
    private $files;

    /**
     * @param array<int,FileMetadata> $files
     */
    public function __construct(
        RequestId $request_id,
        RequestMethod $method,
        RequestScheme $scheme,
        RequestHost $host,
        RequestPath $path,
        QueryStructure $query,
        FormData $form,
        ?JsonInput $json,
        ContentType $content_type,
        ContentLength $content_length,
        string $remote_identity,
        string $route_class,
        WordpressContext $wordpress,
        int $timestamp,
        InspectionBudget $budget,
        InspectionCompleteness $completeness,
        HeaderView $headers,
        CookieView $cookies,
        array $files
    ) {
        $this->request_id     = $request_id;
        $this->method         = $method;
        $this->scheme         = $scheme;
        $this->host           = $host;
        $this->path           = $path;
        $this->query          = $query;
        $this->form           = $form;
        $this->json           = $json;
        $this->content_type   = $content_type;
        $this->content_length = $content_length;
        $this->remote_identity = $remote_identity;
        $this->route_class    = RouteClass::coerce($route_class);
        $this->wordpress      = $wordpress;
        $this->timestamp      = $timestamp < 0 ? 0 : $timestamp;
        $this->budget         = $budget;
        $this->completeness   = $completeness;
        $this->headers        = $headers;
        $this->cookies        = $cookies;
        $this->files          = array_values($files);
    }

    /**
     * WordPress route enrichment: same request, refined class.
     * WEBHOOK is only accepted here with explicit trusted route
     * metadata (see with_webhook_class()); this path coerces
     * unknown input to OTHER and never infers WEBHOOK.
     */
    public function with_route_class(string $route_class): self
    {
        $coerced = RouteClass::coerce($route_class);

        if ($coerced === RouteClass::WEBHOOK) {
            $coerced = RouteClass::OTHER;
        }

        return $this->with_class($coerced);
    }

    /**
     * Explicit webhook promotion, available only to callers holding
     * trusted route-registration metadata (a future integration
     * port). URL substrings never qualify — the caller asserts the
     * registration, and the assertion is recorded, not the URL.
     */
    public function with_webhook_class(bool $route_registered): self
    {
        if (!$route_registered) {
            return $this->with_class(RouteClass::OTHER);
        }

        return $this->with_class(RouteClass::WEBHOOK);
    }

    private function with_class(string $route_class): self
    {
        return new self(
            $this->request_id,
            $this->method,
            $this->scheme,
            $this->host,
            $this->path,
            $this->query,
            $this->form,
            $this->json,
            $this->content_type,
            $this->content_length,
            $this->remote_identity,
            $route_class,
            $this->wordpress,
            $this->timestamp,
            $this->budget,
            $this->completeness,
            $this->headers,
            $this->cookies,
            $this->files
        );
    }

    public function request_id(): RequestId
    {
        return $this->request_id;
    }

    public function method(): RequestMethod
    {
        return $this->method;
    }

    public function scheme(): RequestScheme
    {
        return $this->scheme;
    }

    public function host(): RequestHost
    {
        return $this->host;
    }

    public function path(): RequestPath
    {
        return $this->path;
    }

    public function query(): QueryStructure
    {
        return $this->query;
    }

    public function form(): FormData
    {
        return $this->form;
    }

    public function json(): ?JsonInput
    {
        return $this->json;
    }

    public function content_type(): ContentType
    {
        return $this->content_type;
    }

    public function content_length(): ContentLength
    {
        return $this->content_length;
    }

    public function remote_identity(): string
    {
        return $this->remote_identity;
    }

    public function route_class(): string
    {
        return $this->route_class;
    }

    public function wordpress(): WordpressContext
    {
        return $this->wordpress;
    }

    public function timestamp(): int
    {
        return $this->timestamp;
    }

    public function budget(): InspectionBudget
    {
        return $this->budget;
    }

    public function completeness(): InspectionCompleteness
    {
        return $this->completeness;
    }

    public function headers(): HeaderView
    {
        return $this->headers;
    }

    public function cookies(): CookieView
    {
        return $this->cookies;
    }

    /**
     * @return array<int,FileMetadata>
     */
    public function files(): array
    {
        return $this->files;
    }

    /**
     * Debug-safe metadata serialization. Contains identifiers,
     * shapes, names, counts, and flags only — secret-free by
     * construction because no member it reads retains secrets.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        $file_views = [];

        foreach ($this->files as $file) {
            $file_views[] = [
                'field'     => $file->field(),
                'filename'  => $file->filename(),
                'extension' => $file->extension(),
                'mime'      => $file->mime(),
                'size'      => $file->size(),
                'error'     => $file->error(),
                'valid'     => $file->valid_shape(),
            ];
        }

        return [
            'request_id'           => $this->request_id->value(),
            'method'               => $this->method->value(),
            'method_known'         => $this->method->is_known(),
            'method_valid'         => $this->method->is_valid(),
            'scheme'               => $this->scheme->value(),
            'host'                 => $this->host->normalized(),
            'host_valid'           => $this->host->is_valid(),
            'host_present'         => $this->host->raw_present(),
            'path'                 => $this->path->normalized(),
            'path_second_pass'     => $this->path->second_pass(),
            'path_valid'           => $this->path->is_valid(),
            'path_encoded'         => $this->path->had_encoded(),
            'path_invalid_encoding' => $this->path->has_invalid_encoding(),
            'path_null'            => $this->path->has_null_byte(),
            'path_controls'        => $this->path->has_control_chars(),
            'path_truncated'       => $this->path->was_truncated(),
            'query_present'        => $this->query->present(),
            'query_length'         => $this->query->raw_length(),
            'query_params'         => $this->query->parameter_count(),
            'query_keys'           => $this->query->keys(),
            'query_duplicates'     => $this->query->has_duplicates(),
            'query_duplicate_count' => $this->query->duplicate_count(),
            'query_duplicate_keys' => $this->query->duplicate_keys(),
            'form_params'          => $this->form->parameter_count(),
            'form_keys'            => $this->form->keys(),
            'form_nested'          => $this->form->has_nested(),
            'json_status'          => $this->json === null ? 'skipped' : $this->json->status(),
            'json_type'            => $this->json === null ? 'none' : $this->json->json_type(),
            'json_keys'            => $this->json === null ? 0 : $this->json->key_count(),
            'content_type'         => $this->content_type->media_type(),
            'content_length'       => $this->content_length->value(),
            'content_length_status' => $this->content_length->status(),
            'remote_identity'      => $this->remote_identity,
            'route_class'          => $this->route_class,
            'authenticated'        => $this->wordpress->is_authenticated(),
            'role_class'           => $this->wordpress->role_class(),
            'site_id'              => $this->wordpress->site_id(),
            'timestamp'            => $this->timestamp,
            'complete'             => $this->completeness->is_complete(),
            'incomplete_reasons'   => $this->completeness->reasons(),
            'headers'              => $this->headers->values(),
            'auth_present'         => $this->headers->authorization_present(),
            'cookies'              => $this->cookies->count(),
            'cookie_names'         => $this->cookies->names(),
            'files'                => $file_views,
        ];
    }
}
