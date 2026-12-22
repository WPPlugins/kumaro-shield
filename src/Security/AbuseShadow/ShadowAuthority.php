<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Immutable candidate-specific hypothetical authority (M7.11).
 *
 * The exact identity a future reviewed authorization would
 * carry: candidate, revision, action, scope, policy
 * version, and model lineage. There is deliberately no
 * wildcard and no generic "M7 enforcement enabled" grant:
 * authority matches a policy tuple exactly or it matches
 * nothing. Every instance here is synthetic/internal —
 * constructed explicitly in tests or future explicitly
 * opted-in harnesses — because no production candidate,
 * registry, or grant exists.
 *
 * A new candidate revision is a new authority: nothing
 * here inherits, renews, or transfers.
 */
final class ShadowAuthority
{
    /**
     * @var string
     */
    private $candidate_id;

    /**
     * @var int
     */
    private $candidate_revision;

    /**
     * @var string
     */
    private $action;

    /**
     * @var string
     */
    private $scope;

    /**
     * @var int
     */
    private $policy_version;

    /**
     * @var array<string,int>
     */
    private $model_versions;

    /**
     * @param string $candidate_id
     * @param int $candidate_revision
     * @param string $action
     * @param string $scope
     * @param int $policy_version
     * @param array<string,int> $model_versions Exact lineage map.
     */
    private function __construct(string $candidate_id, int $candidate_revision, string $action, string $scope, int $policy_version, array $model_versions)
    {
        $this->candidate_id       = $candidate_id;
        $this->candidate_revision = $candidate_revision;
        $this->action             = $action;
        $this->scope              = $scope;
        $this->policy_version     = $policy_version;
        $this->model_versions     = $model_versions;
    }

    /**
     * @param mixed $candidate_id
     * @param mixed $candidate_revision
     * @param mixed $action
     * @param mixed $scope
     * @param mixed $policy_version
     * @param mixed $model_versions
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create($candidate_id, $candidate_revision, $action, $scope, $policy_version, $model_versions): self
    {
        if (!is_string($candidate_id)
            || $candidate_id === ''
            || strlen($candidate_id) > ShadowPolicy::MAX_ID_LENGTH
            || preg_match('/^[A-Za-z0-9:_.-]+$/', $candidate_id) !== 1) {
            throw new \InvalidArgumentException('Shadow authority candidate id is malformed.');
        }

        if (!is_int($candidate_revision) || $candidate_revision < 1) {
            throw new \InvalidArgumentException('Shadow authority candidate revision is out of range.');
        }

        if (!is_string($action) || !ShadowAction::is_valid($action)) {
            throw new \InvalidArgumentException('Shadow authority action is not recognized.');
        }

        if (!is_string($scope)
            || $scope === ''
            || strlen($scope) > ShadowPolicy::MAX_ID_LENGTH
            || preg_match('/^[A-Za-z0-9:_.-]+$/', $scope) !== 1) {
            throw new \InvalidArgumentException('Shadow authority scope is malformed.');
        }

        if (!is_int($policy_version) || $policy_version < 1) {
            throw new \InvalidArgumentException('Shadow authority policy version is out of range.');
        }

        if (!ShadowModelVersions::is_valid_map($model_versions)) {
            throw new \InvalidArgumentException('Shadow authority model versions are malformed.');
        }

        /** @var array<string,int> $lineage Exact lineage, key-validated above. */
        $lineage = [];

        foreach (ShadowModelVersions::keys() as $key) {
            $lineage[$key] = ShadowModelVersions::require_int($model_versions, $key);
        }

        return new self($candidate_id, $candidate_revision, $action, $scope, $policy_version, $lineage);
    }

    /**
     * Exact-match against a policy tuple plus the live
     * decision action. Any drift — candidate, revision,
     * action, scope, policy version, lineage, or a decision
     * asking for a different action than granted — fails.
     * In particular, THROTTLE authority never authorizes a
     * TEMPORARY_DENY decision and one scope never covers
     * another.
     */
    public function matches(ShadowPolicy $policy, ShadowPolicyDecision $decision): bool
    {
        return $this->candidate_id === $policy->candidate_id()
            && $this->candidate_revision === $policy->candidate_revision()
            && $this->action === $policy->action()
            && $this->action === $decision->action()
            && $this->scope === $policy->scope()
            && $this->policy_version === $policy->policy_version()
            && ShadowModelVersions::equals($this->model_versions, $policy->supported_model_versions());
    }

    public function candidate_id(): string
    {
        return $this->candidate_id;
    }

    public function candidate_revision(): int
    {
        return $this->candidate_revision;
    }

    public function action(): string
    {
        return $this->action;
    }

    public function scope(): string
    {
        return $this->scope;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    /**
     * @return array<string,int>
     */
    public function model_versions(): array
    {
        return $this->model_versions;
    }

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'candidate_id'       => $this->candidate_id,
            'candidate_revision' => $this->candidate_revision,
            'action'             => $this->action,
            'scope'              => $this->scope,
            'policy_version'     => $this->policy_version,
            'model_versions'     => $this->model_versions,
        ];
    }
}
