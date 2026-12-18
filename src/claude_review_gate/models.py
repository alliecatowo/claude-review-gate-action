"""Data models and security policy constants for claude-review-gate."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TRUSTED_ENGINE_REPOSITORY = "alliecatowo/claude-review-gate-action"
DEFAULT_COMMENT_PUBLISHER_LOGIN = "github-actions[bot]"
DEFAULT_COMMENT_PUBLISHER_APP_SLUG = "github-actions"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{1,127}$")
DISALLOWED_MODEL_ALIASES = frozenset({"auto", "default", "latest", "none", "null"})

ALLOWED_EVENTS = frozenset({"pull_request"})
ALLOWED_PR_ACTIONS = frozenset(
    {"opened", "synchronize", "reopened", "labeled", "ready_for_review"}
)
ALLOWED_MODES = frozenset({"report-only", "enforce"})
ALLOWED_OPT_IN_MODES = frozenset({"label", "always-same-repo"})
ALLOWED_PROVIDERS = frozenset({"none", "mock", "anthropic"})
ENFORCEMENT_CAPABLE_PROVIDERS = frozenset({"anthropic"})

# Only repository maintainers/collaborators may trigger automated reviews.
MAX_TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VALID_VERDICTS = frozenset({VERDICT_PASS, VERDICT_FAIL})

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
BLOCKING_SEVERITIES = frozenset({"critical", "high"})
SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
VALID_CATEGORIES = frozenset(
    {"security", "correctness", "reliability", "maintainability", "policy"}
)
VALID_SIDES = frozenset({"RIGHT", "LEFT"})

VERDICT_SCHEMA_VERSION = "1.0"
COMMENT_PAYLOAD_SCHEMA_VERSION = "1.0"
GITHUB_COMPARE_FILE_CAP = 300


@dataclass(frozen=True)
class GateConfig:
    """Validated runtime configuration for the reviewer gate."""

    mode: str = "report-only"
    opt_in_mode: str = "label"
    opt_in_label: str = "claude-review"
    provider: str = "none"
    model: str = ""
    max_diff_bytes: int = 120_000
    max_files: int = 40
    allowed_associations: tuple[str, ...] = ("OWNER", "MEMBER", "COLLABORATOR")
    allow_draft: bool = False
    # Parse errors for the settings above, collected by the CLI so validate_config can
    # fail closed with INVALID_CONFIG. Internal metadata, not a workflow input.
    config_errors: tuple[str, ...] = field(default=(), metadata={"workflow_input": False})


@dataclass(frozen=True)
class PullRequestContext:
    """Normalized pull request metadata used for trust and SHA checks."""

    event_name: str
    action: str
    repository: str
    pr_number: int
    state: str
    draft: bool
    head_sha: str
    base_sha: str
    head_repo_full_name: str
    head_repo_id: int | None
    head_repo_fork: bool
    base_repo_full_name: str
    base_repo_id: int | None
    is_cross_repository: bool
    author_login: str
    author_association: str
    labels: tuple[str, ...]
    title: str
    body: str
    changed_files: int | None = None
    additions: int | None = None
    deletions: int | None = None


@dataclass(frozen=True)
class DiffFile:
    """Single changed file patch fetched from GitHub compare API with verified line map."""

    filename: str
    status: str
    additions: int
    deletions: int
    changes: int
    patch: str
    previous_filename: str = ""
    changed_new_lines: frozenset[int] = frozenset()
    changed_old_lines: frozenset[int] = frozenset()
    hunk_new_lines: frozenset[int] = frozenset()
    new_line_texts: tuple[tuple[int, str], ...] = ()
    old_line_texts: tuple[tuple[int, str], ...] = ()

    def new_line_map(self) -> dict[int, str]:
        """Return mapping of added new-file line number to line content."""
        return dict(self.new_line_texts)

    def old_line_map(self) -> dict[int, str]:
        """Return mapping of deleted old-file line number to line content."""
        return dict(self.old_line_texts)


@dataclass(frozen=True)
class DiffBundle:
    """Bounded, full-coverage immutable diff bundle between base_sha and head_sha."""

    repository: str
    base_sha: str
    head_sha: str
    files: tuple[DiffFile, ...]
    total_bytes: int
    total_additions: int = 0
    total_deletions: int = 0
    coverage_verified: bool = True


@dataclass(frozen=True)
class PreflightResult:
    """Result of preflight trust, opt-in, and configuration evaluation."""

    eligible: bool
    reason_code: str
    reason_detail: str
    mode: str
    head_sha: str
    base_sha: str
    pr_number: int
    repository: str
    config_valid: bool = True


@dataclass(frozen=True)
class Finding:
    """Single defensive code review finding backed by diff-verified evidence."""

    severity: str
    category: str
    file: str
    line: int
    title: str
    description: str
    recommendation: str
    evidence: str = ""
    side: str = "RIGHT"


@dataclass(frozen=True)
class ReviewVerdict:
    """Strict, head-bound review outcome."""

    verdict: str
    reason_code: str
    reason_detail: str
    reviewed_head_sha: str
    base_sha: str
    repository: str
    pr_number: int
    summary: str
    findings: tuple[Finding, ...]
    provider: str
    model: str
    exact_head_verified: bool
    deduplicated_count: int = 0
    rejected_findings_count: int = 0

    @property
    def blocking_count(self) -> int:
        """Count findings with blocking severity."""
        return sum(1 for f in self.findings if f.severity in BLOCKING_SEVERITIES)


@dataclass(frozen=True)
class GateDecision:
    """Final enforcement decision emitted by the gate job."""

    verdict: str
    reason_code: str
    reason_detail: str
    enforcement_mode: str
    exit_code: int
    gate_passed: bool
    reviewed_head_sha: str
    expected_head_sha: str
    expected_base_sha: str = ""
    reviewed_base_sha: str = ""
    provider: str = ""
    model: str = ""


@dataclass(frozen=True)
class CommentPayload:
    """Sanitized, bounded review summary payload for optional deduped PR comments."""

    schema_version: str
    repository: str
    pr_number: int
    expected_head_sha: str
    reviewed_head_sha: str
    expected_base_sha: str
    reviewed_base_sha: str
    verdict: str
    reason_code: str
    enforcement_mode: str
    gate_passed: bool
    provider: str
    model: str
    blocking_count: int
    total_findings: int
    deduplicated_count: int
    summary: str
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True)
class CommentPublishResult:
    """Outcome of optional deduplicated PR comment publishing."""

    action: str  # created | updated | unchanged | skipped
    reason_code: str
    reason_detail: str
    comment_id: int | None = None
    marker: str = ""
