"""Separate, minimal, optional deduplicated PR summary comment publisher.

Strictly isolated from the read-only review client:
- Allowlists ONLY PR read (`GET /pulls/{pr}`) and issue comment endpoints
  (`GET`/`POST` `/issues/{pr}/comments`, `PATCH` `/issues/comments/{id}`).
- Physically cannot call PR approval (`/pulls/{pr}/reviews`), merge (`/pulls/{pr}/merge`),
  or GraphQL auto-merge endpoints.
- Refuses untrusted events, forks, cross-repo PRs, closed PRs, and stale head SHAs.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Callable

from .models import (
    DEFAULT_COMMENT_PUBLISHER_APP_SLUG,
    DEFAULT_COMMENT_PUBLISHER_LOGIN,
    REPO_RE,
    CommentPublishResult,
    GateConfig,
)
from .policy import (
    context_from_github_event,
    context_from_live_pr,
    evaluate_preflight,
    is_valid_sha,
)
from .sanitize import (
    build_comment_marker,
    decode_comment_payload,
    is_valid_comment_marker_leading,
    render_pr_comment_markdown,
)

_ALLOW_GET_PR_RE = re.compile(r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls/[1-9][0-9]*$")
_ALLOW_LIST_COMMENTS_RE = re.compile(
    r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[1-9][0-9]*/comments\?per_page=100&page=(?:[1-9]|1[0-9]|20)$"
)  # page range must stay in sync with MAX_COMMENT_LIST_PAGES
_ALLOW_CREATE_COMMENT_RE = re.compile(
    r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[1-9][0-9]*/comments$"
)
_ALLOW_UPDATE_COMMENT_RE = re.compile(
    r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/comments/[1-9][0-9]*$"
)


_PERMISSION_HINT = (
    " (hint: the publishing job needs `pull-requests: write` permission "
    "(or `issues: write`) and a valid GITHUB_TOKEN)"
)


class GitHubCommentError(RuntimeError):
    """Raised when a comment publisher API call fails or violates endpoint allowlists."""


MAX_COMMENT_LIST_PAGES = 20


class CommentListTruncatedError(GitHubCommentError):
    """Comment listing hit the page cap; ``comments`` holds the partial results."""

    def __init__(self, message: str, comments: list[dict[str, Any]]) -> None:
        super().__init__(message)
        self.comments = comments


class GitHubCommentClient:
    """Minimal HTTPS GitHub REST client restricted strictly to PR comment operations."""

    def __init__(
        self,
        token: str,
        *,
        api_url: str = "https://api.github.com",
        timeout_seconds: float = 15.0,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        cleaned_url = api_url.rstrip("/")
        if not cleaned_url.startswith("https://"):
            raise GitHubCommentError(f"Refusing non-HTTPS GitHub API URL: {api_url!r}")
        self._token = token.strip()
        self._api_url = cleaned_url
        self._timeout_seconds = timeout_seconds
        self._opener = opener or self._default_opener

    @staticmethod
    def _default_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()

    @staticmethod
    def _assert_allowed_endpoint(method: str, path: str) -> None:
        if method == "GET" and (
            _ALLOW_GET_PR_RE.fullmatch(path) or _ALLOW_LIST_COMMENTS_RE.fullmatch(path)
        ):
            return
        if method == "POST" and _ALLOW_CREATE_COMMENT_RE.fullmatch(path):
            return
        if method == "PATCH" and _ALLOW_UPDATE_COMMENT_RE.fullmatch(path):
            return
        raise GitHubCommentError(
            f"Refused disallowed GitHub comment client operation: {method} {path!r}"
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        self._assert_allowed_endpoint(method, path)
        if not self._token:
            raise GitHubCommentError("GITHUB_TOKEN is missing for comment publishing")

        url = f"{self._api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "claude-review-gate/1.0.0",
        }
        data: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            status, body = self._opener(req, self._timeout_seconds)
        except urllib.error.HTTPError as exc:
            hint = _PERMISSION_HINT if exc.code in (401, 403, 404) else ""
            raise GitHubCommentError(
                f"GitHub {method} {path} failed with HTTP {exc.code}{hint}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubCommentError(f"GitHub {method} {path} failed: {exc}") from exc

        if status < 200 or status >= 300:
            raise GitHubCommentError(f"GitHub {method} {path} returned unexpected HTTP {status}")

        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubCommentError(f"GitHub {method} {path} returned invalid JSON") from exc

    @staticmethod
    def _validate_repo(repository: str) -> str:
        repo = repository.strip()
        if not REPO_RE.fullmatch(repo):
            raise GitHubCommentError(f"Invalid repository identifier: {repository!r}")
        return repo

    @staticmethod
    def _validate_positive_int(value: int, label: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise GitHubCommentError(f"Invalid {label}: {value!r}")
        return value

    def get_pull_request(self, repository: str, pr_number: int) -> dict[str, Any]:
        repo = self._validate_repo(repository)
        pr_num = self._validate_positive_int(pr_number, "pull request number")
        parsed = self._request_json("GET", f"/repos/{repo}/pulls/{pr_num}")
        if not isinstance(parsed, dict):
            raise GitHubCommentError("GitHub PR response must be a JSON object")
        return parsed

    def list_issue_comments(
        self,
        repository: str,
        pr_number: int,
        *,
        max_pages: int = MAX_COMMENT_LIST_PAGES,
    ) -> list[dict[str, Any]]:
        """List PR comments; raise CommentListTruncatedError (with partial results) if the cap is hit."""
        repo = self._validate_repo(repository)
        pr_num = self._validate_positive_int(pr_number, "pull request number")
        capped_pages = max(1, min(max_pages, MAX_COMMENT_LIST_PAGES))
        comments: list[dict[str, Any]] = []
        for page in range(1, capped_pages + 1):
            parsed = self._request_json(
                "GET",
                f"/repos/{repo}/issues/{pr_num}/comments?per_page=100&page={page}",
            )
            if not isinstance(parsed, list):
                raise GitHubCommentError("GitHub issue comments response must be a JSON list")
            page_items = [item for item in parsed if isinstance(item, dict)]
            comments.extend(page_items)
            if len(parsed) < 100:
                return comments
        raise CommentListTruncatedError(
            f"PR comment listing reached the {capped_pages}-page cap with more pages possibly remaining",
            comments,
        )

    def create_issue_comment(self, repository: str, pr_number: int, body: str) -> int:
        repo = self._validate_repo(repository)
        pr_num = self._validate_positive_int(pr_number, "pull request number")
        parsed = self._request_json(
            "POST",
            f"/repos/{repo}/issues/{pr_num}/comments",
            payload={"body": body},
        )
        if not isinstance(parsed, dict) or not isinstance(parsed.get("id"), int):
            raise GitHubCommentError("GitHub create comment response missing numeric id")
        return int(parsed["id"])

    def update_issue_comment(self, repository: str, comment_id: int, body: str) -> int:
        repo = self._validate_repo(repository)
        cid = self._validate_positive_int(comment_id, "comment id")
        parsed = self._request_json(
            "PATCH",
            f"/repos/{repo}/issues/comments/{cid}",
            payload={"body": body},
        )
        if not isinstance(parsed, dict) or not isinstance(parsed.get("id"), int):
            raise GitHubCommentError("GitHub update comment response missing numeric id")
        return int(parsed["id"])


def _is_owned_publisher_comment(
    comment: dict[str, Any],
    marker: str,
    *,
    publisher_login: str = DEFAULT_COMMENT_PUBLISHER_LOGIN,
    publisher_app_slug: str = DEFAULT_COMMENT_PUBLISHER_APP_SLUG,
) -> bool:
    """Return True only for an exact standalone leading marker authored by the intended publisher."""
    if not is_valid_comment_marker_leading(comment.get("body"), marker):
        return False

    user = comment.get("user")
    if not isinstance(user, dict):
        return False
    login = str(user.get("login") or "").strip().lower()
    user_type = str(user.get("type") or "").strip().lower()
    if login != publisher_login.strip().lower() or user_type != "bot":
        return False

    app = comment.get("performed_via_github_app")
    if isinstance(app, dict):
        slug = str(app.get("slug") or "").strip().lower()
        if slug and slug != publisher_app_slug.strip().lower():
            return False

    return True


def publish_deduped_comment(
    *,
    publish_enabled: bool,
    comment_payload_b64: str,
    event_name: str,
    repository: str,
    event_payload: dict[str, Any],
    trust_config: GateConfig,
    comment_client: GitHubCommentClient,
) -> CommentPublishResult:
    """Publish or update a single deduplicated sanitized PR summary comment only when safe."""
    if not publish_enabled:
        return CommentPublishResult(
            action="skipped",
            reason_code="COMMENT_DISABLED",
            reason_detail="Optional comment publishing is disabled (publish_comment != true)",
        )

    if not (comment_payload_b64 or "").strip():
        return CommentPublishResult(
            action="skipped",
            reason_code="COMMENT_PAYLOAD_EMPTY",
            reason_detail="No comment payload emitted (PR ineligible or upstream did not produce summary)",
        )

    # Enforce strict trust checks using read-only/none config so provider settings never interfere.
    safe_trust_cfg = GateConfig(
        mode="report-only",
        opt_in_mode=trust_config.opt_in_mode,
        opt_in_label=trust_config.opt_in_label,
        provider="none",
        model="",
        max_diff_bytes=trust_config.max_diff_bytes,
        max_files=trust_config.max_files,
        allowed_associations=trust_config.allowed_associations,
        allow_draft=trust_config.allow_draft,
    )

    event_ctx = context_from_github_event(event_name, repository, event_payload)
    event_preflight = evaluate_preflight(event_ctx, safe_trust_cfg)
    if not event_preflight.eligible:
        return CommentPublishResult(
            action="skipped",
            reason_code=event_preflight.reason_code,
            reason_detail=f"Refusing to publish comment: {event_preflight.reason_detail}",
        )

    try:
        payload = decode_comment_payload(comment_payload_b64, require_final=True)
    except ValueError as exc:
        return CommentPublishResult(
            action="skipped",
            reason_code="INVALID_COMMENT_PAYLOAD",
            reason_detail=f"Refusing to publish malformed or inconsistent comment payload: {exc}",
        )

    if (
        payload.repository.lower() != event_ctx.repository.lower()
        or payload.pr_number != event_ctx.pr_number
        or not is_valid_sha(payload.expected_head_sha)
        or not is_valid_sha(payload.expected_base_sha)
        or payload.expected_head_sha != event_ctx.head_sha
        or payload.expected_base_sha != event_ctx.base_sha
    ):
        return CommentPublishResult(
            action="skipped",
            reason_code="COMMENT_CONTEXT_MISMATCH",
            reason_detail="Comment payload repo/PR/head_sha/base_sha does not match triggering PR event",
        )

    # Verify live PR state before any write so stale or closed/untrusted PRs are never modified.
    try:
        live_pr = comment_client.get_pull_request(event_ctx.repository, event_ctx.pr_number)
    except GitHubCommentError as exc:
        return CommentPublishResult(
            action="skipped",
            reason_code="GITHUB_API_ERROR",
            reason_detail=f"Failed to verify live PR before comment publish: {exc}",
        )

    live_ctx = context_from_live_pr(event_ctx, live_pr)
    live_preflight = evaluate_preflight(live_ctx, safe_trust_cfg)
    if not live_preflight.eligible:
        return CommentPublishResult(
            action="skipped",
            reason_code=live_preflight.reason_code,
            reason_detail=f"Live PR failed safety check before comment publish: {live_preflight.reason_detail}",
        )

    if live_ctx.head_sha != payload.expected_head_sha:
        return CommentPublishResult(
            action="skipped",
            reason_code="STALE_HEAD_SKIPPED",
            reason_detail=(
                f"Live PR head SHA ({live_ctx.head_sha}) superseded payload head SHA "
                f"({payload.expected_head_sha}); skipping stale comment update"
            ),
        )

    if live_ctx.base_sha != payload.expected_base_sha:
        return CommentPublishResult(
            action="skipped",
            reason_code="STALE_BASE_SKIPPED",
            reason_detail=(
                f"Live PR base SHA ({live_ctx.base_sha}) superseded payload base SHA "
                f"({payload.expected_base_sha}); skipping stale comment update"
            ),
        )

    marker = build_comment_marker(payload.repository, payload.pr_number)
    rendered_body = render_pr_comment_markdown(payload)

    try:
        existing_comments = comment_client.list_issue_comments(
            event_ctx.repository,
            event_ctx.pr_number,
        )
    except CommentListTruncatedError as exc:
        existing_comments = exc.comments
        list_truncated = True
        truncated_detail = str(exc)
    except GitHubCommentError as exc:
        return CommentPublishResult(
            action="skipped",
            reason_code="GITHUB_API_ERROR",
            reason_detail=f"Failed to list existing PR comments for deduplication: {exc}",
            marker=marker,
        )
    else:
        list_truncated = False
        truncated_detail = ""

    matching_comment: dict[str, Any] | None = None
    for item in existing_comments:
        if _is_owned_publisher_comment(item, marker):
            matching_comment = item
            break

    if matching_comment is None and list_truncated:
        # Never create when the owned marker might sit beyond the listed pages (fail closed).
        return CommentPublishResult(
            action="skipped",
            reason_code="COMMENT_LIST_TRUNCATED",
            reason_detail=f"Owned marker not found and comment listing was truncated; refusing to create: {truncated_detail}",
            marker=marker,
        )

    if matching_comment is not None:
        raw_id = matching_comment.get("id")
        if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
            return CommentPublishResult(
                action="skipped",
                reason_code="GITHUB_API_ERROR",
                reason_detail="Existing marker comment had invalid numeric id",
                marker=marker,
            )
        existing_body = str(matching_comment.get("body") or "").replace("\r\n", "\n")
        if existing_body.strip() == rendered_body.replace("\r\n", "\n").strip():
            return CommentPublishResult(
                action="unchanged",
                reason_code="COMMENT_UNCHANGED",
                reason_detail=f"Existing summary comment #{raw_id} already up to date for {payload.expected_head_sha}",
                comment_id=raw_id,
                marker=marker,
            )
        try:
            updated_id = comment_client.update_issue_comment(
                event_ctx.repository,
                raw_id,
                rendered_body,
            )
        except GitHubCommentError as exc:
            return CommentPublishResult(
                action="skipped",
                reason_code="GITHUB_API_ERROR",
                reason_detail=f"Failed to update deduplicated PR comment #{raw_id}: {exc}",
                marker=marker,
            )
        return CommentPublishResult(
            action="updated",
            reason_code="COMMENT_UPDATED",
            reason_detail=f"Updated deduplicated summary comment #{updated_id} for {payload.expected_head_sha}",
            comment_id=updated_id,
            marker=marker,
        )

    try:
        created_id = comment_client.create_issue_comment(
            event_ctx.repository,
            event_ctx.pr_number,
            rendered_body,
        )
    except GitHubCommentError as exc:
        return CommentPublishResult(
            action="skipped",
            reason_code="GITHUB_API_ERROR",
            reason_detail=f"Failed to create deduplicated PR comment: {exc}",
            marker=marker,
        )

    return CommentPublishResult(
        action="created",
        reason_code="COMMENT_CREATED",
        reason_detail=f"Created deduplicated summary comment #{created_id} for {payload.expected_head_sha}",
        comment_id=created_id,
        marker=marker,
    )
