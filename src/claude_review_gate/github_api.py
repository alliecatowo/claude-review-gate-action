"""Read-only GitHub REST API client using Python stdlib (GET only, full diff coverage)."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Any, Callable

from .diff import parse_and_verify_file_patch
from .models import GITHUB_COMPARE_FILE_CAP, REPO_RE, DiffBundle, DiffFile
from .policy import is_valid_sha


class GitHubAPIError(RuntimeError):
    """Raised when a read-only GitHub API request fails or returns invalid data."""


class GitHubReadOnlyClient:
    """Strictly read-only GitHub REST API v3 client (HTTP GET only)."""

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
            raise GitHubAPIError(f"Refusing non-HTTPS GitHub API URL: {api_url!r}")
        self._token = token.strip()
        self._api_url = cleaned_url
        self._timeout_seconds = timeout_seconds
        self._opener = opener or self._default_opener

    @staticmethod
    def _default_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()

    def _get_json(self, path: str) -> dict[str, Any]:
        if not path.startswith("/"):
            raise GitHubAPIError(f"Invalid API path: {path!r}")
        url = f"{self._api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "claude-review-gate/1.0.0",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            status, body = self._opener(req, self._timeout_seconds)
        except urllib.error.HTTPError as exc:
            raise GitHubAPIError(f"GitHub GET {path} failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            # HTTPException covers interrupted bodies (e.g. IncompleteRead from resp.read()).
            raise GitHubAPIError(f"GitHub GET {path} failed: {type(exc).__name__}: {exc}") from exc

        if status < 200 or status >= 300:
            raise GitHubAPIError(f"GitHub GET {path} returned unexpected HTTP {status}")

        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubAPIError(f"GitHub GET {path} returned invalid JSON") from exc

        if not isinstance(parsed, dict):
            raise GitHubAPIError(f"GitHub GET {path} did not return a JSON object")
        return parsed

    @staticmethod
    def _validate_repo(repository: str) -> str:
        repo = repository.strip()
        if not REPO_RE.fullmatch(repo):
            raise GitHubAPIError(f"Invalid repository identifier: {repository!r}")
        return repo

    def get_pull_request(self, repository: str, pr_number: int) -> dict[str, Any]:
        """Fetch live pull request metadata via read-only GET."""
        repo = self._validate_repo(repository)
        if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
            raise GitHubAPIError(f"Invalid pull request number: {pr_number!r}")
        return self._get_json(f"/repos/{repo}/pulls/{pr_number}")

    def get_compare_diff(
        self,
        repository: str,
        base_sha: str,
        head_sha: str,
        *,
        max_files: int,
        max_diff_bytes: int,
        expected_changed_files: int | None = None,
        expected_additions: int | None = None,
        expected_deletions: int | None = None,
    ) -> tuple[DiffBundle | None, str, str]:
        """Fetch immutable SHA-to-SHA compare diff and fail closed on any truncation/omission."""
        repo = self._validate_repo(repository)
        if not is_valid_sha(base_sha) or not is_valid_sha(head_sha):
            return None, "INVALID_HEAD_SHA", "Base and head must be valid 40-char lowercase hex SHAs"
        if base_sha == head_sha:
            return None, "EMPTY_DIFF", "Base SHA equals head SHA; empty diff fails closed"

        if expected_changed_files is not None:
            if expected_changed_files == 0:
                return None, "EMPTY_DIFF", "Pull request metadata reports zero changed files"
            if expected_changed_files >= GITHUB_COMPARE_FILE_CAP:
                return (
                    None,
                    "DIFF_TRUNCATED",
                    (
                        f"Pull request changed_files ({expected_changed_files}) reaches/exceeds "
                        f"GitHub compare API 300-file truncation limit; failing closed"
                    ),
                )
            if expected_changed_files > max_files:
                return (
                    None,
                    "TOO_MANY_FILES",
                    f"Changed file count ({expected_changed_files}) exceeds max_files ({max_files})",
                )

        payload = self._get_json(f"/repos/{repo}/compare/{base_sha}...{head_sha}")

        if payload.get("truncated") is True:
            return None, "DIFF_TRUNCATED", "GitHub compare response reported truncated=true; failing closed"

        base_commit = payload.get("base_commit")
        if isinstance(base_commit, dict) and isinstance(base_commit.get("sha"), str):
            returned_base = base_commit["sha"].strip()
            if returned_base and returned_base != base_sha:
                return (
                    None,
                    "DIFF_UNAVAILABLE",
                    f"Compare base_commit SHA ({returned_base}) does not match requested base_sha ({base_sha})",
                )

        raw_files = payload.get("files")
        if not isinstance(raw_files, list):
            return None, "DIFF_UNAVAILABLE", "GitHub compare response missing 'files' list"

        if len(raw_files) == 0:
            return None, "EMPTY_DIFF", "Compare diff contains zero changed files"

        if len(raw_files) >= GITHUB_COMPARE_FILE_CAP:
            return (
                None,
                "DIFF_TRUNCATED",
                (
                    f"Compare API returned {len(raw_files)} files (at/above GitHub 300-file cap); "
                    "cannot guarantee full diff coverage"
                ),
            )

        if expected_changed_files is not None and len(raw_files) != expected_changed_files:
            return (
                None,
                "DIFF_TRUNCATED",
                (
                    f"Compare API returned {len(raw_files)} file(s), but PR metadata expects "
                    f"{expected_changed_files}; diff coverage is incomplete"
                ),
            )

        if len(raw_files) > max_files:
            return (
                None,
                "TOO_MANY_FILES",
                f"Changed file count ({len(raw_files)}) exceeds max_files ({max_files})",
            )

        total_bytes = 0
        total_additions = 0
        total_deletions = 0
        seen_filenames: set[str] = set()
        parsed_files: list[DiffFile] = []

        for item in raw_files:
            if not isinstance(item, dict):
                return None, "DIFF_UNAVAILABLE", "Malformed file entry in compare response"

            diff_file, code, detail = parse_and_verify_file_patch(
                filename=str(item.get("filename") or ""),
                status=str(item.get("status") or ""),
                additions=item.get("additions", 0),
                deletions=item.get("deletions", 0),
                changes=item.get("changes", 0),
                patch_raw=item.get("patch"),
                previous_filename=str(item.get("previous_filename") or ""),
            )
            if diff_file is None:
                return None, code, detail

            if diff_file.filename in seen_filenames:
                return (
                    None,
                    "DIFF_UNAVAILABLE",
                    f"Duplicate file entry in compare response: {diff_file.filename!r}",
                )
            seen_filenames.add(diff_file.filename)

            total_bytes += len(diff_file.patch.encode("utf-8"))
            if total_bytes > max_diff_bytes:
                return (
                    None,
                    "DIFF_TOO_LARGE",
                    f"Cumulative diff bytes ({total_bytes}) exceeds max_diff_bytes ({max_diff_bytes})",
                )

            total_additions += diff_file.additions
            total_deletions += diff_file.deletions
            parsed_files.append(diff_file)

        if expected_additions is not None and total_additions != expected_additions:
            return (
                None,
                "DIFF_TRUNCATED",
                (
                    f"Compare additions ({total_additions}) do not match PR metadata "
                    f"({expected_additions}); diff coverage is incomplete"
                ),
            )

        if expected_deletions is not None and total_deletions != expected_deletions:
            return (
                None,
                "DIFF_TRUNCATED",
                (
                    f"Compare deletions ({total_deletions}) do not match PR metadata "
                    f"({expected_deletions}); diff coverage is incomplete"
                ),
            )

        return (
            DiffBundle(
                repository=repo,
                base_sha=base_sha,
                head_sha=head_sha,
                files=tuple(parsed_files),
                total_bytes=total_bytes,
                total_additions=total_additions,
                total_deletions=total_deletions,
                coverage_verified=True,
            ),
            "OK",
            (
                f"Verified full coverage of {len(parsed_files)} file(s), "
                f"+{total_additions}/-{total_deletions} lines, {total_bytes} byte(s)"
            ),
        )
