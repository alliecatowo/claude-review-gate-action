"""Offline tests for separate optional deduplicated PR summary comment publishing."""

from __future__ import annotations

import base64
import json
import unittest
import urllib.request
from pathlib import Path

from claude_review_gate.comment import (
    GitHubCommentClient,
    GitHubCommentError,
    publish_deduped_comment,
)
from claude_review_gate.models import CommentPayload, Finding, GateConfig
from claude_review_gate.sanitize import (
    build_comment_marker,
    encode_comment_payload,
    is_valid_comment_marker_leading,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HEAD = "a" * 40
BASE = "b" * 40
NEW_HEAD = "e" * 40
NEW_BASE = "9" * 40


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


class _FakeCommentOpener:
    def __init__(self, live_pr: dict, existing_comments: list[dict] | None = None) -> None:
        self.live_pr = live_pr
        self.existing_comments = list(existing_comments or [])
        self.requests: list[tuple[str, str, dict | None]] = []
        self.next_id = 700

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        method = req.get_method()
        payload = json.loads(req.data.decode("utf-8")) if req.data else None
        self.requests.append((method, req.full_url, payload))

        if method == "GET" and "/pulls/" in req.full_url:
            return 200, json.dumps(self.live_pr).encode("utf-8")
        if method == "GET" and "/issues/" in req.full_url and "/comments" in req.full_url:
            return 200, json.dumps(self.existing_comments).encode("utf-8")
        if method == "POST" and req.full_url.endswith("/comments"):
            cid = self.next_id
            self.next_id += 1
            self.existing_comments.append(
                {
                    "id": cid,
                    "body": payload["body"],
                    "user": {"login": "github-actions[bot]", "type": "Bot"},
                    "performed_via_github_app": {"slug": "github-actions"},
                }
            )
            return 201, json.dumps({"id": cid}).encode("utf-8")
        if method == "PATCH" and "/issues/comments/" in req.full_url:
            cid = int(req.full_url.rsplit("/", 1)[-1])
            for c in self.existing_comments:
                if c["id"] == cid:
                    c["body"] = payload["body"]
            return 200, json.dumps({"id": cid}).encode("utf-8")
        raise AssertionError(f"Unexpected request: {method} {req.full_url}")


def _sample_payload_b64(
    *,
    head_sha: str = HEAD,
    base_sha: str = BASE,
    reviewed_head_sha: str | None = None,
    reviewed_base_sha: str | None = None,
    verdict: str = "PASS",
    reason_code: str | None = None,
    gate_passed: bool | None = None,
    provider: str = "anthropic",
    model: str = "claude-sonnet-4-5-20250929",
    summary: str = "All clear.",
) -> str:
    payload = CommentPayload(
        schema_version="1.0",
        repository="acme/widget",
        pr_number=42,
        expected_head_sha=head_sha,
        reviewed_head_sha=head_sha if reviewed_head_sha is None else reviewed_head_sha,
        expected_base_sha=base_sha,
        reviewed_base_sha=base_sha if reviewed_base_sha is None else reviewed_base_sha,
        verdict=verdict,
        reason_code=(
            reason_code
            if reason_code is not None
            else ("APPROVED" if verdict == "PASS" else "BLOCKING_FINDINGS")
        ),
        enforcement_mode="enforce",
        gate_passed=(verdict == "PASS") if gate_passed is None else gate_passed,
        provider=provider,
        model=model,
        blocking_count=0 if verdict == "PASS" else 1,
        total_findings=0 if verdict == "PASS" else 1,
        deduplicated_count=0,
        summary=summary,
        findings=()
        if verdict == "PASS"
        else (
            Finding(
                severity="high",
                category="security",
                file="src/parser.py",
                line=11,
                side="RIGHT",
                title="Bound check",
                evidence="if val < 0 or val > 1000:",
                description="Desc",
                recommendation="Fix",
            ),
        ),
    )
    return encode_comment_payload(payload)


def _encode_raw_json(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


class TestCommentPublisher(unittest.TestCase):
    def setUp(self) -> None:
        self.event = _load_fixture("pr_same_repo_opted_in.json")
        self.fork_event = _load_fixture("pr_fork_untrusted.json")
        self.trust_cfg = GateConfig(opt_in_mode="label", opt_in_label="claude-review")

    def test_disabled_by_default_makes_zero_api_calls(self) -> None:
        opener = _FakeCommentOpener(self.event["pull_request"])
        client = GitHubCommentClient("ghs_dummy", opener=opener)
        res = publish_deduped_comment(
            publish_enabled=False,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res.action, "skipped")
        self.assertEqual(res.reason_code, "COMMENT_DISABLED")
        self.assertEqual(len(opener.requests), 0)

    def test_refuses_fork_pr_and_pull_request_target(self) -> None:
        opener = _FakeCommentOpener(self.fork_event["pull_request"])
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        res_fork = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.fork_event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res_fork.action, "skipped")
        self.assertEqual(res_fork.reason_code, "UNTRUSTED_FORK_PR")
        self.assertEqual(len(opener.requests), 0)

        res_prt = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request_target",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res_prt.action, "skipped")
        self.assertEqual(res_prt.reason_code, "UNTRUSTED_EVENT")
        self.assertEqual(len(opener.requests), 0)

    def test_stale_live_head_and_same_head_with_changed_base_skip_writes(self) -> None:
        # 1. Head changed on live PR -> STALE_HEAD_SKIPPED
        drifted_head_pr = json.loads(json.dumps(self.event["pull_request"]))
        drifted_head_pr["head"]["sha"] = NEW_HEAD
        opener_head = _FakeCommentOpener(drifted_head_pr)
        res_head = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(head_sha=HEAD, base_sha=BASE),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=GitHubCommentClient("ghs_dummy", opener=opener_head),
        )
        self.assertEqual(res_head.action, "skipped")
        self.assertEqual(res_head.reason_code, "STALE_HEAD_SKIPPED")
        self.assertEqual(len(opener_head.requests), 1)  # Only GET /pulls/42

        # 2. Same head, changed base on live PR -> STALE_BASE_SKIPPED
        drifted_base_pr = json.loads(json.dumps(self.event["pull_request"]))
        drifted_base_pr["base"]["sha"] = NEW_BASE
        opener_base = _FakeCommentOpener(drifted_base_pr)
        res_base = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(head_sha=HEAD, base_sha=BASE),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=GitHubCommentClient("ghs_dummy", opener=opener_base),
        )
        self.assertEqual(res_base.action, "skipped")
        self.assertEqual(res_base.reason_code, "STALE_BASE_SKIPPED")
        self.assertEqual(len(opener_base.requests), 1)  # Only GET /pulls/42

        # 3. Payload base_sha mismatches triggering PR event -> COMMENT_CONTEXT_MISMATCH
        opener_ctx = _FakeCommentOpener(self.event["pull_request"])
        res_ctx = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(head_sha=HEAD, base_sha=NEW_BASE),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=GitHubCommentClient("ghs_dummy", opener=opener_ctx),
        )
        self.assertEqual(res_ctx.action, "skipped")
        self.assertEqual(res_ctx.reason_code, "COMMENT_CONTEXT_MISMATCH")
        self.assertEqual(len(opener_ctx.requests), 0)

    def test_rejects_contradictory_and_incomplete_payloads_before_api_calls(self) -> None:
        base_valid = {
            "schema_version": "1.0",
            "repository": "acme/widget",
            "pr_number": 42,
            "expected_head_sha": HEAD,
            "reviewed_head_sha": HEAD,
            "expected_base_sha": BASE,
            "reviewed_base_sha": BASE,
            "verdict": "PASS",
            "reason_code": "APPROVED",
            "enforcement_mode": "enforce",
            "gate_passed": True,
            "provider": "anthropic",
            "model": "claude-sonnet-4-5-20250929",
            "blocking_count": 0,
            "total_findings": 0,
            "deduplicated_count": 0,
            "summary": "Looks safe.",
            "findings": [],
        }
        inconsistent_cases = [
            ("pass_missing_reviewed_head", {**base_valid, "reviewed_head_sha": ""}),
            ("pass_mismatched_reviewed_head", {**base_valid, "reviewed_head_sha": NEW_HEAD}),
            ("pass_missing_reviewed_base", {**base_valid, "reviewed_base_sha": ""}),
            ("pass_mismatched_reviewed_base", {**base_valid, "reviewed_base_sha": NEW_BASE}),
            ("missing_expected_base", {k: v for k, v in base_valid.items() if k != "expected_base_sha"}),
            ("pass_with_gate_passed_false", {**base_valid, "gate_passed": False}),
            ("fail_with_gate_passed_true", {**base_valid, "verdict": "FAIL", "reason_code": "CHANGES_REQUESTED", "gate_passed": True}),
            ("pass_with_non_approved_reason", {**base_valid, "reason_code": "PROVIDER_DISABLED"}),
            ("fail_with_approved_reason", {**base_valid, "verdict": "FAIL", "gate_passed": False, "reason_code": "APPROVED"}),
            ("pass_with_blocking_count", {**base_valid, "blocking_count": 1, "total_findings": 1}),
            ("pass_with_mock_provider", {**base_valid, "provider": "mock"}),
            ("pass_with_none_provider", {**base_valid, "provider": "none"}),
            ("pass_with_missing_model", {**base_valid, "model": ""}),
            ("pass_with_alias_model", {**base_valid, "model": "claude-sonnet-latest"}),
            ("empty_summary", {**base_valid, "summary": ""}),
            ("invalid_mode", {**base_valid, "enforcement_mode": "shadow"}),
            ("blocking_exceeds_total", {**base_valid, "verdict": "FAIL", "reason_code": "BLOCKING_FINDINGS", "gate_passed": False, "blocking_count": 2, "total_findings": 1}),
        ]
        for label, bad_data in inconsistent_cases:
            with self.subTest(case=label):
                opener = _FakeCommentOpener(self.event["pull_request"])
                res = publish_deduped_comment(
                    publish_enabled=True,
                    comment_payload_b64=_encode_raw_json(bad_data),
                    event_name="pull_request",
                    repository="acme/widget",
                    event_payload=self.event,
                    trust_config=self.trust_cfg,
                    comment_client=GitHubCommentClient("ghs_dummy", opener=opener),
                )
                self.assertEqual(res.action, "skipped")
                self.assertEqual(res.reason_code, "INVALID_COMMENT_PAYLOAD")
                self.assertEqual(len(opener.requests), 0)

    def test_create_unchanged_and_update_on_head_change_deduped(self) -> None:
        opener = _FakeCommentOpener(self.event["pull_request"])
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        # 1. First run creates one comment.
        payload_v1 = _sample_payload_b64(head_sha=HEAD, base_sha=BASE, verdict="FAIL", summary="Issue on first head.")
        res1 = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=payload_v1,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res1.action, "created")
        self.assertEqual(res1.comment_id, 700)
        self.assertEqual(len(opener.existing_comments), 1)
        marker = build_comment_marker("acme/widget", 42)
        self.assertTrue(is_valid_comment_marker_leading(opener.existing_comments[0]["body"], marker))
        self.assertIn(BASE, opener.existing_comments[0]["body"])

        # 2. Identical rerun is a strict no-op (zero POST/PATCH), even with CRLF line endings.
        opener.existing_comments[0]["body"] = opener.existing_comments[0]["body"].replace("\n", "\r\n")
        req_count_before = len(opener.requests)
        res2 = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=payload_v1,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res2.action, "unchanged")
        self.assertEqual(res2.comment_id, 700)
        new_methods = [m for m, _, _ in opener.requests[req_count_before:]]
        self.assertEqual(new_methods, ["GET", "GET"])

        # 3. Re-review on new commit updates the single existing comment in place via PATCH.
        event_v2 = json.loads(json.dumps(self.event))
        event_v2["action"] = "synchronize"
        event_v2["pull_request"]["head"]["sha"] = NEW_HEAD
        opener.live_pr = event_v2["pull_request"]
        payload_v2 = _sample_payload_b64(head_sha=NEW_HEAD, base_sha=BASE, verdict="PASS", summary="Fixed on new head.")
        res3 = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=payload_v2,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=event_v2,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res3.action, "updated")
        self.assertEqual(res3.comment_id, 700)
        self.assertEqual(len(opener.existing_comments), 1)
        self.assertIn(NEW_HEAD, opener.existing_comments[0]["body"])
        self.assertIn("PASS", opener.existing_comments[0]["body"])

    def test_ignores_unrelated_bots_quoted_markers_and_non_leading_markers(self) -> None:
        marker = build_comment_marker("acme/widget", 42)
        untargeted_comments = [
            # Human user spoofing exact leading marker
            {
                "id": 99,
                "body": f"{marker}\nFake PASS by human",
                "user": {"login": "some-human", "type": "User"},
            },
            # Unrelated bot account with exact leading marker
            {
                "id": 100,
                "body": f"{marker}\nOther bot summary",
                "user": {"login": "coderabbitai[bot]", "type": "Bot"},
                "performed_via_github_app": {"slug": "coderabbitai"},
            },
            # Unrelated bot account quoting marker
            {
                "id": 101,
                "body": f"Quoting previous review:\n> {marker}\nDetails",
                "user": {"login": "dependabot[bot]", "type": "Bot"},
            },
            # github-actions[bot] quoting marker in blockquote
            {
                "id": 102,
                "body": f"> {marker}\nQuoted by another workflow",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
            },
            # github-actions[bot] embedding marker mid-body
            {
                "id": 103,
                "body": f"### Other Workflow Summary\n{marker}\nNested marker",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
            },
            # github-actions[bot] with leading space or trailing text on marker line
            {
                "id": 104,
                "body": f" {marker}\nLeading space",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
            },
            {
                "id": 105,
                "body": f"{marker} extra\nTrailing text on marker line",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
            },
            # github-actions[bot] login with wrong GitHub App slug
            {
                "id": 106,
                "body": f"{marker}\nWrong app slug",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
                "performed_via_github_app": {"slug": "some-other-app"},
            },
        ]
        opener = _FakeCommentOpener(self.event["pull_request"], existing_comments=untargeted_comments)
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        # None of comments 99..106 may be patched; must create a brand-new owned comment #700.
        res_create = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res_create.action, "created")
        self.assertEqual(res_create.comment_id, 700)
        self.assertFalse(any(m == "PATCH" for m, _, _ in opener.requests))

        # Subsequent update on new head must PATCH ONLY #700, leaving 99..106 untouched.
        event_v2 = json.loads(json.dumps(self.event))
        event_v2["action"] = "synchronize"
        event_v2["pull_request"]["head"]["sha"] = NEW_HEAD
        opener.live_pr = event_v2["pull_request"]
        res_update = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(head_sha=NEW_HEAD, base_sha=BASE),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=event_v2,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res_update.action, "updated")
        self.assertEqual(res_update.comment_id, 700)
        for untargeted_id in range(99, 107):
            orig = next(c for c in untargeted_comments if c["id"] == untargeted_id)["body"]
            curr = next(c for c in opener.existing_comments if c["id"] == untargeted_id)["body"]
            self.assertEqual(curr, orig, f"Comment #{untargeted_id} should never have been modified")

    def test_http_auth_errors_add_fixed_permission_hint(self) -> None:
        import io
        import urllib.error

        for code in (401, 403, 404):
            def opener(req, timeout, code=code):
                raise urllib.error.HTTPError(
                    req.full_url, code, "secret-body ghs_dummy", {}, io.BytesIO(b"secret-body")
                )

            client = GitHubCommentClient("ghs_dummy", opener=opener)
            with self.assertRaises(GitHubCommentError) as ctx:
                client._request_json("POST", "/repos/acme/widget/issues/42/comments", payload={})
            msg = str(ctx.exception)
            self.assertIn(f"HTTP {code}", msg)
            self.assertIn("pull-requests: write", msg)
            self.assertNotIn("ghs_dummy", msg)
            self.assertNotIn("secret-body", msg)

    def test_http_500_has_no_permission_hint(self) -> None:
        import io
        import urllib.error

        def opener(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 500, "x", {}, io.BytesIO(b""))

        client = GitHubCommentClient("ghs_dummy", opener=opener)
        with self.assertRaises(GitHubCommentError) as ctx:
            client._request_json("POST", "/repos/acme/widget/issues/42/comments", payload={})
        self.assertNotIn("pull-requests: write", str(ctx.exception))

    def _paged_opener(self, marker_page: int | None, total_pages: int) -> _FakeCommentOpener:
        marker = build_comment_marker("acme/widget", 42)
        pages: dict[int, list[dict]] = {}
        for p in range(1, total_pages + 1):
            pages[p] = [
                {"id": p * 1000 + i, "body": "noise", "user": {"login": "human", "type": "User"}}
                for i in range(100)
            ]
        if marker_page is not None:
            pages[marker_page][5] = {
                "id": 9001,
                "body": f"{marker}\nold summary",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
                "performed_via_github_app": {"slug": "github-actions"},
            }

        class _Paged(_FakeCommentOpener):
            def __call__(self, req, timeout):  # type: ignore[no-untyped-def]
                if req.get_method() == "GET" and "/issues/" in req.full_url and "/comments" in req.full_url:
                    self.requests.append(("GET", req.full_url, None))
                    page = int(req.full_url.rsplit("page=", 1)[-1])
                    return 200, json.dumps(pages.get(page, [])).encode("utf-8")
                return super().__call__(req, timeout)

        return _Paged(self.event["pull_request"])

    def _publish(self, opener: _FakeCommentOpener):  # type: ignore[no-untyped-def]
        return publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=GitHubCommentClient("ghs_dummy", opener=opener),
        )

    def test_marker_beyond_page_five_is_found_and_updated(self) -> None:
        opener = self._paged_opener(marker_page=6, total_pages=6)
        result = self._publish(opener)
        self.assertEqual(result.action, "updated")
        self.assertEqual(result.comment_id, 9001)
        self.assertNotIn("POST", [m for m, _, _ in opener.requests])

    def test_truncated_listing_without_marker_skips_instead_of_creating(self) -> None:
        opener = self._paged_opener(marker_page=None, total_pages=40)
        result = self._publish(opener)
        self.assertEqual(result.action, "skipped")
        self.assertEqual(result.reason_code, "COMMENT_LIST_TRUNCATED")
        self.assertEqual([m for m, _, _ in opener.requests if m in ("POST", "PATCH")], [])

    def test_list_allowlist_matches_page_cap(self) -> None:
        from claude_review_gate import comment as comment_mod

        base = "/repos/acme/widget/issues/42/comments?per_page=100&page="
        for page in range(1, comment_mod.MAX_COMMENT_LIST_PAGES + 1):
            self.assertIsNotNone(comment_mod._ALLOW_LIST_COMMENTS_RE.fullmatch(f"{base}{page}"), page)
        for page in (0, comment_mod.MAX_COMMENT_LIST_PAGES + 1, 100):
            self.assertIsNone(comment_mod._ALLOW_LIST_COMMENTS_RE.fullmatch(f"{base}{page}"), page)

    def test_comment_client_physically_blocks_approve_merge_and_graphql(self) -> None:
        client = GitHubCommentClient("ghs_dummy", opener=lambda r, t: (200, b"{}"))
        forbidden_calls = [
            ("POST", "/repos/acme/widget/pulls/42/reviews"),
            ("PUT", "/repos/acme/widget/pulls/42/merge"),
            ("POST", "/graphql"),
            ("DELETE", "/repos/acme/widget/issues/comments/700"),
            ("PATCH", "/repos/acme/widget/pulls/42"),
        ]
        for method, path in forbidden_calls:
            with self.assertRaises(GitHubCommentError):
                client._request_json(method, path, payload={})

        with self.assertRaises(GitHubCommentError):
            GitHubCommentClient("ghs_dummy", api_url="http://api.github.com")


if __name__ == "__main__":
    unittest.main()
