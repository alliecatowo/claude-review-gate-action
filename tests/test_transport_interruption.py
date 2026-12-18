"""Interrupted HTTP bodies (e.g. IncompleteRead) must become structured fail-closed verdicts."""

from __future__ import annotations

import json
import unittest
from http.client import IncompleteRead
from pathlib import Path

from claude_review_gate.github_api import GitHubAPIError, GitHubReadOnlyClient
from claude_review_gate.models import GateConfig
from claude_review_gate.provider import AnthropicProvider
from claude_review_gate.runner import run_review

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
VALID_MODEL = "claude-sonnet-4-5-20250929"


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _github_opener(pr: dict, compare: dict, interrupt: bool = False):
    def _opener(req, timeout):
        if interrupt:
            raise IncompleteRead(b"partial", 10)
        if "/pulls/" in req.full_url:
            return 200, json.dumps(pr).encode("utf-8")
        if "/compare/" in req.full_url:
            return 200, json.dumps(compare).encode("utf-8")
        raise AssertionError(req.full_url)

    return _opener


def _anthropic_opener(head_sha: str, interrupt: bool = False):
    def _opener(req, timeout):
        if interrupt:
            raise IncompleteRead(b"partial", 10)
        verdict = {
            "schema_version": "1.0",
            "defensive_review_only": True,
            "reviewed_head_sha": head_sha,
            "verdict": "PASS",
            "summary": "ok",
            "findings": [],
        }
        body = {
            "type": "message",
            "role": "assistant",
            "model": VALID_MODEL,
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": json.dumps(verdict)}],
        }
        return 200, json.dumps(body).encode("utf-8")

    return _opener


class TransportInterruptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.event = _fixture("pr_same_repo_opted_in.json")
        self.compare = _fixture("sample_compare_diff.json")
        self.pr = self.event["pull_request"]
        self.cfg = GateConfig(mode="enforce", provider="anthropic", model=VALID_MODEL)

    def _review(self, *, github_interrupt: bool = False, provider_interrupt: bool = False):
        client = GitHubReadOnlyClient(
            "ghp_dummy", opener=_github_opener(self.pr, self.compare, github_interrupt)
        )
        provider = AnthropicProvider(
            api_key="sk-ant-offline-test",
            opener=_anthropic_opener(self.pr["head"]["sha"], provider_interrupt),
        )
        return run_review(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            config=self.cfg,
            github_client=client,
            provider=provider,
        )

    def test_client_maps_incomplete_read_to_github_api_error(self) -> None:
        client = GitHubReadOnlyClient("ghp_dummy", opener=_github_opener({}, {}, interrupt=True))
        with self.assertRaises(GitHubAPIError) as ctx:
            client.get_pull_request("acme/widget", 42)
        self.assertIn("IncompleteRead", str(ctx.exception))
        self.assertNotIn("ghp_dummy", str(ctx.exception))

    def test_github_interruption_is_structured_github_api_error(self) -> None:
        verdict = self._review(github_interrupt=True)
        self.assertEqual(verdict.verdict, "FAIL")
        self.assertEqual(verdict.reason_code, "GITHUB_API_ERROR")
        self.assertFalse(verdict.exact_head_verified)

    def test_provider_interruption_fails_closed(self) -> None:
        verdict = self._review(provider_interrupt=True)
        self.assertEqual(verdict.verdict, "FAIL")
        self.assertNotEqual(verdict.reason_code, "GITHUB_API_ERROR")
        self.assertFalse(verdict.exact_head_verified)

    def test_uninterrupted_flow_still_passes(self) -> None:
        verdict = self._review()
        self.assertEqual(verdict.verdict, "PASS", verdict.reason_detail)
        self.assertTrue(verdict.exact_head_verified)


if __name__ == "__main__":
    unittest.main()
