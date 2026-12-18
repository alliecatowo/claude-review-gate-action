"""Run review through the real CLI, replacing only outbound transports with local fixtures."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from claude_review_gate import anthropic_wif, cli
from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import GateConfig
from claude_review_gate.provider import AnthropicProvider, build_default_registry
from claude_review_gate.runner import run_review
from tests.test_anthropic_wif import FAKE_API_KEY, FAKE_BEARER, FAKE_IDENTITY, _ok_body
from tests.test_runner import (
    FIXTURES_DIR, VALID_MODEL, _FakeGitHubOpener, _load_fixture, _offline_anthropic_pass_opener,
)

EVENT = "pr_same_repo_opted_in.json"
AUTH = "CLAUDE_GATE_ANTHROPIC_AUTH"
WIF = {
    AUTH: "wif",
    "ANTHROPIC_IDENTITY_TOKEN": FAKE_IDENTITY,
    "ANTHROPIC_FEDERATION_RULE_ID": "fdrl_Test1",
    "ANTHROPIC_ORGANIZATION_ID": "11111111-1111-4111-8111-111111111111",
}


class ReviewAbortOutputTests(unittest.TestCase):
    """Exercise the real GITHUB_OUTPUT writer on aborted reviews."""

    def run_cli(self, argv, env):
        logs = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            redirect_stdout(logs), redirect_stderr(logs),
        ):
            code = cli.main(argv)
        return code, logs.getvalue()

    def test_api_key_mode_abort_writes_single_failure_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            env = {
                "GITHUB_OUTPUT": out, "ANTHROPIC_API_KEY": FAKE_API_KEY,
                "CLAUDE_GATE_PROVIDER": "anthropic", "CLAUDE_GATE_MODEL": VALID_MODEL,
                "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY": "acme/widget",
                "GITHUB_EVENT_PATH": os.path.join(tmp, "missing.json"), "GITHUB_TOKEN": "dummy",
            }
            code, logs = self.run_cli(["review"], env)
            self.assertEqual(code, 1, logs)
            with open(out, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        pairs = [line.split("=", 1) for line in lines]
        self.assertTrue(all(len(p) == 2 for p in pairs), lines)
        keys = [p[0] for p in pairs]
        self.assertEqual(len(keys), len(set(keys)), lines)
        values = dict(pairs)
        self.assertEqual(values["verdict"], "FAIL")
        self.assertEqual(values["reason_code"], "REVIEW_SETUP_ERROR")
        self.assertEqual(values["exact_head_verified"], "false")
        self.assertEqual(values["blocking_count"], "")
        self.assertEqual(values["comment_payload_b64"], "")
        self.assertNotIn(FAKE_API_KEY, "\n".join(lines) + logs)

    def test_unwritable_output_still_fails_closed_without_leaking(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = os.path.join(tmp, "file")
            with open(blocker, "w", encoding="utf-8") as fh:
                fh.write("x")
            env = {
                "GITHUB_OUTPUT": os.path.join(blocker, "out"),
                "CLAUDE_GATE_ANTHROPIC_AUTH": "unknown",
                "ANTHROPIC_API_KEY": FAKE_API_KEY,
            }
            code, logs = self.run_cli(["review"], env)
        self.assertEqual(code, 1)
        self.assertNotIn(FAKE_API_KEY, logs)
        self.assertNotIn("Unknown Anthropic authentication mode", logs)
        self.assertIn("could not write failure outputs", logs)

    def test_non_review_commands_do_not_write_review_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            with mock.patch.object(cli, "_cmd_gate", side_effect=RuntimeError("boom")):
                code, _ = self.run_cli(["gate"], {"GITHUB_OUTPUT": out})
            self.assertEqual(code, 1)
            self.assertFalse(os.path.exists(out))


class WifCliTests(unittest.TestCase):
    def setUp(self):
        self.event = _load_fixture(EVENT)
        self.pr = self.event["pull_request"]
        self.github = _FakeGitHubOpener(self.pr, _load_fixture("sample_compare_diff.json"))

    def review(self, settings, *, status=200, body=None, exit_code=0):
        env = {
            "CLAUDE_GATE_PROVIDER": "anthropic", "CLAUDE_GATE_MODEL": VALID_MODEL,
            "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY": "acme/widget",
            "GITHUB_EVENT_PATH": str(FIXTURES_DIR / EVENT), "GITHUB_TOKEN": "dummy",
            **settings,
        }
        logs = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(GitHubReadOnlyClient, "_default_opener", side_effect=self.github),
            mock.patch.object(anthropic_wif, "_default_exchange_opener",
                              return_value=(status, _ok_body() if body is None else body)) as exchange,
            mock.patch.object(AnthropicProvider, "_default_opener",
                              side_effect=_offline_anthropic_pass_opener("a" * 40)) as messages,
            mock.patch.object(cli, "write_github_output") as output,
            mock.patch.object(cli, "append_step_summary") as summary,
            redirect_stdout(logs), redirect_stderr(logs),
        ):
            self.assertEqual(cli.main(["review"]), exit_code, logs.getvalue())
        self.exchange, self.messages = exchange, messages
        for secret in (FAKE_IDENTITY, FAKE_BEARER, FAKE_API_KEY):
            self.assertNotIn(secret, logs.getvalue() + str(output.call_args) + str(summary.call_args))
        if exit_code:
            result = output.call_args.args[1]
            self.assertEqual(result["verdict"], "FAIL")
            self.assertEqual(result["reason_code"], "REVIEW_SETUP_ERROR")
            self.assertEqual(result["exact_head_verified"], "false")
            self.assertEqual(result["blocking_count"], "")
            self.assertEqual(result["findings_count"], "")
            self.assertEqual(result["comment_payload_b64"], "")
            output.assert_called_once()
            exchange.assert_not_called()
            messages.assert_not_called()
            return
        result = output.call_args.args[1]
        if result["verdict"] == "FAIL":
            messages.assert_not_called()
        return result

    def test_wif_exact_head_and_scoped_exchange(self):
        scope = {"ANTHROPIC_SERVICE_ACCOUNT_ID": "svac_Test1", "ANTHROPIC_WORKSPACE_ID": "wrkspc_Test1"}
        result = self.review({**WIF, **scope})
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["reviewed_head_sha"], "a" * 40)
        self.assertEqual(result["reviewed_base_sha"], "b" * 40)
        self.assertEqual(self.github.pr_calls, 2)
        self.exchange.assert_called_once()
        body = json.loads(self.exchange.call_args.args[0].data)
        self.assertEqual(body["workspace_id"], "wrkspc_Test1")
        self.assertEqual(body["service_account_id"], "svac_Test1")
        self.assertEqual(body["assertion"], FAKE_IDENTITY)
        self.messages.assert_called_once()
        req = self.messages.call_args.args[0]
        self.assertEqual(req.get_header("Authorization"), "Bearer " + FAKE_BEARER)
        self.assertFalse(req.has_header("X-api-key"))

    def test_single_workspace_omits_scope_and_distinct_scope_changes_proof(self):
        self.assertEqual(self.review(WIF)["verdict"], "PASS")
        body = json.loads(self.exchange.call_args.args[0].data)
        self.assertNotIn("workspace_id", body)
        self.assertNotIn("service_account_id", body)
        def fingerprint(workspace):
            return anthropic_wif.WifConfig("rule", "org", workspace_id=workspace).fingerprint()
        self.assertNotEqual(fingerprint("wrkspc_A"), fingerprint("wrkspc_B"))

    def test_exchange_denied_or_invalid_never_reaches_inference(self):
        for status, body in ((403, FAKE_IDENTITY.encode()), (200, b"{}")):
            with self.subTest(status=status):
                result = self.review(WIF, status=status, body=body)
                self.assertEqual(result["verdict"], "FAIL")
                self.assertEqual(result["exact_head_verified"], "false")
                self.exchange.assert_called_once()

    def test_invalid_or_missing_identity_does_not_exchange(self):
        for value in (None, "a.b.", "bad", "a.b.c\n", "a.b." + "c" * 8192):
            settings = WIF.copy()
            if value is None:
                del settings["ANTHROPIC_IDENTITY_TOKEN"]
            else:
                settings["ANTHROPIC_IDENTITY_TOKEN"] = value
            result = self.review(settings)
            self.assertEqual(result["reason_code"], "PROVIDER_NOT_CONFIGURED")
            self.exchange.assert_not_called()

    def test_invalid_or_ambiguous_config_fails_before_transport(self):
        for invalid in (
            {AUTH: ""}, {AUTH: "unknown", "ANTHROPIC_API_KEY": FAKE_API_KEY},
            {"ANTHROPIC_API_KEY": FAKE_API_KEY}, {"ANTHROPIC_AUTH_TOKEN": FAKE_BEARER},
            {"ANTHROPIC_PROFILE": "profile"}, {"ANTHROPIC_IDENTITY_TOKEN_FILE": "/unused"},
            {"ANTHROPIC_FEDERATION_RULE_ID": ""}, {"ANTHROPIC_ORGANIZATION_ID": "bad"},
            {"ANTHROPIC_SERVICE_ACCOUNT_ID": "unknown"}, {"ANTHROPIC_WORKSPACE_ID": "invalid"},
        ):
            self.review({**WIF, **invalid}, exit_code=1)
        self.assertFalse(self.github.requests)

    def test_legacy_default_and_explicit_key_use_only_key(self):
        for selector in ({}, {AUTH: "api_key"}):
            self.assertEqual(self.review({**selector, "ANTHROPIC_API_KEY": FAKE_API_KEY})["verdict"], "PASS")
            self.exchange.assert_not_called()
            req = self.messages.call_args.args[0]
            self.assertEqual(req.get_header("X-api-key"), FAKE_API_KEY)
            self.assertFalse(req.has_header("Authorization"))

    def test_provider_default_remains_disabled(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli._config_from_env().provider, "none")
        self.assertEqual(self.review({"CLAUDE_GATE_PROVIDER": "none"})["reason_code"], "PROVIDER_DISABLED")
        self.exchange.assert_not_called()

    def test_stale_base_cannot_resolve_identity(self):
        self.pr["base"]["sha"] = "c" * 40
        with mock.patch.object(cli, "_identity_token") as supplier:
            self.assertEqual(self.review(WIF)["reason_code"], "BASE_SHA_MISMATCH_PRE")
            supplier.assert_not_called()
        self.exchange.assert_not_called()

    def test_runner_rejects_missing_mixed_or_untrusted_dispatch(self):
        with mock.patch.dict(os.environ, WIF, clear=True):
            source = cli._wif_source()
        for args in (
            {}, {"wif_source": source, "anthropic_api_key": FAKE_API_KEY},
            {"wif_source": source, "registry": build_default_registry()},
            {"wif_source": source, "provider": AnthropicProvider(api_key=FAKE_API_KEY)},
        ):
            result = run_review(
                event_name="pull_request", repository="acme/widget", event_payload=self.event,
                config=GateConfig(provider="anthropic", model=VALID_MODEL),
                github_client=GitHubReadOnlyClient("dummy", opener=self.github),
                anthropic_auth="wif", **args,
            )
            self.assertEqual(result.reason_code, "PROVIDER_NOT_CONFIGURED")
        for invalid in ({"CLAUDE_GATE_MODE": "enforce"}, {"CLAUDE_GATE_PROVIDER": "none"}):
            self.assertEqual(self.review({**WIF, **invalid})["reason_code"], "PROVIDER_NOT_CONFIGURED")
            self.exchange.assert_not_called()
        self.assertFalse(self.github.requests)
