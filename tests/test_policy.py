"""Offline unit tests for preflight trust policy, explicit model policy, and gate decisions."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from claude_review_gate.models import GateConfig
from claude_review_gate.policy import (
    context_from_github_event,
    evaluate_gate,
    evaluate_preflight,
    is_valid_model_id,
    is_valid_sha,
    parse_allowed_associations,
    validate_config,
)
from claude_review_gate.provider import (
    ProviderCapabilities,
    ProviderRegistry,
    ProviderResponse,
    ReviewRequest,
    build_default_registry,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
VALID_MODEL = "claude-sonnet-4-5-20250929"


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


class TestPreflightPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.same_repo_payload = _load_fixture("pr_same_repo_opted_in.json")
        self.fork_payload = _load_fixture("pr_fork_untrusted.json")
        self.default_config = GateConfig()

    def test_same_repo_opted_in_passes_preflight(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertTrue(res.eligible)
        self.assertEqual(res.reason_code, "ELIGIBLE")
        self.assertEqual(res.head_sha, "a" * 40)

    def test_synchronize_action_re_triggers_preflight_on_new_head(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["action"] = "synchronize"
        payload["pull_request"]["head"]["sha"] = "d" * 40
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertTrue(res.eligible)
        self.assertEqual(res.head_sha, "d" * 40)

    def test_always_same_repo_opt_in_passes_without_label(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["pull_request"]["labels"] = []
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        cfg = GateConfig(opt_in_mode="always-same-repo")
        res = evaluate_preflight(ctx, cfg)
        self.assertTrue(res.eligible)
        self.assertEqual(res.reason_code, "ELIGIBLE")

    def test_missing_opt_in_label_fails_closed(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["pull_request"]["labels"] = [{"name": "enhancement"}]
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "OPT_IN_MISSING")

    def test_fork_pr_fails_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.fork_payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "UNTRUSTED_FORK_PR")

    def test_cross_repo_flag_without_fork_flag_still_fails_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        tampered = replace(ctx, is_cross_repository=True)
        res = evaluate_preflight(tampered, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "UNTRUSTED_FORK_PR")

    def test_repo_name_or_id_mismatch_or_missing_id_fails_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        bad_name = replace(ctx, head_repo_full_name="evil/widget")
        res_name = evaluate_preflight(bad_name, self.default_config)
        self.assertFalse(res_name.eligible)
        self.assertEqual(res_name.reason_code, "UNTRUSTED_REPO_MISMATCH")

        bad_id = replace(ctx, head_repo_id=9999)
        res_id = evaluate_preflight(bad_id, self.default_config)
        self.assertFalse(res_id.eligible)
        self.assertEqual(res_id.reason_code, "UNTRUSTED_REPO_MISMATCH")

        missing_ids = replace(ctx, head_repo_id=None, base_repo_id=None)
        res_missing = evaluate_preflight(missing_ids, self.default_config)
        self.assertFalse(res_missing.eligible)
        self.assertEqual(res_missing.reason_code, "UNTRUSTED_REPO_MISMATCH")

    def test_untrusted_events_fail_closed(self) -> None:
        for evt in ("pull_request_target", "workflow_run", "issue_comment", "push", ""):
            ctx = context_from_github_event(evt, "acme/widget", self.same_repo_payload)
            res = evaluate_preflight(ctx, self.default_config)
            self.assertFalse(res.eligible, f"Event {evt!r} should be rejected")
            self.assertEqual(res.reason_code, "UNTRUSTED_EVENT")

    def test_untrusted_pr_actions_fail_closed(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["action"] = "edited"
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "UNTRUSTED_ACTION")

    def test_untrusted_author_associations_fail_closed(self) -> None:
        for assoc in ("NONE", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "CONTRIBUTOR", "MANNEQUIN"):
            ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
            untrusted = replace(ctx, author_association=assoc)
            res = evaluate_preflight(untrusted, self.default_config)
            self.assertFalse(res.eligible)
            self.assertEqual(res.reason_code, "UNTRUSTED_AUTHOR_ASSOCIATION")

    def test_config_cannot_allow_untrusted_associations(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        bad_cfg = GateConfig(
            allowed_associations=parse_allowed_associations("OWNER,FIRST_TIME_CONTRIBUTOR")
        )
        res = evaluate_preflight(ctx, bad_cfg)
        self.assertFalse(res.eligible)
        self.assertFalse(res.config_valid)
        self.assertEqual(res.reason_code, "INVALID_CONFIG")

    def test_draft_and_closed_prs_fail_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        draft_res = evaluate_preflight(replace(ctx, draft=True), self.default_config)
        self.assertFalse(draft_res.eligible)
        self.assertEqual(draft_res.reason_code, "DRAFT_PR")

        closed_res = evaluate_preflight(replace(ctx, state="closed"), self.default_config)
        self.assertFalse(closed_res.eligible)
        self.assertEqual(closed_res.reason_code, "PR_NOT_OPEN")

    def test_invalid_or_equal_shas_fail_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        for bad_sha in ("", "abc", "A" * 40, "g" * 40, "a" * 39):
            self.assertFalse(is_valid_sha(bad_sha))
            res_head = evaluate_preflight(replace(ctx, head_sha=bad_sha), self.default_config)
            self.assertFalse(res_head.eligible)
            self.assertEqual(res_head.reason_code, "INVALID_HEAD_SHA")

            res_base = evaluate_preflight(replace(ctx, base_sha=bad_sha), self.default_config)
            self.assertFalse(res_base.eligible)
            self.assertEqual(res_base.reason_code, "INVALID_BASE_SHA")

        equal_res = evaluate_preflight(replace(ctx, base_sha=ctx.head_sha), self.default_config)
        self.assertFalse(equal_res.eligible)
        self.assertEqual(equal_res.reason_code, "EMPTY_DIFF")

    def test_explicit_model_required_for_anthropic_and_aliases_rejected(self) -> None:
        self.assertEqual(GateConfig().model, "")

        ok_none, _, _ = validate_config(GateConfig(provider="none", model=""))
        self.assertTrue(ok_none)

        ok_empty, code_empty, _ = validate_config(GateConfig(provider="anthropic", model=""))
        self.assertFalse(ok_empty)
        self.assertEqual(code_empty, "MODEL_REQUIRED")

        for alias in ("auto", "default", "latest", "claude-sonnet-latest", "none", "null", "claude with spaces", "bad\nmodel"):
            self.assertFalse(is_valid_model_id(alias), f"Expected {alias!r} rejected")
            ok_alias, code_alias, _ = validate_config(GateConfig(provider="anthropic", model=alias))
            self.assertFalse(ok_alias)
            self.assertEqual(code_alias, "INVALID_MODEL")

        ok_valid, _, _ = validate_config(GateConfig(provider="anthropic", model=VALID_MODEL))
        self.assertTrue(ok_valid)

    def test_mock_provider_strictly_forbidden_in_enforce_config(self) -> None:
        ok, code, _ = validate_config(GateConfig(mode="enforce", provider="mock"))
        self.assertFalse(ok)
        self.assertEqual(code, "MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE")

        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        res = evaluate_preflight(ctx, GateConfig(mode="enforce", provider="mock"))
        self.assertFalse(res.eligible)
        self.assertFalse(res.config_valid)
        self.assertEqual(res.reason_code, "MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE")

    def test_public_config_inputs_fail_closed_outside_documented_bounds(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        accepted = (
            {"max_diff_bytes": 1024},
            {"max_diff_bytes": 500_000},
            {"max_files": 1},
            {"max_files": 200},
            {"opt_in_mode": "always-same-repo", "opt_in_label": ""},
            {"mode": "enforce", "provider": "none"},
        )
        for overrides in accepted:
            with self.subTest(accepted=overrides):
                self.assertEqual(validate_config(replace(self.default_config, **overrides))[:2], (True, "VALID"))

        rejected = (
            {"max_diff_bytes": 1023},
            {"max_diff_bytes": 500_001},
            {"max_diff_bytes": 0},
            {"max_files": 0},
            {"max_files": 201},
            {"max_files": -1},
            {"mode": "Enforce"},
            {"mode": ""},
            {"opt_in_mode": "always"},
            {"opt_in_label": "   "},
            {"provider": "openai"},
            {"allowed_associations": ()},
            {"allowed_associations": ("OWNER", "NONE")},
            {"model": None},
        )
        for overrides in rejected:
            with self.subTest(rejected=overrides):
                cfg = replace(self.default_config, **overrides)
                self.assertEqual(validate_config(cfg)[:2], (False, "INVALID_CONFIG"))
                res = evaluate_preflight(ctx, cfg)
                self.assertFalse(res.eligible)
                self.assertFalse(res.config_valid)
                self.assertEqual(res.reason_code, "INVALID_CONFIG")

    def test_allowed_associations_input_is_normalized(self) -> None:
        self.assertEqual(
            parse_allowed_associations(" owner , Member,OWNER,,collaborator "),
            ("OWNER", "MEMBER", "COLLABORATOR"),
        )
        self.assertEqual(parse_allowed_associations(""), ())
        self.assertEqual(parse_allowed_associations(None), ())  # type: ignore[arg-type]
        self.assertFalse(validate_config(GateConfig(allowed_associations=parse_allowed_associations(" , ")))[0])

    def test_allow_draft_opt_in_never_bypasses_fork_trust_boundary(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        drafted = replace(ctx, draft=True)
        allow = replace(self.default_config, allow_draft=True)
        self.assertEqual(evaluate_preflight(drafted, self.default_config).reason_code, "DRAFT_PR")
        res = evaluate_preflight(drafted, allow)
        self.assertTrue(res.eligible)
        self.assertEqual(res.reason_code, "ELIGIBLE")

        fork_ctx = context_from_github_event("pull_request", "acme/widget", self.fork_payload)
        fork_res = evaluate_preflight(replace(fork_ctx, draft=True), allow)
        self.assertFalse(fork_res.eligible)
        self.assertEqual(fork_res.reason_code, evaluate_preflight(fork_ctx, self.default_config).reason_code)
        self.assertNotEqual(fork_res.reason_code, "DRAFT_PR")

    def test_all_allowed_pr_actions_eligible_and_disallowed_actions_rejected(self) -> None:
        for action in ("opened", "synchronize", "reopened", "labeled", "ready_for_review"):
            with self.subTest(allowed_action=action):
                payload = json.loads(json.dumps(self.same_repo_payload))
                payload["action"] = action
                ctx = context_from_github_event("pull_request", "acme/widget", payload)
                res = evaluate_preflight(ctx, self.default_config)
                self.assertTrue(res.eligible)
                self.assertEqual(res.reason_code, "ELIGIBLE")

        for action in ("edited", "unlabeled", "closed", "converted_to_draft", "assigned", ""):
            with self.subTest(disallowed_action=action):
                payload = json.loads(json.dumps(self.same_repo_payload))
                payload["action"] = action
                ctx = context_from_github_event("pull_request", "acme/widget", payload)
                res = evaluate_preflight(ctx, self.default_config)
                self.assertFalse(res.eligible)
                self.assertEqual(res.reason_code, "UNTRUSTED_ACTION")

    def test_fork_cross_repo_and_malformed_pr_metadata_fail_closed(self) -> None:
        # Deleted fork (head.repo is None) fails closed as UNTRUSTED_FORK_PR.
        deleted_fork = json.loads(json.dumps(self.same_repo_payload))
        deleted_fork["pull_request"]["head"]["repo"] = None
        res_deleted = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", deleted_fork),
            self.default_config,
        )
        self.assertFalse(res_deleted.eligible)
        self.assertEqual(res_deleted.reason_code, "UNTRUSTED_FORK_PR")

        # Non-boolean or missing head.repo.fork defaults to fork=True -> UNTRUSTED_FORK_PR.
        for bad_fork in (None, "false", 0):
            with self.subTest(bad_fork=bad_fork):
                payload = json.loads(json.dumps(self.same_repo_payload))
                if bad_fork is None:
                    del payload["pull_request"]["head"]["repo"]["fork"]
                else:
                    payload["pull_request"]["head"]["repo"]["fork"] = bad_fork
                res = evaluate_preflight(
                    context_from_github_event("pull_request", "acme/widget", payload),
                    self.default_config,
                )
                self.assertFalse(res.eligible)
                self.assertEqual(res.reason_code, "UNTRUSTED_FORK_PR")

        # Fork PR cannot bypass via spoofed head_repo_cross_repository=False, always-same-repo, or allow_draft.
        spoofed_fork = json.loads(json.dumps(self.fork_payload))
        spoofed_fork["pull_request"]["head_repo_cross_repository"] = False
        res_spoof = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", spoofed_fork),
            self.default_config,
        )
        self.assertFalse(res_spoof.eligible)
        self.assertEqual(res_spoof.reason_code, "UNTRUSTED_FORK_PR")

        always_draft_cfg = GateConfig(opt_in_mode="always-same-repo", allow_draft=True)
        res_fork_cfg = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", self.fork_payload),
            always_draft_cfg,
        )
        self.assertFalse(res_fork_cfg.eligible)
        self.assertEqual(res_fork_cfg.reason_code, "UNTRUSTED_FORK_PR")

        # Cross-repo with fork=False and different head repo full_name -> UNTRUSTED_FORK_PR.
        cross_repo = json.loads(json.dumps(self.same_repo_payload))
        cross_repo["pull_request"]["head"]["repo"]["fork"] = False
        cross_repo["pull_request"]["head"]["repo"]["full_name"] = "other/widget"
        res_cross = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", cross_repo),
            self.default_config,
        )
        self.assertFalse(res_cross.eligible)
        self.assertEqual(res_cross.reason_code, "UNTRUSTED_FORK_PR")

        # Repo ID/name anomalies fail closed with UNTRUSTED_REPO_MISMATCH.
        bool_id = json.loads(json.dumps(self.same_repo_payload))
        bool_id["pull_request"]["head"]["repo"]["id"] = True
        missing_base_id = json.loads(json.dumps(self.same_repo_payload))
        del missing_base_id["pull_request"]["base"]["repo"]["id"]
        missing_head_id = json.loads(json.dumps(self.same_repo_payload))
        del missing_head_id["pull_request"]["head"]["repo"]["id"]

        base_ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        for label, bad_ctx in (
            ("bool_head_repo_id", context_from_github_event("pull_request", "acme/widget", bool_id)),
            ("missing_base_repo_id", context_from_github_event("pull_request", "acme/widget", missing_base_id)),
            ("missing_head_repo_id", context_from_github_event("pull_request", "acme/widget", missing_head_id)),
            ("base_repo_mismatch", replace(base_ctx, base_repo_full_name="other/widget")),
            ("empty_repo", context_from_github_event("pull_request", "", self.same_repo_payload)),
            ("malformed_repo", context_from_github_event("pull_request", "acme/widget/extra", self.same_repo_payload)),
        ):
            with self.subTest(repo_case=label):
                res = evaluate_preflight(bad_ctx, self.default_config)
                self.assertFalse(res.eligible)
                self.assertEqual(res.reason_code, "UNTRUSTED_REPO_MISMATCH")

        # Repository comparison is case-insensitive for valid same-repo PRs.
        res_case = evaluate_preflight(
            context_from_github_event("pull_request", "Acme/Widget", self.same_repo_payload),
            self.default_config,
        )
        self.assertTrue(res_case.eligible)
        self.assertEqual(res_case.reason_code, "ELIGIBLE")

        # Missing draft flag fails closed as DRAFT_PR; invalid PR numbers fail closed as INVALID_CONFIG.
        missing_draft = json.loads(json.dumps(self.same_repo_payload))
        del missing_draft["pull_request"]["draft"]
        res_draft = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", missing_draft),
            self.default_config,
        )
        self.assertFalse(res_draft.eligible)
        self.assertEqual(res_draft.reason_code, "DRAFT_PR")

        for bad_num in (0, True):
            with self.subTest(bad_pr_number=bad_num):
                bad_pr_payload = json.loads(json.dumps(self.same_repo_payload))
                bad_pr_payload["pull_request"]["number"] = bad_num
                res_num = evaluate_preflight(
                    context_from_github_event("pull_request", "acme/widget", bad_pr_payload),
                    self.default_config,
                )
                self.assertFalse(res_num.eligible)
                self.assertEqual(res_num.reason_code, "INVALID_CONFIG")

    def test_allowed_associations_subset_and_opt_in_label_matching(self) -> None:
        owner_only = GateConfig(allowed_associations=("OWNER",))
        base_ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)

        owner_res = evaluate_preflight(replace(base_ctx, author_association="OWNER"), owner_only)
        self.assertTrue(owner_res.eligible)
        self.assertEqual(owner_res.reason_code, "ELIGIBLE")

        for assoc in ("MEMBER", "COLLABORATOR"):
            with self.subTest(rejected_association=assoc):
                res = evaluate_preflight(replace(base_ctx, author_association=assoc), owner_only)
                self.assertFalse(res.eligible)
                self.assertEqual(res.reason_code, "UNTRUSTED_AUTHOR_ASSOCIATION")

        custom_label_cfg = GateConfig(opt_in_mode="label", opt_in_label="security-review")
        match_payload = json.loads(json.dumps(self.same_repo_payload))
        match_payload["pull_request"]["labels"] = [{"name": "security-review"}]
        self.assertTrue(
            evaluate_preflight(
                context_from_github_event("pull_request", "acme/widget", match_payload),
                custom_label_cfg,
            ).eligible
        )

        wrong_case_payload = json.loads(json.dumps(self.same_repo_payload))
        wrong_case_payload["pull_request"]["labels"] = [{"name": "Security-Review"}]
        wrong_case_res = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", wrong_case_payload),
            custom_label_cfg,
        )
        self.assertFalse(wrong_case_res.eligible)
        self.assertEqual(wrong_case_res.reason_code, "OPT_IN_MISSING")

        malformed_labels_payload = json.loads(json.dumps(self.same_repo_payload))
        malformed_labels_payload["pull_request"]["labels"] = "security-review"
        malformed_res = evaluate_preflight(
            context_from_github_event("pull_request", "acme/widget", malformed_labels_payload),
            custom_label_cfg,
        )
        self.assertFalse(malformed_res.eligible)
        self.assertEqual(malformed_res.reason_code, "OPT_IN_MISSING")


class TestGateDecision(unittest.TestCase):
    HEAD = "a" * 40
    BASE = "b" * 40
    OTHER = "f" * 40

    def test_enforce_exact_head_pass_requires_enforcement_capable_provider_and_model(self) -> None:
        dec = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(dec.verdict, "PASS")
        self.assertTrue(dec.gate_passed)
        self.assertEqual(dec.exit_code, 0)
        self.assertEqual(dec.expected_base_sha, self.BASE)
        self.assertEqual(dec.reviewed_base_sha, self.BASE)

    def test_mock_and_disabled_can_never_greenlight_enforcement_or_gate_passed(self) -> None:
        for mode, expected_exit in (("enforce", 1), ("report-only", 0)):
            dec_mock = evaluate_gate(
                mode=mode,
                configured_provider="mock",
                preflight_result="success",
                preflight_eligible=True,
                preflight_reason_code="ELIGIBLE",
                expected_head_sha=self.HEAD,
                review_result="success",
                review_verdict="PASS",
                review_reason_code="APPROVED",
                reviewed_head_sha=self.HEAD,
                exact_head_verified=True,
                blocking_count=0,
                review_provider="mock",
                review_model="mock-offline",
            )
            self.assertEqual(dec_mock.verdict, "FAIL")
            self.assertFalse(dec_mock.gate_passed)
            self.assertEqual(dec_mock.exit_code, expected_exit)

            # Even if configured_provider claims anthropic, tampered review_provider=mock fails closed.
            dec_spoof = evaluate_gate(
                mode=mode,
                configured_provider="anthropic",
                configured_model=VALID_MODEL,
                preflight_result="success",
                preflight_eligible=True,
                preflight_reason_code="ELIGIBLE",
                expected_head_sha=self.HEAD,
                review_result="success",
                review_verdict="PASS",
                review_reason_code="APPROVED",
                reviewed_head_sha=self.HEAD,
                exact_head_verified=True,
                blocking_count=0,
                review_provider="mock",
                review_model=VALID_MODEL,
            )
            self.assertEqual(dec_spoof.verdict, "FAIL")
            self.assertFalse(dec_spoof.gate_passed)
            self.assertEqual(dec_spoof.exit_code, expected_exit)

            dec_none = evaluate_gate(
                mode=mode,
                configured_provider="none",
                preflight_result="success",
                preflight_eligible=True,
                preflight_reason_code="ELIGIBLE",
                expected_head_sha=self.HEAD,
                expected_base_sha=self.BASE,
                review_result="success",
                review_verdict="PASS",
                review_reason_code="APPROVED",
                reviewed_head_sha=self.HEAD,
                reviewed_base_sha=self.BASE,
                exact_head_verified=True,
                blocking_count=0,
                review_provider="none",
                review_model="",
            )
            self.assertEqual(dec_none.verdict, "FAIL")
            self.assertFalse(dec_none.gate_passed)
            self.assertEqual(dec_none.reason_code, "PROVIDER_DISABLED")
            self.assertEqual(dec_none.exit_code, expected_exit)

    def test_missing_model_in_gate_for_anthropic_fails_closed(self) -> None:
        dec = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model="",
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertEqual(dec.reason_code, "MODEL_REQUIRED")
        self.assertFalse(dec.gate_passed)
        self.assertEqual(dec.exit_code, 1)

    def test_custom_registered_non_enforcing_provider_cannot_greenlight(self) -> None:
        class _DummyProvider:
            name = "shadow-custom"
            capabilities = ProviderCapabilities(
                name="shadow-custom",
                enforcement_capable=False,
                requires_model=False,
                requires_secret=False,
            )

            def review(self, request: ReviewRequest) -> ProviderResponse:
                return ProviderResponse(ok=True, raw_text="{}", reason_code="OK", reason_detail="ok")

        reg: ProviderRegistry = build_default_registry()
        reg.register(_DummyProvider.capabilities, lambda _k: _DummyProvider())

        dec = evaluate_gate(
            mode="enforce",
            configured_provider="shadow-custom",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="shadow-custom",
            review_model="",
            registry=reg,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertEqual(dec.reason_code, "PROVIDER_NOT_ENFORCEMENT_CAPABLE")
        self.assertEqual(dec.exit_code, 1)

    def test_report_only_fail_still_exits_zero(self) -> None:
        dec = evaluate_gate(
            mode="report-only",
            configured_provider="none",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="FAIL",
            review_reason_code="PROVIDER_DISABLED",
            reviewed_head_sha="",
            reviewed_base_sha="",
            exact_head_verified=False,
            blocking_count=0,
            review_provider="none",
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertFalse(dec.gate_passed)
        self.assertEqual(dec.exit_code, 0)
        self.assertEqual(dec.reason_code, "PROVIDER_DISABLED")

    def test_enforce_fail_exits_nonzero(self) -> None:
        dec = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="FAIL",
            review_reason_code="CHANGES_REQUESTED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertFalse(dec.gate_passed)
        self.assertEqual(dec.exit_code, 1)

    def test_invalid_mode_always_fails_closed(self) -> None:
        dec = evaluate_gate(
            mode="shadow",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertEqual(dec.reason_code, "INVALID_CONFIG")
        self.assertEqual(dec.exit_code, 1)

    def test_sha_mismatch_or_skipped_or_blocking_fails_closed(self) -> None:
        mismatch = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.OTHER,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(mismatch.verdict, "FAIL")
        self.assertEqual(mismatch.reason_code, "HEAD_SHA_MISMATCH_VERDICT")
        self.assertEqual(mismatch.exit_code, 1)

        base_mismatch = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.OTHER,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(base_mismatch.verdict, "FAIL")
        self.assertEqual(base_mismatch.reason_code, "BASE_SHA_MISMATCH_VERDICT")
        self.assertEqual(base_mismatch.exit_code, 1)

        missing_base = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha="",
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(missing_base.verdict, "FAIL")
        self.assertEqual(missing_base.reason_code, "INVALID_BASE_SHA")
        self.assertEqual(missing_base.exit_code, 1)

        skipped = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="skipped",
            review_verdict="",
            review_reason_code="",
            reviewed_head_sha="",
            reviewed_base_sha="",
            exact_head_verified=False,
            blocking_count=0,
            review_provider="",
            review_model="",
        )
        self.assertEqual(skipped.verdict, "FAIL")
        self.assertEqual(skipped.reason_code, "UPSTREAM_JOB_SKIPPED")
        self.assertEqual(skipped.exit_code, 1)

        blocking = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=1,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(blocking.verdict, "FAIL")
        self.assertEqual(blocking.reason_code, "BLOCKING_FINDINGS")
        self.assertEqual(blocking.exit_code, 1)

        negative_blocking = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=-1,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(negative_blocking.verdict, "FAIL")
        self.assertEqual(negative_blocking.reason_code, "MALFORMED_VERDICT")
        self.assertEqual(negative_blocking.exit_code, 1)

    def test_disabled_provider_preserves_stale_target_and_live_failures_fail_closed(self) -> None:
        for mode, expected_exit in (("report-only", 0), ("enforce", 1)):
            for rev_reason in (
                "HEAD_SHA_MISMATCH_PRE",
                "BASE_SHA_MISMATCH_PRE",
                "GITHUB_API_ERROR",
                "PR_NOT_OPEN",
                "DRAFT_PR",
                "OPT_IN_MISSING",
                "UNTRUSTED_FORK_PR",
                "PROVIDER_DISABLED",
            ):
                with self.subTest(mode=mode, reason=rev_reason):
                    dec = evaluate_gate(
                        mode=mode,
                        configured_provider="none",
                        preflight_result="success",
                        preflight_eligible=True,
                        preflight_reason_code="ELIGIBLE",
                        expected_head_sha=self.HEAD,
                        expected_base_sha=self.BASE,
                        review_result="success",
                        review_verdict="FAIL",
                        review_reason_code=rev_reason,
                        reviewed_head_sha="",
                        reviewed_base_sha="",
                        exact_head_verified=False,
                        blocking_count=0,
                        review_provider="none",
                        review_model="",
                    )
                    self.assertEqual(dec.verdict, "FAIL")
                    self.assertFalse(dec.gate_passed)
                    self.assertEqual(dec.reason_code, rev_reason)
                    self.assertEqual(dec.exit_code, expected_exit)
                    if rev_reason == "HEAD_SHA_MISMATCH_PRE":
                        self.assertIn(self.HEAD, dec.reason_detail)
                        self.assertIn("stale target", dec.reason_detail)
                    elif rev_reason == "BASE_SHA_MISMATCH_PRE":
                        self.assertIn(self.BASE, dec.reason_detail)
                        self.assertIn("stale target", dec.reason_detail)

            # Skipped or failed review jobs under provider='none' must not be masked as PROVIDER_DISABLED.
            for review_result, expected_code in (
                ("skipped", "UPSTREAM_JOB_SKIPPED"),
                ("failure", "UPSTREAM_JOB_FAILED"),
                ("cancelled", "UPSTREAM_JOB_FAILED"),
            ):
                with self.subTest(mode=mode, review_result=review_result):
                    dec = evaluate_gate(
                        mode=mode,
                        configured_provider="none",
                        preflight_result="success",
                        preflight_eligible=True,
                        preflight_reason_code="ELIGIBLE",
                        expected_head_sha=self.HEAD,
                        expected_base_sha=self.BASE,
                        review_result=review_result,
                        review_verdict="",
                        review_reason_code="",
                        reviewed_head_sha="",
                        reviewed_base_sha="",
                        exact_head_verified=False,
                        blocking_count=0,
                        review_provider="",
                        review_model="",
                    )
                    self.assertEqual(dec.verdict, "FAIL")
                    self.assertFalse(dec.gate_passed)
                    self.assertEqual(dec.reason_code, expected_code)
                    self.assertEqual(dec.exit_code, expected_exit)

            # Spoofed/missing review_provider or malformed/contradictory review outputs fail closed.
            for case_name, rev_provider, rev_verdict, rev_reason, expected_code in (
                ("missing_provider", "", "FAIL", "PROVIDER_DISABLED", "PROVIDER_MISMATCH"),
                ("spoofed_anthropic_pass", "anthropic", "PASS", "APPROVED", "PROVIDER_MISMATCH"),
                ("contradictory_fail_approved", "none", "FAIL", "APPROVED", "MALFORMED_VERDICT"),
                ("empty_fail_reason", "none", "FAIL", "", "MALFORMED_VERDICT"),
                ("empty_verdict", "none", "", "", "MALFORMED_VERDICT"),
                ("bogus_verdict", "none", "APPROVE", "APPROVED", "MALFORMED_VERDICT"),
            ):
                with self.subTest(mode=mode, case=case_name):
                    dec = evaluate_gate(
                        mode=mode,
                        configured_provider="none",
                        preflight_result="success",
                        preflight_eligible=True,
                        preflight_reason_code="ELIGIBLE",
                        expected_head_sha=self.HEAD,
                        expected_base_sha=self.BASE,
                        review_result="success",
                        review_verdict=rev_verdict,
                        review_reason_code=rev_reason,
                        reviewed_head_sha="",
                        reviewed_base_sha="",
                        exact_head_verified=False,
                        blocking_count=0,
                        review_provider=rev_provider,
                        review_model="",
                    )
                    self.assertEqual(dec.verdict, "FAIL")
                    self.assertFalse(dec.gate_passed)
                    self.assertEqual(dec.reason_code, expected_code)
                    self.assertEqual(dec.exit_code, expected_exit)

        # Contradictory FAIL + APPROVED is also rejected for enforcement-capable providers.
        contradictory_anthropic = evaluate_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=VALID_MODEL,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            expected_base_sha=self.BASE,
            review_result="success",
            review_verdict="FAIL",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            reviewed_base_sha=self.BASE,
            exact_head_verified=True,
            blocking_count=0,
            review_provider="anthropic",
            review_model=VALID_MODEL,
        )
        self.assertEqual(contradictory_anthropic.verdict, "FAIL")
        self.assertFalse(contradictory_anthropic.gate_passed)
        self.assertEqual(contradictory_anthropic.reason_code, "MALFORMED_VERDICT")
        self.assertEqual(contradictory_anthropic.exit_code, 1)

    def test_gate_fails_closed_on_upstream_failures_bad_shas_model_and_metadata_mismatches(self) -> None:
        base_pass_kwargs = {
            "mode": "enforce",
            "configured_provider": "anthropic",
            "configured_model": VALID_MODEL,
            "preflight_result": "success",
            "preflight_eligible": True,
            "preflight_reason_code": "ELIGIBLE",
            "expected_head_sha": self.HEAD,
            "expected_base_sha": self.BASE,
            "review_result": "success",
            "review_verdict": "PASS",
            "review_reason_code": "APPROVED",
            "reviewed_head_sha": self.HEAD,
            "reviewed_base_sha": self.BASE,
            "exact_head_verified": True,
            "blocking_count": 0,
            "review_provider": "anthropic",
            "review_model": VALID_MODEL,
        }

        for mode, expected_exit in (("enforce", 1), ("report-only", 0)):
            with self.subTest(unsupported_provider_mode=mode):
                dec = evaluate_gate(**{**base_pass_kwargs, "mode": mode, "configured_provider": "openai"})
                self.assertEqual(dec.verdict, "FAIL")
                self.assertFalse(dec.gate_passed)
                self.assertEqual(dec.reason_code, "INVALID_CONFIG")
                self.assertEqual(dec.exit_code, expected_exit)

        failure_cases = [
            ("preflight_failed_empty_reason", {"preflight_result": "failure", "preflight_reason_code": ""}, "UPSTREAM_JOB_FAILED"),
            ("preflight_failed_model_required", {"preflight_result": "failure", "preflight_reason_code": "MODEL_REQUIRED"}, "MODEL_REQUIRED"),
            ("preflight_ineligible_fork", {"preflight_eligible": False, "preflight_reason_code": "UNTRUSTED_FORK_PR"}, "UNTRUSTED_FORK_PR"),
            ("preflight_ineligible_empty", {"preflight_eligible": False, "preflight_reason_code": ""}, "PREFLIGHT_REJECTED"),
            ("invalid_expected_head_sha", {"expected_head_sha": "not-a-sha"}, "INVALID_HEAD_SHA"),
            ("equal_expected_shas", {"expected_base_sha": self.HEAD}, "EMPTY_DIFF"),
            ("review_failed", {"review_result": "failure"}, "UPSTREAM_JOB_FAILED"),
            ("review_cancelled", {"review_result": "cancelled"}, "UPSTREAM_JOB_FAILED"),
            ("exact_head_unverified", {"exact_head_verified": False}, "HEAD_SHA_MISMATCH_VERDICT"),
            ("model_mismatch", {"review_model": "claude-haiku-4-5-20251001"}, "MODEL_MISMATCH"),
            ("bad_preflight_reason_on_pass", {"preflight_reason_code": "OK"}, "MALFORMED_VERDICT"),
            ("bad_review_reason_on_pass", {"review_reason_code": "OK"}, "MALFORMED_VERDICT"),
            ("none_blocking_count", {"blocking_count": None}, "MALFORMED_VERDICT"),
            ("bool_blocking_count", {"blocking_count": True}, "MALFORMED_VERDICT"),
            ("fail_empty_reason_anthropic", {"review_verdict": "FAIL", "review_reason_code": ""}, "CHANGES_REQUESTED"),
        ]
        for label, overrides, expected_reason in failure_cases:
            with self.subTest(case=label):
                dec = evaluate_gate(**{**base_pass_kwargs, **overrides})
                self.assertEqual(dec.verdict, "FAIL")
                self.assertFalse(dec.gate_passed)
                self.assertEqual(dec.reason_code, expected_reason)
                self.assertEqual(dec.exit_code, 1)

        for post_reason, expected_sha in (
            ("HEAD_SHA_MISMATCH_POST", self.HEAD),
            ("BASE_SHA_MISMATCH_POST", self.BASE),
        ):
            with self.subTest(post_reason=post_reason):
                dec = evaluate_gate(
                    **{
                        **base_pass_kwargs,
                        "review_verdict": "FAIL",
                        "review_reason_code": post_reason,
                        "reviewed_head_sha": "",
                        "reviewed_base_sha": "",
                        "exact_head_verified": False,
                    }
                )
                self.assertEqual(dec.verdict, "FAIL")
                self.assertFalse(dec.gate_passed)
                self.assertEqual(dec.reason_code, post_reason)
                self.assertIn(expected_sha, dec.reason_detail)
                self.assertIn("stale target", dec.reason_detail)
                self.assertEqual(dec.exit_code, 1)

        ro_pass = evaluate_gate(**{**base_pass_kwargs, "mode": "report-only"})
        self.assertEqual(ro_pass.verdict, "PASS")
        self.assertTrue(ro_pass.gate_passed)
        self.assertEqual(ro_pass.reason_code, "APPROVED")
        self.assertEqual(ro_pass.exit_code, 0)


if __name__ == "__main__":
    unittest.main()
