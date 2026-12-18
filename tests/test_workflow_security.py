"""Static security audit & offline workflow-path execution tests for all workflows and examples."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from claude_review_gate.cli import main as cli_main
from claude_review_gate.comment import GitHubCommentClient
from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.integrity import compute_engine_digest
from claude_review_gate.models import GateConfig, TRUSTED_ENGINE_REPOSITORY
from claude_review_gate.provider import AnthropicProvider
from claude_review_gate.runner import (
    build_review_comment_payload_b64,
    finalize_gate_comment_payload_b64,
    run_gate,
    run_preflight,
    run_publish_comment,
    run_review,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
REUSABLE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-gate.yml"
COMMENT_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-comment.yml"
SMOKE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "consumer-smoke.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "policy-tests.yml"
ENGINE_ACTION = REPO_ROOT / ".github" / "actions" / "engine" / "action.yml"
EXAMPLE_REPORT_ONLY = REPO_ROOT / "examples" / "caller-report-only.yml"
EXAMPLE_ENFORCED = REPO_ROOT / "examples" / "caller-enforced-gate.yml"
EXAMPLE_WITH_COMMENT = REPO_ROOT / "examples" / "caller-with-optional-comment.yml"
RULESET_TEMPLATE = REPO_ROOT / "examples" / "ruleset-auto-merge-reference.json"

ALL_WORKFLOW_FILES = (
    REUSABLE_WORKFLOW,
    COMMENT_WORKFLOW,
    CI_WORKFLOW,
    SMOKE_WORKFLOW,
    EXAMPLE_REPORT_ONLY,
    EXAMPLE_ENFORCED,
    EXAMPLE_WITH_COMMENT,
)
READ_ONLY_WORKFLOW_FILES = (
    REUSABLE_WORKFLOW,
    CI_WORKFLOW,
    SMOKE_WORKFLOW,
    EXAMPLE_REPORT_ONLY,
    EXAMPLE_ENFORCED,
)

SHA_PINNED_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
TRUSTED_ENGINE_USES_RE = re.compile(
    rf"^{re.escape(TRUSTED_ENGINE_REPOSITORY)}/\.github/actions/engine@([0-9a-f]{{40}})$"
)
CALLER_PIN_RE = re.compile(
    rf"^{re.escape(TRUSTED_ENGINE_REPOSITORY)}/\.github/workflows/"
    r"(claude-review-gate|claude-review-comment)\.yml@([0-9a-f]{40})$"
)
INLINE_EXPR_RE = re.compile(r"\$\{\{")
VALID_MODEL = "claude-sonnet-4-5-20250929"


def _load_yaml(path: Path) -> dict:
    """Parse YAML via PyYAML if installed, otherwise Ruby Psych YAML.safe_load."""
    try:
        import yaml  # type: ignore

        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except ModuleNotFoundError:
        proc = subprocess.run(
            [
                "ruby",
                "-ryaml",
                "-rjson",
                "-e",
                "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), permitted_classes: [], aliases: true))",
                str(path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return json.loads(proc.stdout)


def _non_comment_text(path: Path) -> str:
    return "\n".join(
        line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")
    )


class TestWorkflowSecurityAudit(unittest.TestCase):
    def test_all_yaml_and_json_files_parse_cleanly(self) -> None:
        for path in (*ALL_WORKFLOW_FILES, ENGINE_ACTION):
            parsed = _load_yaml(path)
            self.assertIsInstance(parsed, dict, f"{path} must parse to a mapping")
        ruleset = json.loads(RULESET_TEMPLATE.read_text(encoding="utf-8"))
        self.assertIsInstance(ruleset, dict)

    def test_no_untrusted_triggers_caller_trust_root_overrides_or_merge_commands(self) -> None:
        forbidden_tokens = (
            "pull_request_target",
            "secrets: inherit",
            "gh pr merge",
            "enablePullRequestAutoMerge",
            "write-all",
            "github.workflow_ref",
            "github.workflow_sha",
            "gate_ref_override",
        )
        for wf in (*ALL_WORKFLOW_FILES, ENGINE_ACTION):
            data = _load_yaml(wf)
            on_block = data.get("on") or data.get("true") or data.get(True) or {}
            if isinstance(on_block, dict):
                self.assertNotIn(
                    "pull_request_target",
                    on_block,
                    f"{wf.name} must not trigger on pull_request_target",
                )
            text = _non_comment_text(wf)
            for token in forbidden_tokens:
                self.assertNotIn(token, text, f"Forbidden token {token!r} found in {wf.name}")

    def test_reusable_workflows_never_checkout_caller_code(self) -> None:
        for wf in (REUSABLE_WORKFLOW, COMMENT_WORKFLOW):
            text = _non_comment_text(wf)
            self.assertNotIn("actions/checkout", text, f"{wf.name} must never checkout caller code")

    def test_permissions_minimal_read_only_core_and_isolated_comment_write(self) -> None:
        write_levels = {"write", "admin"}
        for wf in ALL_WORKFLOW_FILES:
            data = _load_yaml(wf)
            self.assertEqual(
                data.get("permissions"),
                {},
                f"{wf.name} must define top-level permissions: {{}}",
            )
            jobs = data.get("jobs", {})
            self.assertIsInstance(jobs, dict)
            for job_name, job in jobs.items():
                perms = job.get("permissions")
                self.assertIsInstance(
                    perms, dict, f"{wf.name} job {job_name!r} must declare explicit permissions"
                )
                if wf in READ_ONLY_WORKFLOW_FILES:
                    for scope, level in perms.items():
                        self.assertNotIn(
                            str(level).lower(),
                            write_levels,
                            f"Read-only {wf.name} job {job_name!r} grants forbidden {scope}: {level}",
                        )
                else:
                    # Comment workflow / optional comment caller: ONLY publish-comment may request
                    # pull-requests: write, and ZERO other write scopes are allowed.
                    if job_name == "publish-comment":
                        self.assertEqual(
                            perms,
                            {"contents": "read", "pull-requests": "write"},
                            f"{wf.name} publish-comment may only resolve the private action and write PR comments",
                        )
                    else:
                        for scope, level in perms.items():
                            self.assertNotIn(
                                str(level).lower(),
                                write_levels,
                                f"{wf.name} non-comment job {job_name!r} grants forbidden {scope}: {level}",
                            )

    def test_approvabot_workflows_keep_review_and_publish_privileges_apart(self) -> None:
        workflows = REPO_ROOT / ".github" / "workflows"
        local = _load_yaml(workflows / "approvabot-pr.yml")
        self.assertEqual(local["permissions"], {})
        self.assertEqual(set(local["jobs"]), {"report", "publish"})
        report, publish = local["jobs"]["report"], local["jobs"]["publish"]
        self.assertEqual(
            report["permissions"], {"contents": "read", "pull-requests": "read", "id-token": "write"}
        )
        self.assertEqual(publish["permissions"], {"contents": "read", "pull-requests": "write"})
        # The job that can write runs only the reviewed inline script, with no checkout.
        self.assertEqual([step.get("uses") for step in publish["steps"]], [None])
        self.assertNotIn("${{", publish["steps"][0]["run"])
        compile(publish["steps"][0]["run"], "<publisher>", "exec")
        for step in report["steps"]:
            if "uses" in step:
                self.assertRegex(step["uses"], SHA_PINNED_RE)
                self.assertIs(step["with"]["persist-credentials"], False)
        pins = [step["with"]["ref"] for step in report["steps"] if "with" in step]
        self.assertEqual(pins[0], "${{ github.workflow_sha }}")
        self.assertRegex(pins[1], r"^[0-9a-f]{40}$")

        advisory = _load_yaml(workflows / "approvabot-advisory.yml")
        self.assertEqual(advisory["permissions"], {})
        for job in advisory["jobs"].values():
            self.assertRegex(job["uses"], CALLER_PIN_RE)
            self.assertNotIn("write", job["permissions"].values())

    def test_all_uses_pinned_and_checkout_hardened(self) -> None:
        for wf in ALL_WORKFLOW_FILES:
            data = _load_yaml(wf)
            for job_name, job in data.get("jobs", {}).items():
                job_uses = job.get("uses")
                if job_uses:
                    self.assertRegex(
                        job_uses, CALLER_PIN_RE,
                        f"{wf.name} job {job_name!r} uses unpinned/untrusted ref {job_uses!r}",
                    )
                for step in job.get("steps", []):
                    uses = step.get("uses")
                    if uses:
                        self.assertTrue(
                            SHA_PINNED_RE.fullmatch(uses),
                            f"{wf.name} job {job_name!r} step uses unpinned ref {uses!r}",
                        )
                        if uses.startswith("actions/checkout@"):
                            with_cfg = step.get("with", {})
                            self.assertIs(with_cfg.get("persist-credentials"), False)
                            self.assertIs(with_cfg.get("submodules"), False)

    def test_consumer_smoke_and_examples_pin_the_current_reusable_workflows(self) -> None:
        pins = set()
        for path in (SMOKE_WORKFLOW, EXAMPLE_REPORT_ONLY, EXAMPLE_ENFORCED, EXAMPLE_WITH_COMMENT):
            for name, job in _load_yaml(path)["jobs"].items():
                if path == SMOKE_WORKFLOW and name == "verify":
                    continue
                pin = CALLER_PIN_RE.fullmatch(job["uses"])
                self.assertIsNotNone(pin)
                workflow, sha = pin.groups()
                expected = "claude-review-comment" if name == "publish-comment" else "claude-review-gate"
                self.assertEqual(workflow, expected)
                pins.add(sha)
        self.assertEqual(len(pins), 1)
        smoke = _load_yaml(SMOKE_WORKFLOW)["jobs"]["report"]
        self.assertEqual(smoke["with"]["mode"], "report-only")
        self.assertEqual(smoke["with"]["provider"], "none")
        self.assertNotIn("secrets", smoke)
        git_dir = REPO_ROOT / ".git"
        if git_dir.exists() and not (git_dir / "shallow").exists():
            sha = pins.pop()
            anc = subprocess.run(
                ["git", "merge-base", "--is-ancestor", sha, "HEAD"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                anc.returncode,
                0,
                f"Workflow pin {sha} is not a reachable ancestor of HEAD",
            )
            for path in (REUSABLE_WORKFLOW, COMMENT_WORKFLOW):
                pinned = subprocess.check_output(
                    ["git", "show", f"{sha}:{path.relative_to(REPO_ROOT).as_posix()}"],
                    cwd=REPO_ROOT,
                )
                self.assertEqual(pinned, path.read_bytes(), f"Refresh the consumer pin for {path.name}")

        # Verify consumer smoke validates both head and base SHAs against the PR event.
        smoke_verify_env = _load_yaml(SMOKE_WORKFLOW)["jobs"]["verify"]["steps"][0]["env"]
        self.assertEqual(smoke_verify_env["EXPECTED"], "${{ github.event.pull_request.head.sha }}")
        self.assertEqual(smoke_verify_env["ACTUAL"], "${{ needs.report.outputs.expected_head_sha }}")
        self.assertEqual(smoke_verify_env["EXPECTED_BASE"], "${{ github.event.pull_request.base.sha }}")
        self.assertEqual(smoke_verify_env["ACTUAL_BASE"], "${{ needs.report.outputs.expected_base_sha }}")

    def test_no_expression_interpolation_in_run_blocks(self) -> None:
        for wf in ALL_WORKFLOW_FILES:
            data = _load_yaml(wf)
            for job_name, job in data.get("jobs", {}).items():
                for step in job.get("steps", []):
                    run_cmd = step.get("run")
                    if isinstance(run_cmd, str):
                        self.assertIsNone(
                            INLINE_EXPR_RE.search(run_cmd),
                            f"{wf.name} job {job_name!r} has unsafe ${{{{ }}}} inside run:",
                        )
        action_data = _load_yaml(ENGINE_ACTION)
        for step in action_data.get("runs", {}).get("steps", []):
            run_cmd = step.get("run")
            if isinstance(run_cmd, str):
                self.assertIsNone(
                    INLINE_EXPR_RE.search(run_cmd),
                    "engine action.yml has unsafe ${{ }} inside run:",
                )

    def test_reusable_workflows_pin_verified_immutable_engine_sha_and_digest(self) -> None:
        expected_digest = compute_engine_digest(REPO_ROOT / "src" / "claude_review_gate")
        pinned_shas: set[str] = set()

        for wf_path in (REUSABLE_WORKFLOW, COMMENT_WORKFLOW):
            data = _load_yaml(wf_path)
            for job_name, job in data["jobs"].items():
                steps = job.get("steps", [])
                self.assertEqual(len(steps), 1, f"{wf_path.name} job {job_name} should run single engine step")
                step = steps[0]
                uses = str(step.get("uses") or "")
                m = TRUSTED_ENGINE_USES_RE.fullmatch(uses)
                self.assertIsNotNone(
                    m,
                    f"{wf_path.name} job {job_name} must pin trusted engine action SHA, got {uses!r}",
                )
                assert m is not None
                sha = m.group(1)
                pinned_shas.add(sha)

                with_cfg = step.get("with", {})
                self.assertEqual(with_cfg.get("expected_engine_sha"), sha)
                self.assertEqual(
                    with_cfg.get("expected_engine_digest"),
                    expected_digest,
                    f"{wf_path.name} job {job_name} engine digest is out of sync with src/claude_review_gate",
                )

        # All reusable workflow jobs must pin the exact same single immutable engine SHA.
        self.assertEqual(len(pinned_shas), 1, f"Inconsistent engine SHAs across workflows: {pinned_shas}")
        engine_sha = next(iter(pinned_shas))

        # Verify against git history when full history is present (non-shallow checkout).
        git_dir = REPO_ROOT / ".git"
        if git_dir.exists() and not (git_dir / "shallow").exists():
            cat_proc = subprocess.run(
                ["git", "cat-file", "-t", engine_sha],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                cat_proc.returncode,
                0,
                f"Pinned engine SHA {engine_sha} does not exist in local git history",
            )
            self.assertEqual(cat_proc.stdout.strip(), "commit")

            anc_head = subprocess.run(
                ["git", "merge-base", "--is-ancestor", engine_sha, "HEAD"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                anc_head.returncode,
                0,
                f"Pinned engine SHA {engine_sha} is not a reachable ancestor of HEAD",
            )

            diff_proc = subprocess.run(
                [
                    "git",
                    "diff",
                    "--name-only",
                    engine_sha,
                    "HEAD",
                    "--",
                    "src/claude_review_gate",
                    ".github/actions/engine",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(
                diff_proc.stdout.strip(),
                "",
                f"Engine files changed since pinned commit {engine_sha}: {diff_proc.stdout}",
            )

    def test_reusable_workflow_defaults_explicit_model_and_secret_isolation(self) -> None:
        wf = _load_yaml(REUSABLE_WORKFLOW)
        on_block = wf.get("on") or wf.get("true") or wf.get(True)
        inputs = on_block["workflow_call"]["inputs"]
        self.assertEqual(inputs["mode"]["default"], "report-only")
        self.assertEqual(inputs["opt_in_mode"]["default"], "label")
        self.assertEqual(inputs["opt_in_label"]["default"], "claude-review")
        self.assertEqual(inputs["provider"]["default"], "none")
        # Require explicit model (no hardcoded Claude model default).
        self.assertEqual(inputs["model"]["default"], "")
        self.assertEqual(inputs["allowed_associations"]["default"], "OWNER,MEMBER,COLLABORATOR")
        self.assertIs(inputs["allow_draft"]["default"], False)
        self.assertNotIn("gate_ref_override", inputs)

        jobs = wf["jobs"]
        self.assertEqual(jobs["preflight"]["permissions"], {"contents": "read"})
        self.assertEqual(jobs["gate"]["permissions"], {"contents": "read"})
        self.assertEqual(jobs["gate"]["if"], "always()")

        # Preflight and gate must never reference secrets.
        self.assertNotIn("secrets.", json.dumps(jobs["preflight"]))
        self.assertNotIn("secrets.", json.dumps(jobs["gate"]))

        # Review must gate on preflight eligibility and expose API key only for provider == 'anthropic'.
        self.assertEqual(jobs["review"]["if"], "needs.preflight.outputs.eligible == 'true'")
        review_env = jobs["review"]["steps"][0]["env"]
        self.assertIn("inputs.provider == 'anthropic'", review_env["ANTHROPIC_API_KEY"])

        # Gate must pass configured provider, model, and exact head+base SHAs.
        gate_env = jobs["gate"]["steps"][0]["env"]
        self.assertEqual(gate_env["CLAUDE_GATE_PROVIDER"], "${{ inputs.provider }}")
        self.assertEqual(gate_env["CLAUDE_GATE_MODEL"], "${{ inputs.model }}")
        self.assertEqual(gate_env["EXPECTED_HEAD_SHA"], "${{ needs.preflight.outputs.head_sha }}")
        self.assertEqual(gate_env["EXPECTED_BASE_SHA"], "${{ needs.preflight.outputs.base_sha }}")
        self.assertEqual(gate_env["REVIEWED_HEAD_SHA"], "${{ needs.review.outputs.reviewed_head_sha }}")
        self.assertEqual(gate_env["REVIEWED_BASE_SHA"], "${{ needs.review.outputs.reviewed_base_sha }}")
        self.assertEqual(gate_env["BLOCKING_COUNT"], "${{ needs.review.outputs.blocking_count }}")
        self.assertEqual(gate_env["REVIEW_PROVIDER"], "${{ needs.review.outputs.provider }}")
        self.assertEqual(gate_env["REVIEW_MODEL"], "${{ needs.review.outputs.model }}")

        # Reusable workflow must export exact head and base SHAs and engine action must forward them.
        wf_outputs = on_block["workflow_call"]["outputs"]
        self.assertEqual(wf_outputs["expected_base_sha"]["value"], "${{ jobs.gate.outputs.expected_base_sha }}")
        self.assertEqual(wf_outputs["reviewed_base_sha"]["value"], "${{ jobs.gate.outputs.reviewed_base_sha }}")
        action_outputs = _load_yaml(ENGINE_ACTION)["outputs"]
        self.assertIn("expected_base_sha", action_outputs)
        self.assertIn("reviewed_base_sha", action_outputs)

        # Separate comment workflow must default publish_comment=false and declare ZERO secrets.
        cwf = _load_yaml(COMMENT_WORKFLOW)
        c_on = cwf.get("on") or cwf.get("true") or cwf.get(True)
        self.assertIs(c_on["workflow_call"]["inputs"]["publish_comment"]["default"], False)
        self.assertNotIn("secrets", c_on["workflow_call"])
        self.assertNotIn("secrets.", json.dumps(cwf["jobs"]))

    def test_only_enforcement_can_emit_required_review_context(self) -> None:
        decision = _load_yaml(REUSABLE_WORKFLOW)["jobs"]["gate"]
        self.assertEqual(decision["name"], "${{ inputs.mode == 'enforce' && 'gate' || 'report' }}")
        enforced = _load_yaml(EXAMPLE_ENFORCED)["jobs"]
        # Consumers must keep their own required CI. A placeholder cannot replace it.
        self.assertEqual(set(enforced), {"claude-review"})
        required = enforced["claude-review"]
        self.assertEqual(required["name"], "claude-review")
        self.assertEqual(required["with"]["mode"], "enforce")
        self.assertNotIn("if", required)
        for path in (EXAMPLE_REPORT_ONLY, EXAMPLE_WITH_COMMENT):
            advisory = _load_yaml(path)["jobs"]["claude-review"]
            self.assertEqual(advisory["with"]["mode"], "report-only")
            self.assertNotEqual(advisory["name"], required["name"])
        for path in (EXAMPLE_ENFORCED, EXAMPLE_REPORT_ONLY, EXAMPLE_WITH_COMMENT):
            caller = _load_yaml(path)
            events = caller.get("on") or caller.get("true") or caller.get(True)
            self.assertIn("synchronize", events["pull_request"]["types"])
            self.assertIs(caller["concurrency"]["cancel-in-progress"], True)
            self.assertIn("github.event.pull_request.number", caller["concurrency"]["group"])

    def test_ruleset_preserves_human_reviews_and_protected_native_auto_merge(self) -> None:
        ruleset = json.loads(RULESET_TEMPLATE.read_text(encoding="utf-8"))
        rules_by_type = {r["type"]: r for r in ruleset["rules"]}
        pr_params = rules_by_type["pull_request"]["parameters"]
        self.assertGreaterEqual(pr_params["required_approving_review_count"], 1)
        self.assertIs(pr_params["dismiss_stale_reviews_on_push"], True)
        self.assertIs(pr_params["require_code_owner_review"], True)
        self.assertIs(pr_params["require_last_push_approval"], True)
        self.assertIs(pr_params["required_review_thread_resolution"], True)

        checks_params = rules_by_type["required_status_checks"]["parameters"]
        self.assertIs(checks_params["strict_required_status_checks_policy"], True)
        contexts = {item["context"] for item in checks_params["required_status_checks"]}
        self.assertIn("ci", contexts)
        self.assertIn("claude-review / gate", contexts)

    def test_jactionlint_validates_all_workflows_action_and_examples_when_available(self) -> None:
        jactionlint_bin = shutil.which("jactionlint")
        if not jactionlint_bin:
            self.skipTest("jactionlint not installed on PATH")

        proc = subprocess.run(
            [jactionlint_bin, "--strict-exit"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"jactionlint failed:\n{proc.stdout}\n{proc.stderr}")

        ex_proc = subprocess.run(
            [
                jactionlint_bin,
                "--strict-exit",
                str(EXAMPLE_REPORT_ONLY),
                str(EXAMPLE_ENFORCED),
                str(EXAMPLE_WITH_COMMENT),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            ex_proc.returncode,
            0,
            f"jactionlint failed on examples:\n{ex_proc.stdout}\n{ex_proc.stderr}",
        )


class TestWorkflowPathsEndToEnd(unittest.TestCase):
    """Simulate full reusable workflow job graphs (preflight -> review -> gate -> comment) offline."""

    def setUp(self) -> None:
        self.same_repo_event = json.loads(
            (FIXTURES_DIR / "pr_same_repo_opted_in.json").read_text(encoding="utf-8")
        )
        self.fork_event = json.loads(
            (FIXTURES_DIR / "pr_fork_untrusted.json").read_text(encoding="utf-8")
        )
        self.compare_diff = json.loads(
            (FIXTURES_DIR / "sample_compare_diff.json").read_text(encoding="utf-8")
        )

    def _gh_opener(self, pr_obj: dict):
        def _open(req, timeout):
            assert req.get_method() == "GET"
            if "/pulls/" in req.full_url:
                return 200, json.dumps(pr_obj).encode("utf-8")
            if "/compare/" in req.full_url:
                return 200, json.dumps(self.compare_diff).encode("utf-8")
            raise AssertionError(req.full_url)

        return _open

    def test_workflow_path_enforced_pass_and_optional_deduped_comment(self) -> None:
        pr_obj = self.same_repo_event["pull_request"]
        head_sha = pr_obj["head"]["sha"]
        base_sha = pr_obj["base"]["sha"]
        cfg = GateConfig(mode="enforce", provider="anthropic", model=VALID_MODEL)

        # 1. preflight
        pf, _ = run_preflight(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.same_repo_event,
            config=cfg,
        )
        self.assertTrue(pf.eligible)

        # 2. review (offline Anthropic response with verified low-severity evidence)
        def _anthropic_ok(req, timeout):
            body = {
                "type": "message",
                "role": "assistant",
                "model": VALID_MODEL,
                "stop_reason": "end_turn",
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "schema_version": "1.0",
                                "defensive_review_only": True,
                                "reviewed_head_sha": head_sha,
                                "verdict": "PASS",
                                "summary": "Validation bounds look safe.",
                                "findings": [
                                    {
                                        "severity": "low",
                                        "category": "maintainability",
                                        "file": "src/parser.py",
                                        "line": 12,
                                        "side": "RIGHT",
                                        "title": "Include numeric range in error",
                                        "evidence": 'raise ValueError("out of range")',
                                        "description": "Error string could show range.",
                                        "recommendation": "Include 0..1000 in ValueError message.",
                                    }
                                ],
                            }
                        ),
                    }
                ],
            }
            return 200, json.dumps(body).encode("utf-8")

        verdict = run_review(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.same_repo_event,
            config=cfg,
            github_client=GitHubReadOnlyClient("ghs_ro", opener=self._gh_opener(pr_obj)),
            provider=AnthropicProvider(api_key="sk-ant-offline", opener=_anthropic_ok),
        )
        self.assertEqual(verdict.verdict, "PASS")
        rev_b64 = build_review_comment_payload_b64(
            verdict,
            expected_head_sha=head_sha,
            expected_base_sha=base_sha,
            enforcement_mode=cfg.mode,
        )

        # 3. gate
        dec = run_gate(
            mode=cfg.mode,
            configured_provider=cfg.provider,
            configured_model=cfg.model,
            preflight_result="success",
            preflight_eligible=pf.eligible,
            preflight_reason_code=pf.reason_code,
            expected_head_sha=pf.head_sha,
            expected_base_sha=pf.base_sha,
            review_result="success",
            review_verdict=verdict.verdict,
            review_reason_code=verdict.reason_code,
            reviewed_head_sha=verdict.reviewed_head_sha,
            reviewed_base_sha=verdict.base_sha,
            exact_head_verified=verdict.exact_head_verified,
            blocking_count=verdict.blocking_count,
            review_provider=verdict.provider,
            review_model=verdict.model,
        )
        self.assertTrue(dec.gate_passed)
        self.assertEqual(dec.exit_code, 0)
        final_b64 = finalize_gate_comment_payload_b64(
            decision=dec,
            preflight_eligible=pf.eligible,
            repository="acme/widget",
            pr_number=42,
            review_comment_payload_b64=rev_b64,
        )
        self.assertTrue(final_b64)

        # 4. separate optional comment publisher (with unrelated bot & quoted marker present)
        stored_comments: list[dict] = [
            {
                "id": 99,
                "body": "<!-- claude-review-gate:summary:v1 repo=acme/widget pr=42 -->\nOther bot",
                "user": {"login": "other-bot[bot]", "type": "Bot"},
            },
            {
                "id": 100,
                "body": "> <!-- claude-review-gate:summary:v1 repo=acme/widget pr=42 -->\nQuoted",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
            },
        ]

        def _comment_opener(req, timeout):
            method = req.get_method()
            if method == "GET" and "/pulls/" in req.full_url:
                return 200, json.dumps(pr_obj).encode("utf-8")
            if method == "GET" and "/comments" in req.full_url:
                return 200, json.dumps(stored_comments).encode("utf-8")
            if method == "POST" and "/comments" in req.full_url:
                body = json.loads(req.data.decode("utf-8"))["body"]
                stored_comments.append(
                    {
                        "id": 501,
                        "body": body,
                        "user": {"login": "github-actions[bot]", "type": "Bot"},
                        "performed_via_github_app": {"slug": "github-actions"},
                    }
                )
                return 201, json.dumps({"id": 501}).encode("utf-8")
            raise AssertionError(f"{method} {req.full_url}")

        pub = run_publish_comment(
            publish_enabled=True,
            comment_payload_b64=final_b64,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.same_repo_event,
            trust_config=cfg,
            comment_client=GitHubCommentClient("ghs_cmt", opener=_comment_opener),
        )
        self.assertEqual(pub.action, "created")
        self.assertEqual(pub.comment_id, 501)

        # 5. Same head with changed live base SHA skips comment write cleanly.
        drifted_base_pr = json.loads(json.dumps(pr_obj))
        drifted_base_pr["base"]["sha"] = "9" * 40
        pub_stale_base = run_publish_comment(
            publish_enabled=True,
            comment_payload_b64=final_b64,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.same_repo_event,
            trust_config=cfg,
            comment_client=GitHubCommentClient(
                "ghs_cmt",
                opener=lambda req, timeout: (200, json.dumps(drifted_base_pr).encode("utf-8")),
            ),
        )
        self.assertEqual(pub_stale_base.action, "skipped")
        self.assertEqual(pub_stale_base.reason_code, "STALE_BASE_SKIPPED")

    def test_workflow_path_fork_pr_skips_review_and_emits_no_comment_payload(self) -> None:
        cfg = GateConfig(mode="enforce", provider="anthropic", model=VALID_MODEL)
        pf, _ = run_preflight(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.fork_event,
            config=cfg,
        )
        self.assertFalse(pf.eligible)
        self.assertEqual(pf.reason_code, "UNTRUSTED_FORK_PR")

        dec = run_gate(
            mode=cfg.mode,
            configured_provider=cfg.provider,
            configured_model=cfg.model,
            preflight_result="success",
            preflight_eligible=pf.eligible,
            preflight_reason_code=pf.reason_code,
            expected_head_sha=pf.head_sha,
            expected_base_sha=pf.base_sha,
            review_result="skipped",
            review_verdict="",
            review_reason_code="",
            reviewed_head_sha="",
            reviewed_base_sha="",
            exact_head_verified=False,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertEqual(dec.reason_code, "UNTRUSTED_FORK_PR")
        self.assertEqual(dec.exit_code, 1)

        final_b64 = finalize_gate_comment_payload_b64(
            decision=dec,
            preflight_eligible=pf.eligible,
            repository="acme/widget",
            pr_number=99,
            review_comment_payload_b64="",
        )
        self.assertEqual(final_b64, "")

    def test_workflow_path_cli_rejects_mock_and_missing_model_in_enforce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            event_file = tmp_path / "event.json"
            event_file.write_text(json.dumps(self.same_repo_event), encoding="utf-8")

            for provider, model, expected_reason in (
                ("mock", "", "MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE"),
                ("anthropic", "", "MODEL_REQUIRED"),
            ):
                pf_out = tmp_path / f"pf_{provider}.txt"
                gate_out = tmp_path / f"gate_{provider}.txt"
                summary = tmp_path / f"sum_{provider}.md"

                pf_env = {
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REPOSITORY": "acme/widget",
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_OUTPUT": str(pf_out),
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "CLAUDE_GATE_MODE": "enforce",
                    "CLAUDE_GATE_PROVIDER": provider,
                    "CLAUDE_GATE_MODEL": model,
                }
                with mock.patch.dict(os.environ, pf_env, clear=False):
                    self.assertEqual(cli_main(["preflight"]), 1)

                pf_kv = dict(
                    line.split("=", 1) for line in pf_out.read_text(encoding="utf-8").splitlines()
                )
                self.assertEqual(pf_kv["eligible"], "false")
                self.assertEqual(pf_kv["reason_code"], expected_reason)

                gate_env = {
                    "GITHUB_OUTPUT": str(gate_out),
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "CLAUDE_GATE_MODE": "enforce",
                    "CLAUDE_GATE_PROVIDER": provider,
                    "PR_REPOSITORY": pf_kv["repository"],
                    "PR_NUMBER": pf_kv["pr_number"],
                    "PREFLIGHT_RESULT": "failure",
                    "PREFLIGHT_ELIGIBLE": pf_kv["eligible"],
                    "PREFLIGHT_REASON_CODE": pf_kv["reason_code"],
                    "EXPECTED_HEAD_SHA": pf_kv["head_sha"],
                    "EXPECTED_BASE_SHA": pf_kv["base_sha"],
                    "REVIEW_RESULT": "skipped",
                    "REVIEW_VERDICT": "",
                    "REVIEW_REASON_CODE": "",
                    "REVIEWED_HEAD_SHA": "",
                    "REVIEWED_BASE_SHA": "",
                    "EXACT_HEAD_VERIFIED": "false",
                    "BLOCKING_COUNT": "0",
                    "REVIEW_PROVIDER": "",
                    "REVIEW_MODEL": "",
                    "REVIEW_COMMENT_PAYLOAD_B64": "",
                }
                with mock.patch.dict(os.environ, gate_env, clear=False):
                    self.assertEqual(cli_main(["gate"]), 1)

                gate_kv = dict(
                    line.split("=", 1) for line in gate_out.read_text(encoding="utf-8").splitlines()
                )
                self.assertEqual(gate_kv["verdict"], "FAIL")
                self.assertEqual(gate_kv["gate_passed"], "false")
                self.assertEqual(gate_kv["reason_code"], expected_reason)

    def test_workflow_path_report_only_disabled_provider_retains_stale_target_reasons(self) -> None:
        pr_obj = self.same_repo_event["pull_request"]
        cfg = GateConfig(mode="report-only", provider="none", model="")

        pf, _ = run_preflight(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.same_repo_event,
            config=cfg,
        )
        self.assertTrue(pf.eligible)

        stale_head = json.loads(json.dumps(pr_obj))
        stale_head["head"]["sha"] = "d" * 40
        stale_base = json.loads(json.dumps(pr_obj))
        stale_base["base"]["sha"] = "9" * 40

        for label, live_pr, expected_reason in (
            ("fresh_target", pr_obj, "PROVIDER_DISABLED"),
            ("stale_head", stale_head, "HEAD_SHA_MISMATCH_PRE"),
            ("stale_base", stale_base, "BASE_SHA_MISMATCH_PRE"),
        ):
            with self.subTest(case=label):
                verdict = run_review(
                    event_name="pull_request",
                    repository="acme/widget",
                    event_payload=self.same_repo_event,
                    config=cfg,
                    github_client=GitHubReadOnlyClient("ghs_ro", opener=self._gh_opener(live_pr)),
                )
                self.assertEqual(verdict.verdict, "FAIL")
                self.assertEqual(verdict.reason_code, expected_reason)
                self.assertEqual(verdict.reviewed_head_sha, "")
                self.assertFalse(verdict.exact_head_verified)

                dec = run_gate(
                    mode=cfg.mode,
                    configured_provider=cfg.provider,
                    configured_model=cfg.model,
                    preflight_result="success",
                    preflight_eligible=pf.eligible,
                    preflight_reason_code=pf.reason_code,
                    expected_head_sha=pf.head_sha,
                    expected_base_sha=pf.base_sha,
                    review_result="success",
                    review_verdict=verdict.verdict,
                    review_reason_code=verdict.reason_code,
                    reviewed_head_sha=verdict.reviewed_head_sha,
                    reviewed_base_sha=verdict.base_sha if verdict.exact_head_verified else "",
                    exact_head_verified=verdict.exact_head_verified,
                    blocking_count=verdict.blocking_count,
                    review_provider=verdict.provider,
                    review_model=verdict.model,
                )
                self.assertEqual(dec.verdict, "FAIL")
                self.assertFalse(dec.gate_passed)
                self.assertEqual(dec.exit_code, 0)
                self.assertEqual(dec.reason_code, expected_reason)
                self.assertEqual(dec.reviewed_head_sha, "")
                self.assertEqual(dec.reviewed_base_sha, "")


if __name__ == "__main__":
    unittest.main()
