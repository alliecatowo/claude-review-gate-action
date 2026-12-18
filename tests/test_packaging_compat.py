"""Offline packaging, Python-compatibility and CI-coverage guards for the public action.

The engine runs as ``python3 -I`` on whatever runner image a *consumer* picks, with only
``src`` on ``sys.path`` and no installed dependencies. CI itself only exercises the
runner's system Python, so these static checks keep the declared ``requires-python``
floor, the stdlib-only packaging contract and the composite-action trust checks honest.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = REPO_ROOT / "pyproject.toml"
PACKAGE_DIR = REPO_ROOT / "src" / "claude_review_gate"
CLI_SOURCE = PACKAGE_DIR / "cli.py"
ENGINE_ACTION = REPO_ROOT / ".github" / "actions" / "engine" / "action.yml"
REUSABLE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-gate.yml"
COMMENT_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-comment.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "policy-tests.yml"
APPROVABOT_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "approvabot-pr.yml"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
PACKAGE_NAME = "claude_review_gate"
TRUSTED_REPO = "alliecatowo/claude-review-gate-action"

# Stdlib APIs introduced after Python 3.10, keyed by module ("" = builtins).
NEWER_STDLIB_APIS: dict[str, frozenset[str]] = {
    "": frozenset({"ExceptionGroup", "BaseExceptionGroup"}),
    "typing": frozenset(
        {
            "Self", "LiteralString", "Never", "NotRequired", "Required", "assert_never",
            "assert_type", "reveal_type", "dataclass_transform", "TypeVarTuple", "Unpack",
            "override", "TypeAliasType", "get_overloads", "clear_overloads", "ReadOnly",
            "TypeIs", "get_protocol_members", "is_protocol",
        }
    ),
    "enum": frozenset(
        {"StrEnum", "ReprEnum", "verify", "member", "nonmember", "global_enum", "EnumCheck",
         "FlagBoundary", "EnumType"}
    ),
    "datetime": frozenset({"UTC"}),
    "asyncio": frozenset({"TaskGroup", "timeout", "timeout_at", "Runner", "Barrier"}),
    "hashlib": frozenset({"file_digest"}),
    "itertools": frozenset({"batched"}),
    "contextlib": frozenset({"chdir"}),
    "operator": frozenset({"call"}),
    "sys": frozenset({"exception", "monitoring"}),
    "re": frozenset({"ATOMIC", "POSSESSIVE"}),
    "base64": frozenset({"z85encode", "z85decode"}),
    "os": frozenset({"login_tty", "process_cpu_count"}),
}
NEWER_STDLIB_MODULES = frozenset({"tomllib", "annotationlib", "compression"})


def _find_newer_stdlib_usages(source: str, filename: str = "<snippet>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    imported_modules: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                imported_modules[local_name] = alias.name.split(".")[0]

    usages: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in NEWER_STDLIB_MODULES:
                    usages.append(f"imports {root} (> 3.10)")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            root = node.module.split(".")[0]
            if root in NEWER_STDLIB_MODULES:
                usages.append(f"imports {root} (> 3.10)")
            newer = NEWER_STDLIB_APIS.get(node.module, frozenset())
            for alias in node.names:
                if alias.name in newer:
                    usages.append(f"imports {node.module}.{alias.name} (> 3.10)")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            mod = imported_modules.get(node.value.id, node.value.id)
            newer = NEWER_STDLIB_APIS.get(mod, frozenset())
            if node.attr in newer:
                usages.append(f"uses {mod}.{node.attr} (> 3.10)")
        elif isinstance(node, ast.Name):
            if node.id in NEWER_STDLIB_APIS[""]:
                usages.append(f"uses {node.id} (> 3.10)")
    return usages


def _min_python() -> tuple[int, int]:
    text = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'^requires-python\s*=\s*">=\s*(\d+)\.(\d+)"\s*$', text, re.MULTILINE)
    if match is None:
        raise AssertionError('pyproject.toml must declare requires-python = ">=X.Y"')
    return int(match.group(1)), int(match.group(2))


def _bootstrap_script() -> str:
    """Return the exact inline engine bootstrap executed by the composite action."""
    text = ENGINE_ACTION.read_text(encoding="utf-8")
    match = re.search(r"python3 -I - <<'PY'\n(.*?)\n        PY", text, re.DOTALL)
    if match is None:
        raise AssertionError("Could not extract composite action bootstrap script")
    return "\n".join(
        line[8:] if line.startswith("        ") else line for line in match.group(1).splitlines()
    )


def _engine_sources() -> list[tuple[str, str]]:
    sources = [
        (path.relative_to(REPO_ROOT).as_posix(), path.read_text(encoding="utf-8"))
        for path in sorted(PACKAGE_DIR.rglob("*.py"))
        if "__pycache__" not in path.parts
    ]
    sources.append(("engine action bootstrap", _bootstrap_script()))
    return sources


def _load_yaml(path: Path) -> dict:
    """Parse YAML via PyYAML if installed, otherwise Ruby Psych (matches test_workflow_security)."""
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


def _on_block(data: dict) -> dict:
    return data.get("on") or data.get("true") or data.get(True) or {}


class TestPythonCompatibility(unittest.TestCase):
    def test_requires_python_floor_is_declared(self) -> None:
        self.assertEqual(_min_python(), (3, 10), "Update these guards if the supported floor changes")

    def test_engine_sources_parse_with_minimum_python_grammar(self) -> None:
        floor = _min_python()
        try_star = getattr(ast, "TryStar", None)
        for name, source in _engine_sources():
            with self.subTest(source=name):
                tree = ast.parse(source, filename=name, feature_version=floor)
                if try_star is not None:
                    self.assertFalse(
                        any(isinstance(node, try_star) for node in ast.walk(tree)),
                        f"{name} uses except* (Python 3.11+)",
                    )

    def test_engine_avoids_stdlib_apis_newer_than_minimum_python(self) -> None:
        for name, source in _engine_sources():
            with self.subTest(source=name):
                usages = _find_newer_stdlib_usages(source, filename=name)
                self.assertEqual(usages, [], f"{name}: {usages}")

    def test_compat_guard_detects_newer_python_constructs(self) -> None:
        """Self-check so the guards above cannot silently become no-ops."""
        floor = _min_python()
        for snippet in (
            "try:\n    pass\nexcept* ValueError:\n    pass\n",
            "def f[T](x: T) -> T:\n    return x\n",
            "type Alias = int\n",
        ):
            with self.subTest(snippet=snippet.splitlines()[0]):
                with self.assertRaises(SyntaxError):
                    ast.parse(snippet, feature_version=floor)
        for bad_snippet in (
            "import datetime\nx = datetime.UTC\n",
            "import datetime as dt\nx = dt.UTC\n",
            "from typing import Self\n",
            "import tomllib\n",
            "err = ExceptionGroup('e', [])\n",
        ):
            with self.subTest(bad_snippet=bad_snippet.splitlines()[0]):
                self.assertTrue(_find_newer_stdlib_usages(bad_snippet))
        self.assertEqual(
            _find_newer_stdlib_usages("import datetime as dt\nx = dt.timezone.utc\n"),
            [],
        )


class TestPackagingContract(unittest.TestCase):
    def test_pyproject_declares_stdlib_only_src_layout_package(self) -> None:
        import claude_review_gate

        text = PYPROJECT.read_text(encoding="utf-8")
        self.assertRegex(text, r'(?m)^name\s*=\s*"claude-review-gate"\s*$')
        self.assertRegex(
            text, rf'(?m)^version\s*=\s*"{re.escape(claude_review_gate.__version__)}"\s*$'
        )
        self.assertRegex(text, r'(?m)^readme\s*=\s*"README\.md"\s*$')
        self.assertTrue((REPO_ROOT / "README.md").is_file())
        self.assertRegex(text, r"(?m)^dependencies\s*=\s*\[\s*\]\s*$")
        self.assertRegex(text, r'(?ms)^\[tool\.setuptools\.packages\.find\]\s*\nwhere\s*=\s*\["src"\]')
        self.assertTrue((PACKAGE_DIR / "__init__.py").is_file())
        for name in claude_review_gate.__all__:
            self.assertTrue(hasattr(claude_review_gate, name), f"Missing exported symbol {name!r}")

    def test_engine_digest_ignores_bytecode_caches_and_invalidates_on_any_mutation(self) -> None:
        from claude_review_gate.integrity import compute_engine_digest

        live_digest = compute_engine_digest(PACKAGE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_pkg = Path(tmp) / "claude_review_gate"
            shutil.copytree(
                PACKAGE_DIR,
                tmp_pkg,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".DS_Store"),
            )
            self.assertEqual(compute_engine_digest(tmp_pkg), live_digest)

            (tmp_pkg / "__pycache__").mkdir()
            (tmp_pkg / "__pycache__" / "policy.cpython-312.pyc").write_bytes(b"bytecode")
            (tmp_pkg / "stale.pyo").write_bytes(b"pyo")
            (tmp_pkg / ".DS_Store").write_bytes(b"ds_store")
            self.assertEqual(compute_engine_digest(tmp_pkg), live_digest)

            models_path = tmp_pkg / "models.py"
            orig_models = models_path.read_bytes()
            models_path.write_bytes(orig_models + b"\n")
            self.assertNotEqual(compute_engine_digest(tmp_pkg), live_digest)
            models_path.write_bytes(orig_models)
            self.assertEqual(compute_engine_digest(tmp_pkg), live_digest)

            extra_path = tmp_pkg / "extra_module.py"
            extra_path.write_text("X = 1\n", encoding="utf-8")
            self.assertNotEqual(compute_engine_digest(tmp_pkg), live_digest)
            extra_path.unlink()
            self.assertEqual(compute_engine_digest(tmp_pkg), live_digest)

            prompts_path = tmp_pkg / "prompts.py"
            orig_prompts = prompts_path.read_bytes()
            prompts_path.unlink()
            self.assertNotEqual(compute_engine_digest(tmp_pkg), live_digest)
            prompts_path.write_bytes(orig_prompts)
            self.assertEqual(compute_engine_digest(tmp_pkg), live_digest)

            link_path = tmp_pkg / "link.py"
            link_path.symlink_to(models_path)
            with self.assertRaises(ValueError):
                compute_engine_digest(tmp_pkg)

    def test_engine_imports_only_stdlib_or_its_own_package(self) -> None:
        # The composite action runs `python3 -I` with only src/ on sys.path and nothing
        # installed, so any third-party import would fail at runtime on consumer runners.
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        for name, source in _engine_sources():
            for node in ast.walk(ast.parse(source, filename=name)):
                if isinstance(node, ast.Import):
                    roots = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    roots = [node.module.split(".")[0]]
                else:
                    continue
                for root in roots:
                    self.assertTrue(
                        root in stdlib or root == PACKAGE_NAME,
                        f"{name} imports non-stdlib module {root!r}; the engine must stay dependency-free",
                    )

    def test_bootstrap_allowed_commands_match_cli_engine_commands(self) -> None:
        bootstrap = ast.parse(_bootstrap_script())
        allowed: set[str] | None = None
        for node in ast.walk(bootstrap):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "ALLOWED_COMMANDS" for t in node.targets
            ):
                allowed = set(ast.literal_eval(node.value))
        self.assertIsNotNone(allowed, "bootstrap must define ALLOWED_COMMANDS")

        choices: set[str] | None = None
        for node in ast.walk(ast.parse(CLI_SOURCE.read_text(encoding="utf-8"))):
            if isinstance(node, ast.keyword) and node.arg == "choices":
                choices = set(ast.literal_eval(node.value))
        self.assertIsNotNone(choices, "cli.py must declare command choices")
        # engine-digest is a local maintainer helper and must never be reachable via the action.
        self.assertEqual(allowed, {"preflight", "review", "gate", "publish-comment"})
        self.assertEqual(allowed, choices - {"engine-digest"})
        description = _load_yaml(ENGINE_ACTION)["inputs"]["command"]["description"]
        for command in allowed:
            self.assertIn(command, description)


class TestPublicInputDefaultsMatchPolicy(unittest.TestCase):
    def test_reusable_workflow_defaults_equal_engine_defaults_and_validate(self) -> None:
        from dataclasses import fields

        from claude_review_gate import cli
        from claude_review_gate.models import GateConfig
        from claude_review_gate.policy import parse_allowed_associations, validate_config

        inputs = _on_block(_load_yaml(REUSABLE_WORKFLOW))["workflow_call"]["inputs"]
        engine_defaults = GateConfig()
        input_fields = [f for f in fields(GateConfig) if f.metadata.get("workflow_input", True)]
        self.assertEqual(set(inputs), {field.name for field in input_fields})
        for field in input_fields:
            with self.subTest(input=field.name):
                self.assertIn(field.name, inputs, "every GateConfig field must be a public workflow input")
                declared = inputs[field.name]["default"]
                if field.name == "allowed_associations":
                    declared = parse_allowed_associations(declared)
                self.assertEqual(declared, getattr(engine_defaults, field.name))
        self.assertEqual(validate_config(engine_defaults)[:2], (True, "VALID"))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli._config_from_env(), engine_defaults)

        comment_inputs = _on_block(_load_yaml(COMMENT_WORKFLOW))["workflow_call"]["inputs"]
        self.assertEqual(
            set(comment_inputs),
            {
                "publish_comment",
                "comment_payload_b64",
                "opt_in_mode",
                "opt_in_label",
                "allowed_associations",
                "allow_draft",
            },
        )
        self.assertIs(comment_inputs["publish_comment"]["default"], False)
        self.assertEqual(comment_inputs["publish_comment"]["type"], "boolean")
        self.assertIs(comment_inputs["comment_payload_b64"]["required"], True)
        self.assertEqual(comment_inputs["comment_payload_b64"]["type"], "string")
        for shared_name in ("opt_in_mode", "opt_in_label", "allowed_associations", "allow_draft"):
            with self.subTest(comment_input=shared_name):
                declared = comment_inputs[shared_name]["default"]
                if shared_name == "allowed_associations":
                    declared = parse_allowed_associations(declared)
                self.assertEqual(declared, getattr(engine_defaults, shared_name))

    def test_reusable_workflow_outputs_match_engine_action_outputs(self) -> None:
        action_outputs = set(_load_yaml(ENGINE_ACTION)["outputs"])
        step_out_re = re.compile(r"^\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}$")
        job_out_re = re.compile(r"^\$\{\{\s*jobs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}$")

        for wf_path in (REUSABLE_WORKFLOW, COMMENT_WORKFLOW):
            wf = _load_yaml(wf_path)
            jobs = wf["jobs"]
            wf_outputs = _on_block(wf)["workflow_call"]["outputs"]
            for job_name, job in jobs.items():
                step_ids = {step.get("id") for step in job.get("steps", []) if step.get("id")}
                for out_name, out_expr in job.get("outputs", {}).items():
                    with self.subTest(workflow=wf_path.name, job=job_name, output=out_name):
                        m = step_out_re.fullmatch(out_expr)
                        self.assertIsNotNone(m, f"Unexpected job output expression: {out_expr!r}")
                        assert m is not None
                        step_id, step_out_key = m.groups()
                        self.assertIn(step_id, step_ids)
                        self.assertIn(step_out_key, action_outputs)

            for wf_out_name, wf_out_cfg in wf_outputs.items():
                with self.subTest(workflow=wf_path.name, workflow_output=wf_out_name):
                    expr = wf_out_cfg["value"]
                    m = job_out_re.fullmatch(expr)
                    self.assertIsNotNone(m, f"Unexpected workflow output expression: {expr!r}")
                    assert m is not None
                    target_job, job_out_key = m.groups()
                    self.assertIn(target_job, jobs)
                    self.assertIn(job_out_key, jobs[target_job].get("outputs", {}))


class TestEngineBootstrapRefusals(unittest.TestCase):
    """The bootstrap must refuse untrusted inputs before importing any engine code."""

    @classmethod
    def setUpClass(cls) -> None:
        from claude_review_gate.integrity import compute_engine_digest

        cls.real_digest = compute_engine_digest(PACKAGE_DIR)
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.script = cls.tmp / "bootstrap.py"
        cls.script.write_text(_bootstrap_script(), encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _run(self, case: str, **overrides: str) -> tuple[subprocess.CompletedProcess, Path]:
        out_file = self.tmp / f"out_{re.sub(r'[^a-z]+', '_', case)}.txt"
        sha = "a" * 40
        env = {
            "ENGINE_ACTION_PATH": str(ENGINE_ACTION.parent),
            "ENGINE_ACTION_REPO": TRUSTED_REPO,
            "ENGINE_ACTION_REF": sha,
            "ENGINE_COMMAND": "preflight",
            "EXPECTED_ENGINE_SHA": sha,
            "EXPECTED_ENGINE_DIGEST": self.real_digest,
            "GITHUB_WORKSPACE": str(self.tmp / "workspace"),
            "GITHUB_OUTPUT": str(out_file),
        }
        env.update(overrides)
        proc = subprocess.run(
            [sys.executable, "-I", str(self.script)], env=env, capture_output=True, text=True, timeout=60
        )
        return proc, out_file

    def test_untrusted_inputs_fail_closed_without_outputs(self) -> None:
        cases = {
            "maintainer-only command": ({"ENGINE_COMMAND": "engine-digest"}, "Refused disallowed command"),
            "empty command": ({"ENGINE_COMMAND": ""}, "Refused disallowed command"),
            "short sha": ({"EXPECTED_ENGINE_SHA": "a" * 39}, "Invalid expected_engine_sha"),
            "uppercase sha": ({"EXPECTED_ENGINE_SHA": "A" * 40}, "Invalid expected_engine_sha"),
            "bad digest": ({"EXPECTED_ENGINE_DIGEST": "z" * 64}, "Invalid expected_engine_digest"),
            "fork repository": ({"ENGINE_ACTION_REPO": "attacker/claude-review-gate-action"}, "Untrusted action repository"),
            "branch ref": ({"ENGINE_ACTION_REF": "main"}, "Untrusted action ref"),
            "missing path": ({"ENGINE_ACTION_PATH": ""}, "Missing ENGINE_ACTION_PATH"),
            "caller workspace": ({"GITHUB_WORKSPACE": str(REPO_ROOT)}, "Refusing to execute engine from caller GITHUB_WORKSPACE"),
            "ancestor workspace": ({"GITHUB_WORKSPACE": str(REPO_ROOT.parent)}, "Refusing to execute engine from caller GITHUB_WORKSPACE"),
            "shallow action path": ({"ENGINE_ACTION_PATH": "/"}, "Unexpected action path layout"),
            "digest mismatch": ({"EXPECTED_ENGINE_DIGEST": "0" * 64}, "Integrity digest mismatch"),
        }
        for label, (overrides, message) in cases.items():
            with self.subTest(case=label):
                proc, out_file = self._run(label, **overrides)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(message, proc.stderr)
                self.assertFalse(out_file.exists(), "refused bootstrap must not write step outputs")

    def test_bootstrap_cache_determinism_and_tamper_invalidation_in_isolated_copy(self) -> None:
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            engine_copy = tmp_path / "engine_copy"
            caller_ws = tmp_path / "caller_ws"
            caller_ws.mkdir()
            action_dir = engine_copy / ".github" / "actions" / "engine"
            action_dir.mkdir(parents=True)
            pkg_copy = engine_copy / "src" / "claude_review_gate"
            shutil.copytree(
                PACKAGE_DIR,
                pkg_copy,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".DS_Store"),
            )
            (pkg_copy / "__pycache__").mkdir()
            (pkg_copy / "__pycache__" / "policy.cpython-312.pyc").write_bytes(b"stale")
            (pkg_copy / ".DS_Store").write_bytes(b"junk")

            event_file = tmp_path / "event.json"
            event_file.write_text(
                (FIXTURES_DIR / "pr_same_repo_opted_in.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            ok_out = tmp_path / "ok_out.txt"
            summary_file = tmp_path / "summary.md"
            base_env = {
                "ENGINE_ACTION_PATH": str(action_dir),
                "EXPECTED_ENGINE_SHA": sha,
                "EXPECTED_ENGINE_DIGEST": self.real_digest,
                "ENGINE_ACTION_REPO": TRUSTED_REPO,
                "ENGINE_ACTION_REF": sha,
                "ENGINE_COMMAND": "preflight",
                "GITHUB_WORKSPACE": str(caller_ws),
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_REPOSITORY": "acme/widget",
                "GITHUB_EVENT_PATH": str(event_file),
                "GITHUB_OUTPUT": str(ok_out),
                "GITHUB_STEP_SUMMARY": str(summary_file),
                "CLAUDE_GATE_MODE": "report-only",
                "CLAUDE_GATE_PROVIDER": "none",
            }
            proc = subprocess.run(
                [sys.executable, "-I", str(self.script)],
                env=base_env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("eligible=true\n", ok_out.read_text(encoding="utf-8"))

            models_path = pkg_copy / "models.py"
            orig_models = models_path.read_text(encoding="utf-8")
            models_path.write_text(orig_models + "\n", encoding="utf-8")
            bad_out = tmp_path / "bad_out.txt"
            bad_proc = subprocess.run(
                [sys.executable, "-I", str(self.script)],
                env={**base_env, "GITHUB_OUTPUT": str(bad_out)},
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(bad_proc.returncode, 1)
            self.assertIn("Integrity digest mismatch", bad_proc.stderr)
            self.assertFalse(bad_out.exists())
            models_path.write_text(orig_models, encoding="utf-8")

            evil_link = pkg_copy / "evil.py"
            evil_link.symlink_to(models_path)
            sym_out = tmp_path / "sym_out.txt"
            sym_proc = subprocess.run(
                [sys.executable, "-I", str(self.script)],
                env={**base_env, "GITHUB_OUTPUT": str(sym_out)},
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(sym_proc.returncode, 0)
            self.assertIn("Symlink rejected in trusted engine", sym_proc.stderr)
            self.assertFalse(sym_out.exists())
            evil_link.unlink()

            (pkg_copy / "__init__.py").unlink()
            init_out = tmp_path / "init_out.txt"
            init_proc = subprocess.run(
                [sys.executable, "-I", str(self.script)],
                env={**base_env, "GITHUB_OUTPUT": str(init_out)},
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(init_proc.returncode, 1)
            self.assertIn("Trusted package missing __init__.py", init_proc.stderr)
            self.assertFalse(init_out.exists())


class TestCiSuiteCoverage(unittest.TestCase):
    def _discover_dirs(self) -> set[Path]:
        dirs: set[Path] = set()
        for job in _load_yaml(CI_WORKFLOW)["jobs"].values():
            for step in job.get("steps", []):
                for start in re.findall(r"unittest discover -s (\S+)", step.get("run") or ""):
                    dirs.add((REPO_ROOT / start).resolve())
        return dirs

    def test_every_test_module_is_collected_by_policy_tests(self) -> None:
        discovered = self._discover_dirs()
        self.assertTrue(discovered)
        skip_parts = {".git", "__pycache__", "engine", ".venv", "venv", "build", "dist", "site-packages"}
        modules = [
            p for p in REPO_ROOT.rglob("test_*.py") if not skip_parts.intersection(p.relative_to(REPO_ROOT).parts)
        ]
        self.assertGreater(len(modules), 10)
        for module in modules:
            parent = module.parent.resolve()
            covered = parent in discovered or any(
                root in parent.parents
                and all((d / "__init__.py").is_file() for d in [parent, *parent.parents] if root in d.parents)
                for root in discovered
            )
            self.assertTrue(covered, f"{module.relative_to(REPO_ROOT)} is never run by policy-tests.yml")

    def test_policy_tests_triggers_required_check_and_fail_closed_shell(self) -> None:
        data = _load_yaml(CI_WORKFLOW)
        on = _on_block(data)
        self.assertEqual(on["push"], {"branches": ["main"]})
        self.assertEqual(set(on["pull_request"]["types"]), {"opened", "synchronize", "reopened"})
        self.assertNotIn("paths", on["push"])
        self.assertNotIn("paths-ignore", on["push"])
        self.assertNotIn("paths", on["pull_request"])
        self.assertNotIn("paths-ignore", on["pull_request"])
        self.assertIs(data["concurrency"]["cancel-in-progress"], True)
        self.assertIn("github.event.pull_request.number", data["concurrency"]["group"])
        # Required status check name and the workflow_run trigger of approvabot-pr depend on these.
        self.assertEqual(data["jobs"]["policy-tests"]["name"], "policy-tests")
        approvabot_on = _on_block(_load_yaml(APPROVABOT_WORKFLOW))
        self.assertEqual(approvabot_on["workflow_run"]["workflows"], [data["name"]])
        for job_name, job in data["jobs"].items():
            self.assertIsInstance(job.get("timeout-minutes"), int, job_name)
            self.assertNotIn("continue-on-error", job)
            for step in job.get("steps", []):
                self.assertNotIn("continue-on-error", step)
                uses = str(step.get("uses") or "")
                if uses.startswith("actions/checkout@"):
                    self.assertEqual(step.get("with", {}).get("fetch-depth"), 0, step.get("name"))
                if "run" in step:
                    # GitHub runs `shell: bash` with -eo pipefail, so piped failures cannot be masked.
                    self.assertEqual(step.get("shell"), "bash", step.get("name"))
                    self.assertNotRegex(step["run"], r"\|\|\s*true|set \+e")


if __name__ == "__main__":
    unittest.main()
