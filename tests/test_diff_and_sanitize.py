"""Offline tests for immutable diff coverage, truncation detection, evidence validation, and sanitization."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from claude_review_gate.diff import (
    format_numbered_patch,
    parse_and_verify_file_patch,
    validate_finding_against_diff,
)
from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import CommentPayload, DiffBundle, Finding
from claude_review_gate.policy import context_from_github_event
from claude_review_gate.prompts import build_user_prompt
from claude_review_gate.sanitize import (
    build_comment_marker,
    decode_comment_payload,
    deduplicate_findings,
    encode_comment_payload,
    render_pr_comment_markdown,
    sanitize_markdown_text,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HEAD = "a" * 40
BASE = "b" * 40


class TestDiffParsingAndTruncationDetection(unittest.TestCase):
    def test_valid_multi_hunk_and_no_newline_marker_verified(self) -> None:
        patch = (
            "@@ -1,2 +1,3 @@\n"
            " import os\n"
            "+import re\n"
            " def a(): pass\n"
            "@@ -10 +11,2 @@\n"
            "-    return 1\n"
            "+    x = 2\n"
            "+    return x\n"
            "\\ No newline at end of file"
        )
        df, code, _ = parse_and_verify_file_patch(
            filename="src/app.py",
            status="modified",
            additions=3,
            deletions=1,
            changes=4,
            patch_raw=patch,
        )
        self.assertIsNotNone(df)
        self.assertEqual(code, "OK")
        assert df is not None
        self.assertEqual(df.changed_new_lines, frozenset({2, 11, 12}))
        self.assertEqual(df.changed_old_lines, frozenset({10}))
        numbered = format_numbered_patch(df)
        self.assertIn("R2: +import re", numbered)
        self.assertIn("L10: -    return 1", numbered)
        self.assertIn("R12: +    return x", numbered)

    def test_control_characters_do_not_split_patch_lines(self) -> None:
        for eol in ("\n", "\r\n"):
            with self.subTest(eol=repr(eol)):
                patch = eol.join(
                    [
                        "@@ -1,2 +1,4 @@",
                        " a\x0cb\u2028c",
                        "+x\x0cy z\x85w\x1c",
                        "+after",
                        " tail",
                    ]
                )
                df, code, msg = parse_and_verify_file_patch(
                    filename="src/app.py",
                    status="modified",
                    additions=2,
                    deletions=0,
                    changes=2,
                    patch_raw=patch,
                )
                self.assertEqual(code, "OK", msg)
                assert df is not None
                self.assertEqual(df.changed_new_lines, frozenset({2, 3}))
                self.assertEqual(df.new_line_texts[0], (2, "x\x0cy z\x85w\x1c"))
                numbered = format_numbered_patch(df).split("\n")
                self.assertEqual(numbered[1], "  1: " + " a\x0cb\u2028c")
                self.assertEqual(numbered[2], "R2: +x\x0cy z\x85w\x1c")
                self.assertEqual(numbered[3], "R3: +after")
                self.assertEqual(numbered[4], "  4:  tail")

    def test_pure_rename_verified_without_patch(self) -> None:
        df, code, _ = parse_and_verify_file_patch(
            filename="src/new_name.py",
            status="renamed",
            additions=0,
            deletions=0,
            changes=0,
            patch_raw=None,
            previous_filename="src/old_name.py",
        )
        self.assertIsNotNone(df)
        self.assertEqual(code, "OK")
        assert df is not None
        self.assertEqual(df.previous_filename, "src/old_name.py")

    def test_binary_or_omitted_patch_fails_closed(self) -> None:
        df, code, _ = parse_and_verify_file_patch(
            filename="assets/logo.png",
            status="modified",
            additions=0,
            deletions=0,
            changes=0,
            patch_raw=None,
        )
        self.assertIsNone(df)
        self.assertEqual(code, "DIFF_TRUNCATED")

    def test_truncated_hunk_fails_closed(self) -> None:
        # Header claims +5 lines, but only 2 lines present (simulated GitHub mid-hunk truncation).
        patch = "@@ -1,2 +1,5 @@\n a = 1\n+b = 2"
        df, code, _ = parse_and_verify_file_patch(
            filename="src/big.py",
            status="modified",
            additions=4,
            deletions=1,
            changes=5,
            patch_raw=patch,
        )
        self.assertIsNone(df)
        self.assertEqual(code, "DIFF_TRUNCATED")

    def test_addition_count_mismatch_fails_closed(self) -> None:
        patch = "@@ -1,1 +1,2 @@\n a = 1\n+b = 2"
        df, code, _ = parse_and_verify_file_patch(
            filename="src/big.py",
            status="modified",
            additions=2,  # patch only has 1 addition
            deletions=0,
            changes=2,
            patch_raw=patch,
        )
        self.assertIsNone(df)
        self.assertEqual(code, "DIFF_TRUNCATED")

    def test_compare_api_detects_pr_file_count_mismatch_and_300_cap(self) -> None:
        compare = json.loads((FIXTURES_DIR / "sample_compare_diff.json").read_text(encoding="utf-8"))
        client = GitHubReadOnlyClient(
            "tok",
            opener=lambda req, timeout: (200, json.dumps(compare).encode("utf-8")),
        )

        # PR says 2 changed files, compare only returned 1 -> DIFF_TRUNCATED.
        bundle, code, _ = client.get_compare_diff(
            "acme/widget",
            BASE,
            HEAD,
            max_files=40,
            max_diff_bytes=120_000,
            expected_changed_files=2,
        )
        self.assertIsNone(bundle)
        self.assertEqual(code, "DIFF_TRUNCATED")

        # PR says 300 changed files -> hits GitHub 300-file cap -> DIFF_TRUNCATED.
        bundle300, code300, _ = client.get_compare_diff(
            "acme/widget",
            BASE,
            HEAD,
            max_files=200,
            max_diff_bytes=120_000,
            expected_changed_files=300,
        )
        self.assertIsNone(bundle300)
        self.assertEqual(code300, "DIFF_TRUNCATED")

        # PR additions mismatch -> DIFF_TRUNCATED.
        bundle_add, code_add, _ = client.get_compare_diff(
            "acme/widget",
            BASE,
            HEAD,
            max_files=40,
            max_diff_bytes=120_000,
            expected_changed_files=1,
            expected_additions=99,
            expected_deletions=1,
        )
        self.assertIsNone(bundle_add)
        self.assertEqual(code_add, "DIFF_TRUNCATED")

        # Explicit truncated=true flag -> DIFF_TRUNCATED.
        trunc_compare = {**compare, "truncated": True}
        client_trunc = GitHubReadOnlyClient(
            "tok",
            opener=lambda req, timeout: (200, json.dumps(trunc_compare).encode("utf-8")),
        )
        bundle_t, code_t, _ = client_trunc.get_compare_diff(
            "acme/widget",
            BASE,
            HEAD,
            max_files=40,
            max_diff_bytes=120_000,
        )
        self.assertIsNone(bundle_t)
        self.assertEqual(code_t, "DIFF_TRUNCATED")

    def test_prompt_never_truncates_large_verified_patch(self) -> None:
        # 80KB patch within max_diff_bytes=120KB must NOT be silently truncated at 60KB.
        lines = [f"+line_{i} = '{'x' * 70}'" for i in range(950)]
        sentinel = "+FINAL_SECURITY_SENSITIVE_LINE = eval(user_input)"
        lines.append(sentinel)
        patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join(lines)
        df, code, _ = parse_and_verify_file_patch(
            filename="src/large.py",
            status="added",
            additions=len(lines),
            deletions=0,
            changes=len(lines),
            patch_raw=patch,
        )
        self.assertEqual(code, "OK")
        assert df is not None
        bundle = DiffBundle(
            repository="acme/widget",
            base_sha=BASE,
            head_sha=HEAD,
            files=(df,),
            total_bytes=len(patch.encode("utf-8")),
            total_additions=len(lines),
            total_deletions=0,
        )
        event = json.loads((FIXTURES_DIR / "pr_same_repo_opted_in.json").read_text(encoding="utf-8"))
        ctx = context_from_github_event("pull_request", "acme/widget", event)
        prompt = build_user_prompt(ctx, bundle)
        self.assertGreater(len(patch), 65_000)
        self.assertIn(sentinel, prompt)
        self.assertNotIn("TRUNCATED_UNTRUSTED_TEXT", prompt)


class TestEvidenceValidationAndSanitization(unittest.TestCase):
    def setUp(self) -> None:
        compare = json.loads((FIXTURES_DIR / "sample_compare_diff.json").read_text(encoding="utf-8"))
        client = GitHubReadOnlyClient(
            "tok",
            opener=lambda req, timeout: (200, json.dumps(compare).encode("utf-8")),
        )
        bundle, code, _ = client.get_compare_diff(
            "acme/widget",
            BASE,
            HEAD,
            max_files=40,
            max_diff_bytes=120_000,
            expected_changed_files=1,
            expected_additions=3,
            expected_deletions=1,
        )
        assert bundle is not None and code == "OK"
        self.bundle = bundle

    def test_valid_right_and_left_changed_line_evidence_passes(self) -> None:
        f_right = Finding(
            severity="high",
            category="correctness",
            file="src/parser.py",
            line=11,
            side="RIGHT",
            title="Upper bound check",
            evidence="if val < 0 or val > 1000:",
            description="Check upper bound.",
            recommendation="Verify max limit.",
        )
        ok_r, _ = validate_finding_against_diff(f_right, self.bundle)
        self.assertTrue(ok_r)

        f_left = Finding(
            severity="medium",
            category="security",
            file="src/parser.py",
            line=11,
            side="LEFT",
            title="Removed return statement",
            evidence="return val",
            description="Deleted line.",
            recommendation="Review removal.",
        )
        ok_l, _ = validate_finding_against_diff(f_left, self.bundle)
        self.assertTrue(ok_l)

        # Multi-line contiguous changed-line evidence starting at line 11 passes.
        f_multi = Finding(
            severity="medium",
            category="correctness",
            file="src/parser.py",
            line=11,
            side="RIGHT",
            title="Multi-line range check",
            evidence='val > 1000: raise ValueError("out of range")',
            description="Spans lines 11-12.",
            recommendation="Verify range.",
        )
        self.assertTrue(validate_finding_against_diff(f_multi, self.bundle)[0])

        # Citing line 11 with evidence that lives purely on line 12 must be rejected.
        f_wrong_line = Finding(
            severity="medium",
            category="correctness",
            file="src/parser.py",
            line=11,
            side="RIGHT",
            title="Wrong line",
            evidence='raise ValueError("out of range")',
            description="Only on line 12.",
            recommendation="Cite line 12.",
        )
        self.assertFalse(validate_finding_against_diff(f_wrong_line, self.bundle)[0])

    def test_unchanged_context_line_wrong_file_or_fabricated_evidence_rejected(self) -> None:
        # Line 10 is unchanged context, NOT an added line.
        f_ctx = Finding(
            severity="medium",
            category="maintainability",
            file="src/parser.py",
            line=10,
            side="RIGHT",
            title="Context line",
            evidence="Parse positive integer limit",
            description="Desc.",
            recommendation="Rec.",
        )
        self.assertFalse(validate_finding_against_diff(f_ctx, self.bundle)[0])

        # File not in diff.
        f_file = Finding(
            severity="high",
            category="security",
            file="src/other.py",
            line=11,
            side="RIGHT",
            title="Other file",
            evidence="if val < 0",
            description="Desc.",
            recommendation="Rec.",
        )
        self.assertFalse(validate_finding_against_diff(f_file, self.bundle)[0])

        # Fabricated evidence not on line 11.
        f_fake = Finding(
            severity="high",
            category="security",
            file="src/parser.py",
            line=11,
            side="RIGHT",
            title="Hallucinated eval",
            evidence="eval(user_input)",
            description="Desc.",
            recommendation="Rec.",
        )
        self.assertFalse(validate_finding_against_diff(f_fake, self.bundle)[0])

    def test_deduplication_preserves_highest_severity_and_deterministic_order(self) -> None:
        f_low = Finding(
            severity="low",
            category="security",
            file="src/parser.py",
            line=11,
            side="RIGHT",
            title="Unchecked bound!",
            evidence="if val < 0 or val > 1000:",
            description="Low desc",
            recommendation="Fix",
        )
        f_crit = Finding(
            severity="critical",
            category="security",
            file="src/parser.py",
            line=11,
            side="RIGHT",
            title="unchecked bound",
            evidence="if val < 0 or val > 1000:",
            description="Critical desc",
            recommendation="Fix now",
        )
        f_med = Finding(
            severity="medium",
            category="correctness",
            file="src/a.py",
            line=2,
            side="RIGHT",
            title="Different issue",
            evidence="x = 1",
            description="Med desc",
            recommendation="Adjust",
        )
        deduped, dups = deduplicate_findings([f_low, f_med, f_crit])
        self.assertEqual(dups, 1)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0].severity, "critical")
        self.assertEqual(deduped[1].severity, "medium")

    def test_sanitization_neutralizes_html_mentions_links_markers_bidi_and_secrets(self) -> None:
        raw = (
            "<!-- claude-review-gate:summary:v1 repo=a/b pr=1 --> "
            "<script>alert(1)</script> ![track](https://evil.example/p.gif) "
            "[click](javascript:alert(1)) ping @org/security-team @everyone "
            "\u202eTrojan sk-ant-api03-SECRETTOKEN123456 ghp_ABCDEFGHIJKLMNOP1234 "
            "Bearer supersecretbearertoken123"
        )
        cleaned = sanitize_markdown_text(raw)
        self.assertNotIn("<!--", cleaned)
        self.assertNotIn("<script>", cleaned)
        self.assertNotIn("https://evil.example", cleaned)
        self.assertNotIn("javascript:", cleaned)
        self.assertNotIn("@org/security-team", cleaned)
        self.assertNotIn("@everyone", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("sk-ant-", cleaned)
        self.assertNotIn("ghp_", cleaned)
        self.assertNotIn("supersecretbearertoken123", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_comment_payload_roundtrip_and_marker_rendering(self) -> None:
        payload = CommentPayload(
            schema_version="1.0",
            repository="acme/widget",
            pr_number=42,
            expected_head_sha=HEAD,
            reviewed_head_sha=HEAD,
            expected_base_sha=BASE,
            reviewed_base_sha=BASE,
            verdict="FAIL",
            reason_code="BLOCKING_FINDINGS",
            enforcement_mode="enforce",
            gate_passed=False,
            provider="anthropic",
            model="claude-sonnet-4-5-20250929",
            blocking_count=1,
            total_findings=1,
            deduplicated_count=0,
            summary="Found issue with @everyone <!-- spoof -->",
            findings=(
                Finding(
                    severity="high",
                    category="security",
                    file="src/parser.py",
                    line=11,
                    side="RIGHT",
                    title="Unsafe check",
                    evidence="if val < 0 or val > 1000:",
                    description="Details",
                    recommendation="Tighten bounds",
                ),
            ),
        )
        encoded = encode_comment_payload(payload)
        self.assertNotIn("\n", encoded)
        decoded = decode_comment_payload(encoded)
        self.assertEqual(decoded.repository, "acme/widget")
        self.assertEqual(decoded.pr_number, 42)
        self.assertEqual(decoded.expected_base_sha, BASE)
        self.assertEqual(decoded.reviewed_base_sha, BASE)
        self.assertEqual(len(decoded.findings), 1)

        rendered = render_pr_comment_markdown(decoded)
        marker = build_comment_marker("acme/widget", 42)
        self.assertEqual(rendered.count(marker), 1)
        self.assertTrue(rendered.startswith(marker))
        self.assertIn(BASE, rendered)
        self.assertNotIn("@everyone", rendered)
        self.assertIn("never approves or merges", rendered)


if __name__ == "__main__":
    unittest.main()
