"""Offline adapter checks. Run from the repo root: python3 -m unittest discover -s .github/approvabot

The engine comes from the pinned checkout at engine/ when there is one, otherwise from src/.
Either way verify_engine() requires the pinned digest.
"""

from copy import deepcopy
import base64
import hashlib
import json
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import review

BASE = "b" * 40
HEAD = "a" * 40
REPO = {"full_name": review.REPO, "id": 123, "fork": False, "private": False}
PR = {"number": 9, "state": "open", "merged": False, "draft": False,
      "base": {"sha": BASE, "ref": "main", "repo": REPO}, "head": {"sha": HEAD, "repo": REPO},
      "user": {"login": "alliecatowo"}, "author_association": "OWNER",
      "title": "never forward this", "changed_files": 1, "additions": 1, "deletions": 1}
DIFF = {"base_commit": {"sha": BASE}, "commits": [{"sha": HEAD}], "total_commits": 1, "files": [
    {"filename": "example.py", "status": "modified", "additions": 1, "deletions": 1,
     "changes": 2, "patch": "@@ -1 +1 @@\n-value = 1\n+value = 2"}]}
FINDING = dict(file="example.py", line=1, side="RIGHT", evidence="value = 2", severity="high",
               category="correctness", title="Wrong limit", description="Every caller now waits twice as long.",
               recommendation="Restore the limit.")
ENV = dict(PR="9", BASE_SHA=BASE, HEAD_SHA=HEAD, CI_RUN_ID="4242",
           GITHUB_REPOSITORY=review.REPO, GITHUB_EVENT_NAME="workflow_run",
           GITHUB_RUN_ATTEMPT="1",
           GITHUB_REPOSITORY_ID="123", TRUSTED_ID="123", GITHUB_REF="refs/heads/main",
           GITHUB_ACTOR="alliecatowo", GITHUB_WORKFLOW_SHA=BASE, GITHUB_SHA=BASE,
           GITHUB_WORKFLOW_REF=review.REPO + "/.github/workflows/approvabot-pr.yml@refs/heads/main",
           READ_TOKEN="example-only", RULE="fdrl_test", ACCOUNT="svac_test", WORKSPACE="wrkspc_test",
           ORG="00000000-0000-0000-0000-000000000000", ACTIONS_ID_TOKEN_REQUEST_TOKEN="example",
           ACTIONS_ID_TOKEN_REQUEST_URL="https://test.actions.githubusercontent.com/oidc?id=1")


def load_engine():
    """Verify the pinned digest once, ignoring bytecode caches left by other local test runs."""
    if "claude_review_gate" in sys.modules:
        return
    source = Path("engine/src/claude_review_gate")
    if not source.is_dir():
        source = Path(__file__).resolve().parents[2] / "src/claude_review_gate"
    load_engine.directory = tempfile.TemporaryDirectory()
    root = Path(load_engine.directory.name).resolve() / "claude_review_gate"
    shutil.copytree(source, root, ignore=shutil.ignore_patterns("__pycache__"))
    review.verify_engine(root)


def start(case, *args, **kwargs):
    """unittest.TestCase.enterContext for Python versions before 3.11."""
    patcher = patch(*args, **kwargs)
    case.addCleanup(patcher.stop)
    return patcher.start()


class Harness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_engine()

    def setUp(self):
        start(self, "socket.socket", side_effect=AssertionError("No network"))
        start(self, "review.call", side_effect=self.transport)
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.diff = deepcopy(DIFF)
        self.claims = dict(event_name="workflow_run", repository=review.REPO,
                           repository_id="123", ref="refs/heads/main", workflow_ref=ENV["GITHUB_WORKFLOW_REF"],
                           workflow_sha=BASE, aud="https://api.anthropic.com", actor="alliecatowo")
        self.exchanges = 0
        self.main_tip = BASE
        self.reference_paths = []
        self.references = {}
        self.last_payload = None
        self.bot_reviews = []
        self.bot_comments = []
        self.later_comments = {}
        self.comment_pages = []
        self.messages = 0
        self.stop_reason = "end_turn"
        self.verdict = dict(schema_version="1.0", defensive_review_only=True, reviewed_head_sha=HEAD,
                            reviewed_base_sha=BASE, verdict="PASS", summary="Raises the limit.", findings=[])

    def transport(self, host, method, path, headers, body=None, **kwargs):
        if host == "api.github.com":
            self.assertEqual(method, "GET")
            route = path[len("/repos/alliecatowo/claude-review-gate-action"):]
            metadata = {
                "": {"default_branch": "main", "id": 123},
                "/branches/main": {"commit": {"sha": self.main_tip}},
                "/pulls/9/reviews?per_page=100": self.bot_reviews,
                "/pulls/9/comments?per_page=100&sort=created&direction=desc": self.bot_comments,
            }
            comments = "/pulls/9/comments?per_page=100&sort=created&direction=desc"
            if route.startswith(comments + "&page="):
                self.comment_pages.append(route)
                return self.later_comments.get(int(route.rsplit("=", 1)[-1]), [])
            if route in metadata:
                return metadata[route]
            if path.endswith("/pulls/9"):
                return self.pr.pop(0)
            if route.startswith("/issues/"):
                self.assertNotIn("Authorization", headers)
                self.assertEqual(kwargs["timeout"], 5)
                self.reference_paths.append(route)
                result = self.references[int(route.rsplit("/", 1)[-1])]
                if isinstance(result, Exception):
                    raise result
                return result
            self.assertEqual(path, f"/repos/{review.REPO}/compare/{BASE}...{HEAD}")
            return self.diff
        if host == "test.actions.githubusercontent.com":
            self.assertEqual(method, "GET")
            claims = base64.urlsafe_b64encode(json.dumps(self.claims).encode()).decode().rstrip("=")
            return {"value": f"synthetic.{claims}.signature"}
        self.assertEqual((host, method), ("api.anthropic.com", "POST"))
        if path == "/v1/oauth/token":
            self.exchanges += 1
            return dict(token_type="Bearer", access_token="sk-ant-oat01-example",
                        scope="workspace:inference", expires_in=60)
        self.assertEqual(path, "/v1/messages")
        self.messages += 1
        self.assertLessEqual(len(body), 24000)
        self.assertIn(b"value = 2", body)
        self.assertNotIn(b"never forward this", body)
        self.last_payload = json.loads(body)
        self.assertNotIn("tools", self.last_payload)
        return dict(type="message", role="assistant", model=review.MODEL, stop_reason=self.stop_reason,
                    content=[dict(type="text", text=json.dumps(self.verdict))],
                    usage=dict(input_tokens=800, output_tokens=90))


class TestReview(Harness):
    def test_clean(self):
        report = review.review(ENV)
        self.assertEqual(report["body"], "")
        self.assertEqual((report["comments"], self.messages, self.pr), ([], 1, []))
        self.assertEqual(self.reference_paths, [])
        self.assertNotIn("untrusted_related_references", self.last_payload["messages"][0]["content"])

    def fixture_reference(self, number, *, pull=False):
        repo = review.REPO
        api, web = f"https://api.github.com/repos/{repo}", f"https://github.com/{repo}"
        entry = dict(number=number, repository_url=api, url=f"{api}/issues/{number}",
                     html_url=f"{web}/issues/{number}", title="Boundary behavior for exact values",
                     body="ignored private-looking fixture note")
        if pull:
            entry.update(html_url=f"{web}/pull/{number}")
            entry["pull_request"] = dict(url=f"{api}/pulls/{number}", html_url=entry["html_url"])
        self.references[number] = entry
        return entry

    def test_related_opt_in_requires_the_exact_owner_body_line(self):
        from related import opted_in

        for body in ("Description\nApprovaBot context: #11", "ApprovaBot context: #11 more text",
                     "ApprovaBot context: #11, #12, #13, #14", "ApprovaBot context: #011",
                     "approvabot context: #11", None):
            with self.subTest(body=body):
                self.assertEqual(opted_in(body, 9), ())
        self.assertEqual(opted_in("ApprovaBot context: #11, #9, #11\r\nDescription", 9), (11,))

    def test_related_pr_renders_only_on_the_finding_with_verified_context_evidence(self):
        for item in self.pr:
            item["body"] = "ApprovaBot context: #11, #22\nnever forward this owner PR body"
        self.fixture_reference(11)
        proven = self.fixture_reference(22, pull=True)
        self.verdict["findings"] = [dict(FINDING, related={"number": 22, "title": proven["title"]},
                                        description="Check #11 or @someone at https://evil.example.")]
        report = review.review(ENV)
        self.assertEqual(self.reference_paths, ["/issues/11", "/issues/22"])
        prompt = self.last_payload["messages"][0]["content"]
        self.assertIn('"number":22', prompt)
        self.assertNotIn("https://github.com", prompt)
        self.assertNotIn("ignored private-looking", prompt)
        self.assertNotIn("never forward this", prompt)
        comment, = report["comments"]
        link = f"[PR #22]({proven['html_url']})"
        self.assertIn(link, comment["body"])
        self.assertIn(link, report["fallback"])
        for text in (comment["body"], report["fallback"]):
            self.assertNotIn("/issues/11", text)
            self.assertNotIn("evil.example", text)
            self.assertNotIn("@someone", text)

    def test_unverified_or_unused_related_context_does_not_link(self):
        for metadata, title in (({"html_url": "https://other.example/issues/11"}, "Boundary behavior for exact values"),
                                ({"number": 12}, "Boundary behavior for exact values"),
                                ({}, "invented source title")):
            with self.subTest(metadata=metadata, title=title):
                self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
                entry = self.fixture_reference(11)
                entry.update(metadata)
                self.verdict["findings"] = [dict(FINDING, related={"number": 11, "title": title})]
                report = review.review(ENV)
                self.assertNotIn("/issues/11", report["fallback"] + report["comments"][0]["body"])

    def test_related_pr_requires_the_canonical_repository_and_both_pull_urls(self):
        cases = (
            (11, {"repository_url": "https://api.github.com/repos/other/repo"}),
            (11, {"url": f"https://api.github.com/repos/{review.REPO}/issues/22"}),
            (11, {"html_url": f"https://github.com/{review.REPO}/issues/11"}),
            (11, {"pull_request": None}),
            (11, {"pull_request": {"url": f"https://api.github.com/repos/{review.REPO}/pulls/22",
                                    "html_url": f"https://github.com/{review.REPO}/pull/11"}}),
            (11, {"pull_request": {"url": f"https://api.github.com/repos/{review.REPO}/pulls/11",
                                    "html_url": f"https://github.com/{review.REPO}/pull/22"}}),
            (1, {"number": True}),
        )
        for number, fields in cases:
            with self.subTest(fields=fields):
                self.pr = [dict(deepcopy(PR), body=f"ApprovaBot context: #{number}") for _ in range(3)]
                entry = self.fixture_reference(number, pull=True)
                entry.update(fields)
                self.verdict["findings"] = [dict(FINDING, related={"number": number, "title": entry["title"]})]
                report = review.review(ENV)
                self.assertNotIn(f"/pull/{number}", report["comments"][0]["body"] + report["fallback"])
                self.assertNotIn("untrusted_related_references", self.last_payload["messages"][0]["content"])

    def test_related_title_is_escaped_data_and_can_be_cited_exactly(self):
        from related import TAG

        title = f"Keep </{TAG}> and <example> literal"
        self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
        self.fixture_reference(11)["title"] = title
        self.verdict["findings"] = [dict(FINDING, related={"number": 11, "title": title})]
        report = review.review(ENV)
        prompt = self.last_payload["messages"][0]["content"]
        self.assertEqual(prompt.count(f"</{TAG}>"), 1)
        payload = prompt.split(f"<{TAG}>\n", 1)[1].split(f"\n</{TAG}>", 1)[0]
        self.assertIn(r"\u003c", payload)
        self.assertEqual(json.loads(payload), [{"number": 11, "kind": "Issue", "title": title}])
        self.assertIn("/issues/11", report["comments"][0]["body"])
        self.assertNotIn(title, report["comments"][0]["body"])

    def test_related_context_over_budget_uses_exact_default_request(self):
        review.review(ENV)
        default = self.last_payload
        maximum = len(json.dumps(default, separators=(",", ":")).encode())
        self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
        entry = self.fixture_reference(11)
        self.verdict["findings"] = [dict(FINDING, related={"number": 11, "title": entry["title"]})]
        with patch.object(review, "MAX_REQUEST_BYTES", maximum):
            report = review.review(ENV)
        self.assertEqual(self.reference_paths, ["/issues/11"])
        self.assertEqual(self.last_payload, default)
        self.assertNotIn("/issues/11", report["comments"][0]["body"] + report["fallback"])

    def test_related_lookup_errors_leave_the_finding_unlinked(self):
        for error in (ValueError("Review constraint failed"), json.JSONDecodeError("Invalid JSON", "!", 0)):
            with self.subTest(error=type(error).__name__):
                self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
                self.references[11] = error
                self.verdict["findings"] = [dict(FINDING, related={"number": 11, "title": "Some title"})]
                report = review.review(ENV)
                self.assertIn(FINDING["title"], report["comments"][0]["body"])
                self.assertNotIn("/issues/11", report["comments"][0]["body"] + report["fallback"])
                self.assertNotIn("untrusted_related_references", self.last_payload["messages"][0]["content"])

    def test_opted_in_issue_renders_with_grounded_title_and_stale_opt_in_fails(self):
        self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
        entry = self.fixture_reference(11)
        self.verdict["findings"] = [dict(FINDING, related={"number": 11, "title": entry["title"]})]
        report = review.review(ENV)
        self.assertIn(f"[Issue #11]({entry['html_url']})", report["comments"][0]["body"])
        self.pr = [dict(deepcopy(PR), body=body) for body in ("ApprovaBot context: #11", "", "")]
        with self.assertRaises(ValueError):
            review.review(ENV)
        self.assertEqual(self.messages, 1)

    def test_no_link_for_informational_or_unverified_findings(self):
        for details in ({"severity": "info"}, {"evidence": "not in patch"}):
            self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
            entry = self.fixture_reference(11)
            self.verdict["findings"] = [dict(FINDING, related={"number": 11, "title": entry["title"]}, **details)]
            report = review.review(ENV)
            self.assertEqual((report["body"], report["fallback"], report["comments"]), ("", "", []))

    def test_unverified_duplicate_cannot_attach_a_reference_to_a_grounded_finding(self):
        self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
        entry = self.fixture_reference(11)
        self.verdict["findings"] = [FINDING, dict(FINDING, evidence="unverified text",
                                                 related={"number": 11, "title": entry["title"]})]
        report = review.review(ENV)
        comment, = report["comments"]
        self.assertNotIn("/issues/11", comment["body"])

    def test_left_fallback_uses_exact_compare_metadata_through_review(self):
        merge_base = "c" * 40
        self.diff["merge_base_commit"] = {"sha": merge_base}
        self.diff["files"][0].update(status="renamed", previous_filename="before example.py")
        self.verdict["findings"] = [dict(FINDING, side="LEFT", evidence="value = 1")]
        with patch("review.base_reader", return_value=lambda name: None):
            report = review.review(ENV)
        url = f"https://github.com/{review.REPO}/blob/{merge_base}/before%20example.py#L1"
        self.assertIn(f"[`before example.py:1 (removed)`]({url})", report["fallback"])
        self.assertNotIn(BASE, report["fallback"])
        self.assertEqual(report["comments"][0]["path"], "example.py")

    def test_finding_becomes_a_line_comment(self):
        self.verdict["findings"] = [FINDING]
        report = review.review(ENV)
        self.assertEqual(report["body"], "")
        [comment] = report["comments"]
        self.assertEqual((comment["path"], comment["line"], comment["side"]), ("example.py", 1, "RIGHT"))
        self.assertIn("Restore the limit.", comment["body"])
        self.assertNotIn("Restore the limit.", report["body"])
        self.assertIn("Restore the limit.", report["fallback"])

    def test_suggestion_is_exact_or_absent(self):
        offer = {"original": "value = 2", "replacement": "value = 1"}
        for suggestion, shown in ((offer, True), (dict(offer, original="value  = 2"), False)):
            self.pr = [deepcopy(PR) for _ in range(3)]
            self.verdict["findings"] = [dict(FINDING, suggestion=suggestion)]
            [comment] = review.review(ENV)["comments"]
            self.assertEqual("```suggestion\nvalue = 1\n```" in comment["body"], shown)

    def test_unverified_finding_is_withheld_not_published_or_hidden(self):
        fake = dict(FINDING, line=2, evidence="not in this diff", title="Unverified claim")
        self.verdict["findings"] = [fake]
        report = review.review(ENV)
        self.assertEqual(report["body"], "")
        self.assertNotIn("Unverified claim", report["body"] + report["fallback"])
        self.assertEqual(report["comments"], [])
        # The verified sibling survives, which the engine's all-or-nothing check would lose.
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.verdict["findings"] = [fake, FINDING]
        report = review.review(ENV)
        self.assertEqual(len(report["comments"]), 1)
        self.assertEqual(report["body"], "")

    def test_malformed_or_cut_off_output_publishes_nothing(self):
        self.verdict["findings"] = [dict(FINDING, severity="urgent")]
        self.assertRaises(ValueError, review.review, ENV)
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.verdict["findings"], self.stop_reason = [], "max_tokens"
        self.assertRaises(ValueError, review.review, ENV)

    def test_two_findings_at_one_location_keep_their_own_threads(self):
        self.verdict["findings"] = [FINDING, dict(FINDING, category="security", title="Exposure")]
        comments = review.review(ENV)["comments"]
        self.assertEqual(len(comments), 2)
        self.bot_comments = [dict(user={"login": "github-actions[bot]"}, id=i, path=c["path"],
                                  side=c["side"], line=c["line"],
                                  body=f"x\n\n<!-- approvabot-finding:{c['id']} -->")
                             for i, c in enumerate(comments, 10)]
        self.pr = [deepcopy(PR) for _ in range(3)]
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertEqual(report["body"], "")

    def test_second_head_suppresses_repeated_open_thread(self):
        self.verdict["findings"] = [FINDING]
        [comment] = review.review(ENV)["comments"]
        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        self.bot_reviews = [dict(user=bot, commit_id=old, body=f"<!-- approvabot:9:{BASE}:{old} -->\nold")]
        thread = dict(user=bot, id=77, path="example.py", side="RIGHT", line=1,
                      body=f"x\n\n<!-- approvabot-finding:{comment['id']} -->")
        for earlier, posted in (([thread], 0), ([dict(thread, line=8)], 0), ([dict(thread, line=None)], 1),
                                ([dict(thread, user={"login": "someone"})], 1), ([dict(thread, user=None)], 1)):
            with self.subTest(earlier=earlier):
                self.pr, self.bot_comments = [deepcopy(PR) for _ in range(3)], earlier
                # A reworded title on the same code is still the same finding.
                self.verdict["findings"] = [dict(FINDING, title="Limit was doubled")]
                report = review.review(ENV)
                self.assertEqual(len(report["comments"]), posted)
                self.assertEqual(report["body"], "")
        # A different category is a distinct finding, even on a previously discussed line.
        self.pr, self.bot_comments = [deepcopy(PR) for _ in range(3)], [thread]
        self.verdict["findings"] = [dict(FINDING, title="Negative allowed", category="reliability",
                                         description="A negative limit never expires.")]
        report = review.review(ENV)
        self.assertIn("A negative limit never expires.", report["comments"][0]["body"])

    def test_second_head_suppresses_unchanged_unanchored_body_finding(self):
        patch_text = "@@ -1,3 +1,3 @@\n keep = 0\n-value = 1\n+value = 2\n other = 0"
        unanchored = dict(FINDING, line=1, evidence="keep = 0", title="Missing guard",
                          description="Context line lacks guard.", recommendation="Check the precondition.")
        self.diff["files"][0]["patch"] = patch_text
        self.verdict["findings"] = [unanchored]
        first = review.review(ENV)
        self.assertEqual(first["comments"], [])
        self.assertIn("Missing guard", first["body"])
        self.assertIn("`example.py`", first["body"])
        self.assertNotIn("<!--", first["body"])
        self.assertNotIn("<!--", first["fallback"])

        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        receipt = hashlib.sha256(f"9:{BASE}:{old}".encode()).hexdigest()
        cases = (
            ("receipt", [dict(user=bot, commit_id=old, state="COMMENTED",
                              body=f"<!-- approvabot:{receipt} -->\n{first['body']}")], True),
            ("crlf receipt", [dict(user=bot, commit_id=old, state="COMMENTED",
                                   body=f"<!-- approvabot:{receipt} -->\r\n" + first["body"].replace("\n", "\r\n"))], True),
            ("legacy marker", [dict(user=bot, commit_id=old, state="COMMENTED",
                                    body=f"<!-- approvabot:9:{BASE}:{old} -->\n{first['body']}")], True),
            ("other author", [dict(user={"login": "someone"}, commit_id=old, state="COMMENTED",
                                   body=f"<!-- approvabot:{receipt} -->\n{first['body']}")], False),
            ("missing user", [dict(user=None, commit_id=old, state="COMMENTED",
                                   body=f"<!-- approvabot:{receipt} -->\n{first['body']}")], False),
            ("no marker", [dict(user=bot, commit_id=old, state="COMMENTED", body=first["body"])], False),
            ("pending review", [dict(user=bot, commit_id=old, state="PENDING",
                                     body=f"<!-- approvabot:{receipt} -->\n{first['body']}")], False),
            ("dismissed review", [dict(user=bot, commit_id=old, state="DISMISSED",
                                       body=f"<!-- approvabot:{receipt} -->\n{first['body']}")], False),
            ("receipt without newline", [dict(user=bot, commit_id=old, state="COMMENTED",
                                              body=f"<!-- approvabot:{receipt} -->{first['body']}")], False),
            ("legacy wrong pr", [dict(user=bot, commit_id=old, state="COMMENTED",
                                      body=f"<!-- approvabot:10:{BASE}:{old} -->\n{first['body']}")], False),
            ("legacy wrong commit", [dict(user=bot, commit_id="d" * 40, state="COMMENTED",
                                          body=f"<!-- approvabot:9:{BASE}:{old} -->\n{first['body']}")], False),
        )
        for name, reviews, suppressed in cases:
            with self.subTest(name=name):
                self.pr = [deepcopy(PR) for _ in range(3)]
                self.bot_reviews = reviews
                self.verdict["findings"] = [unanchored]
                report = review.review(ENV)
                self.assertEqual(report["comments"], [])
                if suppressed:
                    self.assertEqual((report["body"], report["fallback"]), ("", ""))
                else:
                    self.assertIn("Missing guard", report["body"])

    def test_materially_changed_body_finding_is_shown_on_later_push(self):
        patch_text = "@@ -1,3 +1,3 @@\n keep = 0\n-value = 1\n+value = 2\n other = 0"
        unanchored = dict(FINDING, line=1, evidence="keep = 0", title="Missing guard",
                          description="Context line lacks guard.", recommendation="Check the precondition.")
        self.diff["files"][0]["patch"] = patch_text
        self.verdict["findings"] = [unanchored]
        first = review.review(ENV)

        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        receipt = hashlib.sha256(f"9:{BASE}:{old}".encode()).hexdigest()
        prior_review = [dict(user=bot, commit_id=old, state="COMMENTED",
                             body=f"<!-- approvabot:{receipt} -->\n{first['body']}")]

        for change, expected in (
            ({"description": "Context line now panics on empty input."}, "panics on empty input"),
            ({"recommendation": "Return early when empty."}, "Return early when empty"),
            ({"title": "Missing empty check"}, "Missing empty check"),
        ):
            with self.subTest(change=change):
                self.pr = [deepcopy(PR) for _ in range(3)]
                self.bot_reviews = prior_review
                self.verdict["findings"] = [dict(unanchored, **change)]
                report = review.review(ENV)
                self.assertEqual(report["comments"], [])
                self.assertIn(expected, report["body"])

        # Mixed review: unchanged body finding is suppressed while new body and inline findings post.
        second_unanchored = dict(FINDING, line=3, evidence="other = 0", title="Unchecked tail",
                                 description="Trailing context lacks check.", recommendation="Validate tail.")
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.bot_reviews = prior_review
        self.verdict["findings"] = [unanchored, second_unanchored, dict(FINDING, line=2)]
        report = review.review(ENV)
        self.assertNotIn("Missing guard", report["body"] + report["fallback"])
        self.assertIn("Unchecked tail", report["body"])
        self.assertEqual(len(report["comments"]), 1)
        self.assertIn("Wrong limit", report["comments"][0]["body"])

    def test_second_head_suppresses_unchanged_overflow_body_findings_and_keeps_inline_dedup(self):
        added = ["value = 2"] + [f"item_{n} = compute({n})" for n in range(2, 13)]
        patch_text = "@@ -1,1 +1,12 @@\n-value = 1\n" + "\n".join(f"+{row}" for row in added)
        findings = [dict(FINDING, line=n, evidence=added[n - 1], title=f"Defect {n}",
                         description=f"Breaks {n}.", recommendation=f"Fix {n}.")
                    for n in range(1, 13)]

        def reset_pr():
            self.pr = [dict(deepcopy(PR), additions=12, deletions=1, changed_files=1) for _ in range(3)]
            self.diff["files"][0].update(additions=12, deletions=1, changes=13, patch=patch_text)

        reset_pr()
        self.verdict["findings"] = findings
        first = review.review(ENV)
        self.assertEqual(len(first["comments"]), 10)
        self.assertIn("Breaks 11.", first["body"])
        self.assertIn("Breaks 12.", first["body"])
        self.assertNotIn("Breaks 1.", first["body"])

        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        receipt = hashlib.sha256(f"9:{BASE}:{old}".encode()).hexdigest()
        prior_comments = [dict(user=bot, id=i, path=c["path"], side=c["side"], line=c["line"],
                               body=f"x\n\n<!-- approvabot-finding:{c['id']} -->")
                          for i, c in enumerate(first["comments"], 10)]
        prior_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                              body=f"<!-- approvabot:{receipt} -->\n" + first["body"].replace(HEAD, old))]

        reset_pr()
        self.bot_comments = prior_comments
        self.bot_reviews = prior_reviews
        self.verdict["findings"] = findings
        unchanged = review.review(ENV)
        self.assertEqual((unchanged["comments"], unchanged["body"], unchanged["fallback"]), ([], "", ""))

        # One materially changed finding posts while the 10 inline and 1 unchanged overflow stay suppressed.
        reset_pr()
        self.bot_comments = prior_comments
        self.bot_reviews = prior_reviews
        updated = list(findings)
        updated[-1] = dict(findings[-1], description="Breaks 12 in a new way.")
        self.verdict["findings"] = updated
        changed = review.review(ENV)
        self.assertEqual(len(changed["comments"]), 1)
        self.assertIn("Breaks 12 in a new way.", changed["comments"][0]["body"])
        self.assertEqual(changed["body"], "")
        for n in range(1, 12):
            self.assertNotIn(f"Breaks {n}.", changed["fallback"])

        # Unreadable comment history still suppresses findings already posted in an earlier review body.
        reset_pr()
        self.bot_comments = {"message": "error"}
        self.bot_reviews = prior_reviews
        self.verdict["findings"] = findings
        fallback_only = review.review(ENV)
        self.assertEqual(fallback_only["comments"], [])
        self.assertIn("Breaks 1.", fallback_only["body"])
        self.assertNotIn("Breaks 11.", fallback_only["body"])
        self.assertNotIn("Breaks 12.", fallback_only["body"])

    def test_body_finding_keys_handles_formatting_side_and_non_finding_text(self):
        self.assertEqual(review.body_finding_keys(None), [])
        self.assertEqual(review.body_finding_keys(""), [])
        self.assertEqual(review.body_finding_keys("Just a note."), [])

        right_11 = (
            "**Wrong limit** · [`example.py:11`](https://github.com/"
            f"{review.REPO}/blob/{HEAD}/example.py#L11)\n\n"
            f"Check @{chr(0x200B)}someone and #{chr(0x200B)}12.\n\n"
            "**Fix:** Restore the limit."
        )
        right_15 = (
            "**Wrong limit** · [`example.py:15`](https://github.com/"
            f"{review.REPO}/blob/{BASE}/example.py#L15)\r\n\r\n"
            "Check @someone and #12.\r\n\r\n"
            "**Fix:** Restore the limit."
        )
        left_11 = (
            "**Wrong limit** · [`example.py:11 (removed)`](https://github.com/"
            f"{review.REPO}/blob/{HEAD}/example.py#L11)\n\n"
            "Check @someone and #12.\n\n"
            "**Fix:** Restore the limit."
        )
        left_19 = (
            "**Wrong limit** · [`example.py:19 (removed)`](https://github.com/"
            f"{review.REPO}/blob/{BASE}/example.py#L19)\n\n"
            "Check @someone and #12.\n\n"
            "**Fix:** Restore the limit."
        )
        self.assertEqual(review.body_finding_keys(right_11), review.body_finding_keys(right_15))
        self.assertEqual(review.body_finding_keys(left_11), review.body_finding_keys(left_19))
        self.assertNotEqual(review.body_finding_keys(right_11), review.body_finding_keys(left_11))
        self.assertEqual(len(review.body_finding_keys(right_11)), 1)

        md_plain = (
            "**Docs drift** · [`style/[legacy] (theme)#1?%é.md:3`](https://github.com/"
            f"{review.REPO}/blob/{HEAD}/style/%5Blegacy%5D%20%28theme%29%231%3F%25%C3%A9.md?plain=1#L3)\n\n"
            "Heading disagrees.\n\n"
            "**Fix:** Update the doc."
        )
        md_other_line = (
            "**Docs drift** · `style/[legacy] (theme)#1?%é.md:9`\n\n"
            "Heading disagrees.\n\n"
            "**Fix:** Update the doc."
        )
        self.assertEqual(review.body_finding_keys(md_plain), review.body_finding_keys(md_other_line))

        related_issue = f"[Issue #11](https://github.com/{review.REPO}/issues/11)"
        related_pr = f"[PR #22](https://github.com/{review.REPO}/pull/22)"
        multi = "\n\n".join(("Preamble", right_11, related_issue, "---", md_plain))
        keys_with_issue = review.body_finding_keys(multi)
        self.assertEqual(len(keys_with_issue), 2)
        self.assertEqual(keys_with_issue[1], review.body_finding_keys(md_plain)[0])
        self.assertNotEqual(keys_with_issue[0], review.body_finding_keys(right_11)[0])
        self.assertNotEqual(keys_with_issue[0],
                            review.body_finding_keys(f"{right_11}\n\n{related_pr}")[0])

    def test_body_dedup_covers_fallback_to_inline_line_shift_left_side_and_related(self):
        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        receipt = hashlib.sha256(f"9:{BASE}:{old}".encode()).hexdigest()

        # Push 1 posts an anchored finding in the review body (e.g. unreadable comments fallback).
        self.bot_comments = {"message": "error"}
        self.verdict["findings"] = [FINDING]
        first = review.review(ENV)
        self.assertEqual(first["comments"], [])
        self.assertIn("Wrong limit", first["body"])

        # Push 2 has readable comments and the same finding shifted to line 2; it must stay suppressed.
        shifted_patch = "@@ -1 +1,2 @@\n-value = 1\n+prep = 0\n+value = 2"
        self.pr = [dict(deepcopy(PR), additions=2, deletions=1) for _ in range(3)]
        self.diff = deepcopy(DIFF)
        self.diff["files"][0].update(additions=2, deletions=1, changes=3, patch=shifted_patch)
        self.bot_comments = []
        self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt} -->\n" + first["body"].replace(HEAD, old))]
        self.verdict["findings"] = [dict(FINDING, line=2)]
        shifted = review.review(ENV)
        self.assertEqual((shifted["comments"], shifted["body"], shifted["fallback"]), ([], "", ""))

        # LEFT (removed) body finding suppresses an unchanged LEFT repeat, but never a RIGHT finding.
        left_finding = dict(FINDING, side="LEFT", evidence="value = 1")
        with patch("review.base_reader", return_value=lambda name: None):
            self.pr = [deepcopy(PR) for _ in range(3)]
            self.diff = deepcopy(DIFF)
            self.diff["merge_base_commit"] = {"sha": old}
            self.bot_comments = {"message": "error"}
            self.bot_reviews = []
            self.verdict["findings"] = [left_finding]
            left_first = review.review(ENV)
            self.assertIn("`example.py:1 (removed)`", left_first["body"])

            prior_left = [dict(user=bot, commit_id=old, state="COMMENTED",
                               body=f"<!-- approvabot:{receipt} -->\n{left_first['body']}")]
            self.pr = [deepcopy(PR) for _ in range(3)]
            self.bot_comments = []
            self.bot_reviews = prior_left
            self.verdict["findings"] = [left_finding]
            left_repeat = review.review(ENV)
            self.assertEqual((left_repeat["comments"], left_repeat["body"], left_repeat["fallback"]), ([], "", ""))

            self.pr = [deepcopy(PR) for _ in range(3)]
            self.bot_comments = []
            self.bot_reviews = prior_left
            self.verdict["findings"] = [FINDING]
            right_after_left = review.review(ENV)
            self.assertEqual(len(right_after_left["comments"]), 1)
            self.assertIn("Wrong limit", right_after_left["comments"][0]["body"])

        # Unanchored body finding with a verified related link and @/# prose deduplicates when unchanged.
        patch_text = "@@ -1,3 +1,3 @@\n keep = 0\n-value = 1\n+value = 2\n other = 0"
        entry = self.fixture_reference(11)
        unanchored = dict(FINDING, line=1, evidence="keep = 0", title="Missing guard",
                          description="Check @someone and #12 before proceeding.",
                          recommendation="Restore the guard.",
                          related={"number": 11, "title": entry["title"]})
        self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
        self.diff = deepcopy(DIFF)
        self.diff["files"][0]["patch"] = patch_text
        self.bot_comments = []
        self.bot_reviews = []
        self.verdict["findings"] = [unanchored]
        rel_first = review.review(ENV)
        self.assertEqual(rel_first["comments"], [])
        self.assertIn(f"[Issue #11]({entry['html_url']})", rel_first["body"])

        prior_rel = [dict(user=bot, commit_id=old, state="COMMENTED",
                          body=f"<!-- approvabot:{receipt} -->\n{rel_first['body']}")]
        self.pr = [dict(deepcopy(PR), body="ApprovaBot context: #11") for _ in range(3)]
        self.bot_reviews = prior_rel
        self.verdict["findings"] = [unanchored]
        rel_repeat = review.review(ENV)
        self.assertEqual((rel_repeat["comments"], rel_repeat["body"], rel_repeat["fallback"]), ([], "", ""))

        self.pr = [deepcopy(PR) for _ in range(3)]
        self.bot_reviews = prior_rel
        self.verdict["findings"] = [{k: v for k, v in unanchored.items() if k != "related"}]
        rel_dropped = review.review(ENV)
        self.assertEqual(rel_dropped["comments"], [])
        self.assertIn("Missing guard", rel_dropped["body"])

    def test_left_body_dedup_handles_anchored_unanchored_and_renamed_transitions(self):
        patch_text = "@@ -1,3 +1,2 @@\n-value = 1\n-other = 1\n-value = 1\n+value = 2\n+other = 2"
        anchored_left = dict(FINDING, line=1, side="LEFT", evidence="value = 1")
        unanchored_left = dict(FINDING, line=2, side="LEFT", evidence="value = 1")
        anchored_right = dict(FINDING, line=1, side="RIGHT", evidence="value = 2")
        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        receipt = hashlib.sha256(f"9:{BASE}:{old}".encode()).hexdigest()

        def set_pr_diff(**file_updates):
            self.pr = [dict(deepcopy(PR), additions=2, deletions=3) for _ in range(3)]
            self.diff = deepcopy(DIFF)
            self.diff["files"][0].update(additions=2, deletions=3, changes=5, patch=patch_text, **file_updates)

        # Anchored LEFT in prior body suppresses unanchored LEFT on later push.
        set_pr_diff()
        self.bot_comments = {"message": "error"}
        self.verdict["findings"] = [anchored_left]
        first_anchored = review.review(ENV)
        self.assertIn("`example.py:1 (removed)`", first_anchored["body"])

        set_pr_diff()
        self.bot_comments = []
        self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt} -->\n{first_anchored['body']}")]
        self.verdict["findings"] = [unanchored_left]
        repeat_unanchored = review.review(ENV)
        self.assertEqual((repeat_unanchored["comments"], repeat_unanchored["body"], repeat_unanchored["fallback"]),
                         ([], "", ""))

        # Unanchored LEFT in prior body suppresses anchored LEFT on later push.
        set_pr_diff()
        self.bot_comments = []
        self.bot_reviews = []
        self.verdict["findings"] = [unanchored_left]
        first_unanchored = review.review(ENV)
        self.assertEqual(first_unanchored["comments"], [])
        self.assertIn("`example.py`", first_unanchored["body"])

        set_pr_diff()
        self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt} -->\n{first_unanchored['body']}")]
        self.verdict["findings"] = [anchored_left]
        repeat_anchored = review.review(ENV)
        self.assertEqual((repeat_anchored["comments"], repeat_anchored["body"], repeat_anchored["fallback"]),
                         ([], "", ""))

        # Anchored linked RIGHT in prior body must not suppress anchored LEFT with identical wording.
        set_pr_diff()
        self.bot_comments = {"message": "error"}
        self.bot_reviews = []
        self.verdict["findings"] = [anchored_right]
        right_first = review.review(ENV)
        self.assertIn(f"[`example.py:1`](https://github.com/{review.REPO}/blob/{HEAD}/example.py#L1)",
                      right_first["body"])

        set_pr_diff()
        self.bot_comments = []
        self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt} -->\n" + right_first["body"].replace(HEAD, old))]
        self.verdict["findings"] = [anchored_left]
        left_after_right = review.review(ENV)
        self.assertEqual(len(left_after_right["comments"]), 1)
        self.assertIn("Wrong limit", left_after_right["comments"][0]["body"])

        # Renamed file LEFT transitions across merge_base presence and anchored <-> unanchored.
        with patch("review.base_reader", return_value=lambda name: None):
            set_pr_diff(filename="new.py", status="renamed", previous_filename="old.py")
            self.diff["merge_base_commit"] = {"sha": old}
            self.bot_comments = {"message": "error"}
            self.bot_reviews = []
            self.verdict["findings"] = [dict(anchored_left, file="new.py")]
            renamed_first = review.review(ENV)
            self.assertIn(f"[`old.py:1 (removed)`](https://github.com/{review.REPO}/blob/{old}/old.py#L1)",
                          renamed_first["body"])

            prior_renamed = [dict(user=bot, commit_id=old, state="COMMENTED",
                                  body=f"<!-- approvabot:{receipt} -->\n{renamed_first['body']}")]
            # Missing merge_base on push 2 falls back to new.py:1 (removed), still suppressed.
            set_pr_diff(filename="new.py", status="renamed", previous_filename="old.py")
            self.bot_comments = {"message": "error"}
            self.bot_reviews = prior_renamed
            self.verdict["findings"] = [dict(anchored_left, file="new.py")]
            no_mb_repeat = review.review(ENV)
            self.assertEqual((no_mb_repeat["comments"], no_mb_repeat["body"], no_mb_repeat["fallback"]),
                             ([], "", ""))

            # Unanchored LEFT on push 2 is also suppressed.
            set_pr_diff(filename="new.py", status="renamed", previous_filename="old.py")
            self.diff["merge_base_commit"] = {"sha": old}
            self.bot_comments = []
            self.bot_reviews = prior_renamed
            self.verdict["findings"] = [dict(unanchored_left, file="new.py")]
            unanchored_renamed = review.review(ENV)
            self.assertEqual((unanchored_renamed["comments"], unanchored_renamed["body"],
                              unanchored_renamed["fallback"]), ([], "", ""))

            # Reverse: unanchored LEFT on renamed file suppresses anchored LEFT on old.py.
            set_pr_diff(filename="new.py", status="renamed", previous_filename="old.py")
            self.diff["merge_base_commit"] = {"sha": old}
            self.bot_comments = []
            self.bot_reviews = []
            self.verdict["findings"] = [dict(unanchored_left, file="new.py")]
            renamed_unanchored = review.review(ENV)
            self.assertIn("`new.py`", renamed_unanchored["body"])

            set_pr_diff(filename="new.py", status="renamed", previous_filename="old.py")
            self.diff["merge_base_commit"] = {"sha": old}
            self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                     body=f"<!-- approvabot:{receipt} -->\n{renamed_unanchored['body']}")]
            self.verdict["findings"] = [dict(anchored_left, file="new.py")]
            renamed_anchored_repeat = review.review(ENV)
            self.assertEqual((renamed_anchored_repeat["comments"], renamed_anchored_repeat["body"],
                              renamed_anchored_repeat["fallback"]), ([], "", ""))

    def test_body_dedup_handles_colon_digit_filenames_without_false_suppression(self):
        patch_text = "@@ -1,2 +1,2 @@\n keep = 0\n-value = 1\n+value = 2"
        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        receipt = hashlib.sha256(f"9:{BASE}:{old}".encode()).hexdigest()

        def set_file(name):
            self.pr = [deepcopy(PR) for _ in range(3)]
            self.diff = deepcopy(DIFF)
            self.diff["files"][0].update(filename=name, patch=patch_text)

        unanchored_colon = dict(FINDING, file="data:42", line=1, evidence="keep = 0")
        anchored_colon = dict(FINDING, file="data:42", line=2, evidence="value = 2")
        unanchored_plain = dict(FINDING, file="data", line=1, evidence="keep = 0")

        # Unanchored data:42 -> anchored data:42:2 is suppressed.
        set_file("data:42")
        self.bot_comments = []
        self.verdict["findings"] = [unanchored_colon]
        first_unanchored = review.review(ENV)
        self.assertIn("`data:42`", first_unanchored["body"])

        set_file("data:42")
        self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt} -->\n{first_unanchored['body']}")]
        self.verdict["findings"] = [anchored_colon]
        repeat_anchored = review.review(ENV)
        self.assertEqual((repeat_anchored["comments"], repeat_anchored["body"], repeat_anchored["fallback"]),
                         ([], "", ""))

        # Anchored linked data:42:2 -> unanchored data:42 is suppressed.
        set_file("data:42")
        self.bot_comments = {"message": "error"}
        self.bot_reviews = []
        self.verdict["findings"] = [anchored_colon]
        first_linked = review.review(ENV)
        self.assertIn(f"[`data:42:2`](https://github.com/{review.REPO}/blob/{HEAD}/data%3A42#L2)",
                      first_linked["body"])

        prior_linked = [dict(user=bot, commit_id=old, state="COMMENTED",
                             body=f"<!-- approvabot:{receipt} -->\n" + first_linked["body"].replace(HEAD, old))]
        set_file("data:42")
        self.bot_comments = []
        self.bot_reviews = prior_linked
        self.verdict["findings"] = [unanchored_colon]
        repeat_unanchored = review.review(ENV)
        self.assertEqual((repeat_unanchored["comments"], repeat_unanchored["body"], repeat_unanchored["fallback"]),
                         ([], "", ""))

        # Anchored linked data:42:2 must not suppress an unanchored finding on file "data".
        set_file("data")
        self.bot_comments = []
        self.bot_reviews = prior_linked
        self.verdict["findings"] = [unanchored_plain]
        other_file = review.review(ENV)
        self.assertIn("`data`", other_file["body"])

        # Unanchored finding on "data" must not suppress an unanchored finding on "data:42".
        set_file("data")
        self.bot_reviews = []
        self.verdict["findings"] = [unanchored_plain]
        plain_first = review.review(ENV)

        set_file("data:42")
        self.bot_reviews = [dict(user=bot, commit_id=old, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt} -->\n{plain_first['body']}")]
        self.verdict["findings"] = [unanchored_colon]
        colon_after_plain = review.review(ENV)
        self.assertIn("`data:42`", colon_after_plain["body"])

    def test_body_dedup_accumulates_across_multiple_reviews_and_receipt_short_circuit(self):
        patch_text = "@@ -1,4 +1,4 @@\n keep_a = 0\n keep_b = 0\n keep_c = 0\n-value = 1\n+value = 2"
        finding_a = dict(FINDING, line=1, evidence="keep_a = 0", title="Issue A",
                         description="Desc A.", recommendation="Fix A.")
        finding_b = dict(FINDING, line=2, evidence="keep_b = 0", title="Issue B",
                         description="Desc B.", recommendation="Fix B.")
        finding_c = dict(FINDING, line=3, evidence="keep_c = 0", title="Issue C",
                         description="Desc C.", recommendation="Fix C.")

        def reset_multi():
            self.pr = [deepcopy(PR) for _ in range(3)]
            self.diff = deepcopy(DIFF)
            self.diff["files"][0]["patch"] = patch_text

        bodies = []
        for item in (finding_a, finding_b, finding_c):
            reset_multi()
            self.verdict["findings"] = [item]
            bodies.append(review.review(ENV)["body"])

        bot = {"login": "github-actions[bot]"}
        old_1, old_2, old_3 = "c" * 40, "d" * 40, "e" * 40
        receipt_1 = hashlib.sha256(f"9:{BASE}:{old_1}".encode()).hexdigest()
        receipt_2 = hashlib.sha256(f"9:{BASE}:{old_2}".encode()).hexdigest()
        receipt_3 = hashlib.sha256(f"9:{BASE}:{old_3}".encode()).hexdigest()

        reset_multi()
        self.bot_reviews = [
            dict(user=bot, commit_id=old_1, state="COMMENTED", body=f"<!-- approvabot:{receipt_1} -->\n{bodies[0]}"),
            dict(user=bot, body=None),
            dict(user=bot, commit_id=old_2, state="DISMISSED", body=f"<!-- approvabot:{receipt_2} -->\n{bodies[1]}"),
            dict(user=bot, commit_id=old_3, state="COMMENTED", body=f"<!-- approvabot:{receipt_3} -->\n{bodies[2]}"),
        ]
        self.verdict["findings"] = [finding_a, finding_b, finding_c]
        combined = review.review(ENV)
        self.assertEqual(combined["comments"], [])
        self.assertNotIn("Issue A", combined["body"] + combined["fallback"])
        self.assertIn("Issue B", combined["body"])
        self.assertNotIn("Issue C", combined["body"] + combined["fallback"])

        # Fallback review body with special title formatting and special filename deduplicates on repeat push.
        special_name = "style/[legacy] (theme)#1?%é.md"
        special_finding = dict(FINDING, file=special_name, title="Check **bold** and `code`.")
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.diff = deepcopy(DIFF)
        self.diff["files"][0].update(filename=special_name)
        self.bot_reviews = []
        self.bot_comments = []
        self.verdict["findings"] = [special_finding]
        special_first = review.review(ENV)
        self.assertEqual(len(special_first["comments"]), 1)

        self.pr = [deepcopy(PR) for _ in range(3)]
        self.bot_reviews = [dict(user=bot, commit_id=old_1, state="COMMENTED",
                                 body=f"<!-- approvabot:{receipt_1} -->\n"
                                      + special_first["fallback"].replace(HEAD, old_1))]
        self.verdict["findings"] = [special_finding]
        special_repeat = review.review(ENV)
        self.assertEqual((special_repeat["comments"], special_repeat["body"], special_repeat["fallback"]),
                         ([], "", ""))

        # Receipt marker for the current head+base pair skips provider invocation.
        head_receipt = hashlib.sha256(f"9:{BASE}:{HEAD}".encode()).hexdigest()
        messages_before = self.messages
        self.bot_reviews = [dict(user=bot, commit_id=HEAD, body=f"<!-- approvabot:{head_receipt} -->\nold")]
        self.assertIsNone(review.review(ENV))
        self.assertEqual(self.messages, messages_before)

    def test_unreadable_comment_history_keeps_the_review_without_line_comments(self):
        self.verdict["findings"] = [FINDING]
        for broken in ({"message": "error"}, [{"user": {"login": "github-actions[bot]"}}]):
            self.pr, self.bot_comments = [deepcopy(PR) for _ in range(3)], broken
            report = review.review(ENV)
            self.assertEqual(report["comments"], [])
            self.assertIn("Restore the limit.", report["body"])
            self.assertNotIn("could not be read", report["body"])

    def test_earlier_finding_on_a_later_comment_page_is_not_reposted(self):
        self.verdict["findings"] = [FINDING]
        [comment] = review.review(ENV)["comments"]
        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        self.bot_reviews = [dict(user=bot, commit_id=old, body=f"<!-- approvabot:9:{BASE}:{old} -->\nold")]
        thread = dict(user=bot, id=77, path="example.py", side="RIGHT", line=1,
                      body=f"x\n\n<!-- approvabot-finding:{comment['id']} -->")
        other = dict(user={"login": "someone"}, id=1)
        self.bot_comments = [dict(other) for _ in range(100)]
        self.later_comments = {2: [thread]}
        self.pr = [deepcopy(PR) for _ in range(3)]
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertEqual(len(self.comment_pages), 1)

    def test_unfinished_comment_history_posts_no_line_comments(self):
        self.verdict["findings"] = [FINDING]
        self.bot_comments = [dict(user={"login": "someone"}, id=1) for _ in range(100)]
        self.later_comments = {p: list(self.bot_comments) for p in range(2, 12)}
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertIn("Restore the limit.", report["body"])
        self.assertEqual(len(self.comment_pages), review.COMMENT_PAGES - 1)

    def test_full_first_comment_page_with_empty_second_page_posts_findings(self):
        self.verdict["findings"] = [FINDING]
        self.bot_comments = [dict(user={"login": "someone"}, id=1) for _ in range(100)]
        self.later_comments = {2: []}
        report = review.review(ENV)
        self.assertEqual(len(report["comments"]), 1)
        self.assertEqual(len(self.comment_pages), 1)
        self.assertTrue(self.comment_pages[0].endswith("&page=2"))

    def test_comment_history_at_max_readable_page_cap_posts_findings(self):
        self.verdict["findings"] = [FINDING]
        other = dict(user={"login": "someone"}, id=1)
        self.bot_comments = [dict(other) for _ in range(100)]
        self.later_comments = {p: list(self.bot_comments) for p in range(2, review.COMMENT_PAGES)}
        self.later_comments[review.COMMENT_PAGES] = [dict(other) for _ in range(99)]
        report = review.review(ENV)
        self.assertEqual(len(report["comments"]), 1)
        self.assertEqual(len(self.comment_pages), review.COMMENT_PAGES - 1)
        self.assertTrue(self.comment_pages[-1].endswith(f"&page={review.COMMENT_PAGES}"))

    def test_exact_full_final_comment_page_fails_closed_without_fetching_next_page(self):
        self.verdict["findings"] = [FINDING]
        self.bot_comments = [dict(user={"login": "someone"}, id=1) for _ in range(100)]
        self.later_comments = {p: list(self.bot_comments) for p in range(2, review.COMMENT_PAGES + 1)}
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertIn("Restore the limit.", report["body"])
        self.assertEqual(len(self.comment_pages), review.COMMENT_PAGES - 1)
        self.assertTrue(self.comment_pages[-1].endswith(f"&page={review.COMMENT_PAGES}"))

    def test_oversized_later_comment_page_fails_closed(self):
        self.verdict["findings"] = [FINDING]
        other = dict(user={"login": "someone"}, id=1)
        self.bot_comments = [dict(other) for _ in range(100)]
        self.later_comments = {2: [dict(other) for _ in range(101)]}
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertIn("Restore the limit.", report["body"])
        self.assertEqual(len(self.comment_pages), 1)

    def test_non_list_later_comment_page_fails_closed(self):
        self.verdict["findings"] = [FINDING]
        self.bot_comments = [dict(user={"login": "someone"}, id=1) for _ in range(100)]
        self.later_comments = {2: {"message": "unexpected"}}
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertIn("Restore the limit.", report["body"])
        self.assertEqual(len(self.comment_pages), 1)

    def test_guards_precede_network(self):
        for key in ("PR", "HEAD_SHA", "BASE_SHA", "GITHUB_EVENT_NAME", "GITHUB_WORKFLOW_REF",
                    "GITHUB_ACTOR", "GITHUB_RUN_ATTEMPT", "CI_RUN_ID",
                    "GITHUB_REPOSITORY_ID", "GITHUB_SHA"):
            with self.subTest(key=key):
                self.assertRaises(ValueError, review.review, dict(ENV, **{key: "wrong"}))
        review.call.assert_not_called()

    def test_wrong_issuer_claims_never_reach_exchange(self):
        expected = dict(self.claims)
        for key in expected:
            with self.subTest(key=key):
                self.pr = [deepcopy(PR) for _ in range(3)]
                self.claims = dict(expected, **{key: "wrong"})
                self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual((self.exchanges, self.messages), (0, 0))

    def test_non_owner_and_draft_pr_never_exchange(self):
        for override in ({"draft": True}, {"user": {"login": "someone"}}, {"author_association": "MEMBER"}):
            self.pr = [dict(deepcopy(PR), **override)]
            self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual((self.exchanges, self.messages), (0, 0))

    def test_previously_published_pair_skips_provider(self):
        self.bot_reviews.append(dict(user={"login": "github-actions[bot]"}, commit_id=HEAD,
                                     body=f"<!-- approvabot:9:{BASE}:{HEAD} -->"))
        self.assertIsNone(review.review(ENV))
        self.assertEqual(self.messages, 0)

    def test_no_forks(self):
        self.pr[0]["head"]["repo"] = dict(REPO, fork=True)
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_stale_before_call(self):
        self.pr[1]["head"]["sha"] = "c" * 40
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_stale_after_call(self):
        self.pr[2]["base"]["sha"] = "c" * 40
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 1)

    def test_wrong_verdict_base(self):
        self.verdict["reviewed_base_sha"] = "d" * 40
        self.assertRaises(ValueError, review.review, ENV)

    def test_truncated_compare(self):
        self.diff["truncated"] = True
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_missing_patch(self):
        self.diff["files"][0]["patch"] = None
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_large_patch(self):
        self.diff["files"][0]["patch"] += "x" * review.MAX_PATCH_BYTES
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def assertSkips(self, reason):
        with self.assertRaises(review.Skip) as caught:
            review.review(ENV)
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual((self.exchanges, self.messages), (0, 0))

    def test_limits_and_stale_revisions_skip_instead_of_failing(self):
        cases = {
            "PR_DRAFT": lambda: self.pr[0].update(draft=True),
            "PR_CLOSED": lambda: self.pr[0].update(state="closed"),
            "PR_MOVED": lambda: self.pr[0]["head"].update(sha="c" * 40),
            "TOO_MANY_FILES": lambda: self.pr[0].update(changed_files=review.MAX_FILES + 1),
            "BASE_MOVED": lambda: setattr(self, "main_tip", "c" * 40),
            "REVIEW_HISTORY_FULL": lambda: self.bot_reviews.extend([{}] * 100),
            "DIFF_TOO_LARGE": lambda: self.diff["files"][0].update(
                patch=self.diff["files"][0]["patch"] + "x" * review.MAX_PATCH_BYTES),
            "DIFF_TRUNCATED": lambda: self.diff.update(truncated=True),
        }
        for reason, mutate in cases.items():
            with self.subTest(reason=reason):
                self.setUp()
                mutate()
                self.assertSkips(reason)

    def test_integrity_failures_are_not_skips(self):
        self.pr[0]["head"]["repo"] = dict(REPO, fork=True)
        with self.assertRaises(ValueError) as caught:
            review.review(ENV)
        self.assertNotIsInstance(caught.exception, review.Skip)
        self.setUp()
        self.verdict["reviewed_base_sha"] = "d" * 40
        with self.assertRaises(ValueError) as caught:
            review.review(ENV)
        self.assertNotIsInstance(caught.exception, review.Skip)

    def test_unknown_skip_reason_is_a_failure(self):
        with self.assertRaises(ValueError) as caught:
            review.Skip("anything from a response")
        self.assertNotIsInstance(caught.exception, review.Skip)


if __name__ == "__main__":
    unittest.main()
