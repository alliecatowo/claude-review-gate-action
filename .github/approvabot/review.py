"""Owner-only review. Run from the trusted base with the pinned engine."""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import resource
import sys
import urllib.parse

REPO = "alliecatowo/claude-review-gate-action"
MODEL = "claude-sonnet-5-5"
DIGEST = "6bdd563327972511be76340173825ee94fcf5b2fc6271f631693235a31f45986"
OUTPUT_LIMIT = 1536  # Five findings with one suggestion each. 768 cut off at about three.
MAX_PATCH_BYTES = 12000
MAX_FILES = 64
MAX_REQUEST_BYTES = 24000
MAX_PAYLOAD_BYTES = 48000
CI_NAME = "Offline Policy & Security Tests"
REVIEW_MARKER = re.compile(r"<!-- approvabot:([0-9]+):([0-9a-f]{40}):([0-9a-f]{40}) -->")
RECEIPT_MARKER = re.compile(r"<!-- approvabot:([0-9a-f]{64}) -->")
FINDING_MARKER = re.compile(r"<!-- approvabot-finding:([0-9a-f]{16}) -->")
BODY_KEY_PREFIX = "body:"
_UNANCHORED_PREFIX = "unanchored\x1f"
_BODY_HEADER = re.compile(
    r"\*\*(.*)\*\* · (?:`([^`\n]+)`|\[`([^`\n]+)`\]\(https://github\.com/[^)\n]+\))\Z"
)
_BODY_RELATED = re.compile(r"\[(?:Issue|PR) #[1-9][0-9]*\]\(https://github\.com/[^)\n]+\)\Z")
_LOCATION_LINE = re.compile(r":[1-9][0-9]*(?= \(removed\)\Z|\Z)")
CONTRACT = """
Additional output contract:
- Also include "reviewed_base_sha" matching base_sha.
- Report at most 5 findings, most severe first, one per root cause. Report a defect only
  when you can name the input or state that triggers it and the wrong result. Do not report
  praise, restatements of the change, style preferences or guesses about code you cannot see.
- severity: critical = exploitable or irreversible loss. high = wrong result on a normal path
  or a security regression. medium = real defect on an uncommon path. low = small concrete
  improvement. info = note that needs no change. Only critical and high block.
- Cite the line an author would edit. evidence: that line's code without its "R<n>: +" or
  "L<n>: -" prefix.
- Write complete sentences. summary: at most two, saying what changed and the main risk.
  title: under 80 characters. description: at most two, giving trigger and consequence.
  recommendation: one.
- A finding may add "suggestion": {"original": "...", "replacement": "..."} only when replacing
  that single RIGHT line fully fixes it. original is the exact whole line with its indentation.
  Omit suggestion when unsure.
"""


def require(ok):
    if not ok:
        raise ValueError("Review constraint failed")


# Deliberate refusals. Each is a fixed code, never data from a response or an exception.
SKIP_REASONS = {
    "BASE_MOVED": "main moved after CI ran. The next CI run on this PR gets a fresh review.",
    "REVIEW_HISTORY_FULL": "This PR already has 100 or more reviews.",
    "PR_CLOSED": "The pull request is closed or merged.",
    "PR_MOVED": "The pull request head or base changed during the review.",
    "PR_DRAFT": "Draft pull requests are not reviewed.",
    "TOO_MANY_FILES": "The change touches more files than the review limit.",
    "DIFF_TOO_LARGE": "The diff is larger than the review limit.",
    "DIFF_TRUNCATED": "GitHub omitted part of the diff, so it cannot be reviewed in full.",
    "EMPTY_DIFF": "There is no diff to review.",
    "UNSAFE_FILE_NAME": "A changed file name contains control characters.",
    "SECRET_LIKE_CONTENT": "The diff contains text that looks like a credential.",
    "REQUEST_TOO_LARGE": "The review request would exceed the size limit.",
}


class Skip(ValueError):
    """Not eligible for review. Exits 0 with a notice, unlike a verification failure."""

    def __init__(self, reason):
        require(reason in SKIP_REASONS)
        super().__init__(reason)
        self.reason = reason


def skip_unless(ok, reason):
    if not ok:
        raise Skip(reason)


def verify_engine(root):
    """Check the published Python package manifest before importing any engine code."""
    digest = hashlib.sha256()
    for item in sorted(root.rglob("*")):
        require(not item.is_symlink())
        if item.is_file():
            data = item.read_bytes()
            digest.update(item.relative_to(root).as_posix().encode() + b"\0")
            digest.update(str(len(data)).encode() + b"\0" + data)
    require(digest.hexdigest() == DIGEST)
    sys.path.insert(0, str(root.parent.resolve()))


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


COMMENT_PAGES = 10  # At most 1000 earlier review comments are read.


class FederationDenied(Exception):
    """A status-only WIF denial from the configured token endpoint."""


def call(host, method, path, headers, body=None, limit=65536, timeout=30):
    """Direct TLS requests only. No proxies, redirects, retries or response diagnostics."""
    conn = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        if host == "api.anthropic.com" and path == "/v1/oauth/token" and response.status in (400, 401, 403):
            raise FederationDenied(response.status)
        require(response.status == 200)
        data = response.read(limit + 1)
        require(len(data) <= limit)
        return json.loads(data, object_pairs_hook=unique)
    finally:
        conn.close()


def target(e):
    """Bind the owner, repository, workflow, base, PR and head before I/O."""
    require(e["GITHUB_EVENT_NAME"] == "workflow_run" and e["GITHUB_RUN_ATTEMPT"] == "1")
    require(e["GITHUB_REPOSITORY"] == REPO and e["GITHUB_REPOSITORY_ID"] == e["TRUSTED_ID"])
    require(e["GITHUB_REF"] == "refs/heads/main" and e["GITHUB_ACTOR"] == "alliecatowo")
    require(e["GITHUB_WORKFLOW_REF"] == REPO + "/.github/workflows/approvabot-pr.yml@refs/heads/main")
    number, head, base = e["PR"], e["HEAD_SHA"], e["BASE_SHA"]
    require(re.fullmatch(r"[1-9][0-9]{0,8}", number))
    require(head != base and all(re.fullmatch(r"[0-9a-f]{40}", s) for s in (base, head)))
    require(e["GITHUB_WORKFLOW_SHA"] == e["GITHUB_SHA"] == base)
    require(e["READ_TOKEN"] and re.fullmatch(r"[0-9]+", e["TRUSTED_ID"]))
    require(re.fullmatch(r"[1-9][0-9]{0,18}", e["CI_RUN_ID"]))
    return int(number), head, base


def exchange(e):
    """Use the same GitHub OIDC exchange as the isolated manual smoke. No key fallback."""
    for key, pattern in (("TRUSTED_ID", r"[0-9]+"), ("BASE_SHA", r"[a-f0-9]{40}"),
                         ("ORG", r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"),
                         ("RULE", r"fdrl_[a-zA-Z0-9_-]+"), ("ACCOUNT", r"svac_[a-zA-Z0-9_-]+"),
                         ("WORKSPACE", r"wrkspc_[a-zA-Z0-9_-]+")):
        require(re.fullmatch(pattern, e[key]))
    url = urllib.parse.urlsplit(e["ACTIONS_ID_TOKEN_REQUEST_URL"])
    require(url.scheme == "https" and not url.fragment)
    require(re.fullmatch(r"[a-z0-9.-]+\.actions\.githubusercontent\.com", url.netloc))
    require(url.path.startswith("/") and not url.path.startswith("//"))
    require("audience" not in urllib.parse.parse_qs(url.query, keep_blank_values=True))
    path = url.path + "?" + (url.query + "&" if url.query else "")
    path += urllib.parse.urlencode({"audience": "https://api.anthropic.com"})
    jwt = call(url.netloc, "GET", path, {"Authorization": "Bearer " + e["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})["value"]
    require(isinstance(jwt, str) and jwt.count(".") == 2)
    raw_claims = jwt.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(raw_claims + "=" * (-len(raw_claims) % 4)), object_pairs_hook=unique)
    expected = {"event_name": "workflow_run", "repository": REPO,
                "repository_id": e["TRUSTED_ID"], "ref": "refs/heads/main",
                "workflow_ref": e["GITHUB_WORKFLOW_REF"], "workflow_sha": e["BASE_SHA"],
                "aud": "https://api.anthropic.com", "actor": "alliecatowo"}
    require(all(claims.get(key) == value for key, value in expected.items()))
    # Anthropic verifies the token signature and federation policy.
    request = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
               "assertion": jwt, "federation_rule_id": e["RULE"], "organization_id": e["ORG"],
               "service_account_id": e["ACCOUNT"], "workspace_id": e["WORKSPACE"]}
    grant = call("api.anthropic.com", "POST", "/v1/oauth/token",
                 {"Content-Type": "application/json"}, json.dumps(request).encode())
    require(grant["token_type"].lower() == "bearer")
    require(re.fullmatch(r"sk-ant-oat01-[^\s]+", grant["access_token"]))
    require(type(grant["expires_in"]) is int and 0 < grant["expires_in"] <= 3600)
    require(grant["scope"] in ("workspace:developer", "workspace:inference"))
    return grant["access_token"]


def github(e, number, head, base):
    from claude_review_gate.github_api import GitHubReadOnlyClient

    prefix = "/repos/" + REPO
    compare = f"{prefix}/compare/{base}...{head}"

    def get(request, timeout):
        path = request.selector
        require(request.get_method() == "GET" and path in (f"{prefix}/pulls/{number}", compare))
        data = call("api.github.com", "GET", path, dict(request.header_items()), limit=524288)
        if path == compare:
            require(data["base_commit"]["sha"] == base and data["commits"][-1]["sha"] == head)
            require(data["total_commits"] == len(data["commits"]))
            # Old line numbers belong to the merge base, which can be older than base.
            client.merge_base = (data.get("merge_base_commit") or {}).get("sha") or ""
            client.compare_files = data.get("files")
        return 200, json.dumps(data).encode()

    client = GitHubReadOnlyClient(e["READ_TOKEN"], opener=get)
    return client


def base_reader(e, commit):
    """Read one merged file as text. Context is optional, so any failure only leaves it out."""
    def read(name):
        path = f"/repos/{REPO}/contents/{urllib.parse.quote(name)}?ref={commit}"
        try:
            data = call("api.github.com", "GET", path,
                        {"Authorization": "Bearer " + e["READ_TOKEN"], "User-Agent": "ApprovaBot"}, limit=262144)
            require(data["type"] == "file" and data["encoding"] == "base64")
            return base64.b64decode(data["content"]).decode()
        except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
            return None
    return read


def snapshot(client, e, number, head, base):
    from claude_review_gate.policy import context_from_github_event
    from related import opted_in

    data = client.get_pull_request(REPO, number)
    require(data["number"] == number)
    skip_unless(data["state"] == "open" and data["merged"] is False, "PR_CLOSED")
    require(data["base"]["ref"] == "main")
    skip_unless(data["base"]["sha"] == base and data["head"]["sha"] == head, "PR_MOVED")
    skip_unless(data["draft"] is False, "PR_DRAFT")
    require(data["user"]["login"] == "alliecatowo" and data["author_association"] == "OWNER")
    for key in ("head", "base"):
        repo = data[key]["repo"]
        require(repo["full_name"] == REPO and str(repo["id"]) == e["TRUSTED_ID"])
        require(repo["fork"] is False and repo["private"] is False)
    for field in ("changed_files", "additions", "deletions"):
        require(type(data[field]) is int and data[field] >= 0)
    skip_unless(data["changed_files"] > 0, "EMPTY_DIFF")
    skip_unless(data["changed_files"] <= MAX_FILES, "TOO_MANY_FILES")
    # Only the opt-in line is consumed. No PR title or body goes to the model.
    context = context_from_github_event("workflow_run", REPO, {"pull_request": dict(data, title="", body="")})
    return context, opted_in(data.get("body"), number)


def _body_key(location, title, description, recommendation, related):
    raw = "\0".join((location, title, description, recommendation, related))
    return BODY_KEY_PREFIX + hashlib.sha256(raw.encode()).hexdigest()


def _parse_body_findings(text):
    """Yield (plain_loc, linked_loc, title, description, recommendation, related) per finding."""
    if not isinstance(text, str):
        return
    cleaned = text.replace("\r\n", "\n").replace(chr(0x200B), "").strip("\n")
    if not cleaned:
        return
    paragraphs = cleaned.split("\n\n")
    index = 0
    while index + 2 < len(paragraphs):
        header = _BODY_HEADER.fullmatch(paragraphs[index])
        if not header or not paragraphs[index + 2].startswith("**Fix:** "):
            index += 1
            continue
        title = header.group(1)
        plain_loc, linked_loc = header.group(2), header.group(3)
        description = paragraphs[index + 1]
        recommendation = paragraphs[index + 2][len("**Fix:** "):]
        related = ""
        index += 3
        if index < len(paragraphs) and _BODY_RELATED.fullmatch(paragraphs[index]):
            related = paragraphs[index]
            index += 1
        yield plain_loc, linked_loc, title, description, recommendation, related


def body_finding_keys(text):
    """Stable fingerprints for rendered review-body findings across pushes."""
    keys = []
    for plain_loc, linked_loc, title, description, recommendation, related in _parse_body_findings(text):
        location = _LOCATION_LINE.sub("", plain_loc or linked_loc)
        keys.append(_body_key(location, title, description, recommendation, related))
    return keys


def _history_body_keys(text):
    """All candidate dedup keys for findings rendered in an earlier review body."""
    keys = []
    for plain_loc, linked_loc, title, description, recommendation, related in _parse_body_findings(text):
        if linked_loc is not None:
            location = _LOCATION_LINE.sub("", linked_loc)
            keys.append(_body_key(location, title, description, recommendation, related))
            continue
        if plain_loc.endswith(" (removed)") and _LOCATION_LINE.search(plain_loc):
            location = _LOCATION_LINE.sub("", plain_loc)
            keys.append(_body_key(location, title, description, recommendation, related))
            continue
        stripped = _LOCATION_LINE.sub("", plain_loc)
        if stripped != plain_loc:
            keys.append(_body_key(stripped, title, description, recommendation, related))
        keys.append(_body_key(plain_loc, title, description, recommendation, related))
        keys.append(_body_key(_UNANCHORED_PREFIX + plain_loc, title, description, recommendation, related))
    return keys


def _candidate_body_keys(item, rendered, source, code_fn):
    """Candidate dedup keys for a newly rendered finding, accounting for side and renames."""
    parsed = list(_parse_body_findings(rendered))
    if not parsed:
        return []
    plain_loc, linked_loc, title, description, recommendation, related = parsed[0]
    raw_names = [item.finding.file]
    if source is not None and source.status == "renamed" and source.previous_filename:
        raw_names.append(source.previous_filename)
    names = []
    for name in raw_names:
        span = code_fn(name)
        cleaned = span[1:-1] if len(span) >= 2 and span[0] == "`" and span[-1] == "`" else ""
        if cleaned and cleaned not in names:
            names.append(cleaned)
    if not names:
        fallback_loc = _LOCATION_LINE.sub("", plain_loc or linked_loc)
        return [_body_key(fallback_loc, title, description, recommendation, related)]
    keys = []
    for name in names:
        if item.finding.side == "LEFT":
            keys.append(_body_key(f"{name} (removed)", title, description, recommendation, related))
            keys.append(_body_key(_UNANCHORED_PREFIX + name, title, description, recommendation, related))
        else:
            keys.append(_body_key(name, title, description, recommendation, related))
    return keys


def history(e):
    """Confirm the exact default branch. Return this bot's earlier output, or None if done."""
    from present import History

    def get(path):
        return call("api.github.com", "GET", "/repos/" + REPO + path,
                    {"Authorization": "Bearer " + e["READ_TOKEN"], "User-Agent": "ApprovaBot"},
                    limit=2097152)

    repo = get("")
    require(repo["default_branch"] == "main" and str(repo["id"]) == e["TRUSTED_ID"])
    skip_unless(get("/branches/main")["commit"]["sha"] == e["BASE_SHA"], "BASE_MOVED")
    pr, head, base = e["PR"], e["HEAD_SHA"], e["BASE_SHA"]
    reviews = get(f"/pulls/{pr}/reviews?per_page=100")
    require(isinstance(reviews, list))
    skip_unless(len(reviews) < 100, "REVIEW_HISTORY_FULL")
    receipt = hashlib.sha256(f"{pr}:{base}:{head}".encode()).hexdigest()
    last, body_keys = "", {}
    for item in filter(ours, reviews):  # Oldest first.
        raw_body = item.get("body")
        body = raw_body if isinstance(raw_body, str) else ""
        commit_id = item.get("commit_id")
        if commit_id == head and body.startswith(f"<!-- approvabot:{receipt} -->"):
            return None
        rest = ""
        receipt_mark = RECEIPT_MARKER.match(body)
        if receipt_mark:
            if (item.get("state") not in ("PENDING", "DISMISSED")
                    and isinstance(commit_id, str) and re.fullmatch(r"[0-9a-f]{40}", commit_id)):
                last = commit_id
            rest = body[receipt_mark.end():]
        else:
            mark = REVIEW_MARKER.match(body)
            if mark and mark.group(1) == pr and commit_id == mark.group(3):
                if mark.group(2, 3) == (base, head):
                    return None
                last = mark.group(3)
                rest = body[mark.end():]
        if rest and rest.startswith(("\n", "\r\n")) and item.get("state") not in ("PENDING", "DISMISSED"):
            for key in _history_body_keys(rest):
                body_keys[key] = item.get("id")
    keys, spots = dict(body_keys), {}
    try:
        comments, page = [], 1
        while True:  # Full pages mean more may follow. An unfinished history is treated as unreadable.
            suffix = f"&page={page}" if page > 1 else ""
            batch = get(f"/pulls/{pr}/comments?per_page=100&sort=created&direction=desc{suffix}")
            require(isinstance(batch, list) and len(batch) <= 100)
            comments += batch
            if len(batch) < 100:
                break
            require(page < COMMENT_PAGES)
            page += 1
        for item in filter(ours, comments):  # Newest first. GitHub clears line on outdated threads.
            mark = FINDING_MARKER.fullmatch((item["body"] or "").rsplit("\n", 1)[-1])
            if mark and type(item["id"]) is int and type(item.get("line")) is int:
                keys.setdefault(mark.group(1), item["id"])
                spots.setdefault((item["path"], item["side"], item["line"]), item["id"])
    except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
        return History(last, dict(body_keys), {}, False)
    return History(last, keys, spots, True)


def guidance():
    """Repository facts from the trusted base checkout, never from the pull request."""
    text = Path(__file__).resolve().with_name("guidance.md").read_text(encoding="utf-8")
    require(len(text.encode()) <= 2000)
    return "\n" + text


def ours(item):
    return (item.get("user") or {}).get("login") == "github-actions[bot]"


def review(e, stage=lambda label: None):
    """Return the publishable review, or None when this exact pair already has one."""
    from claude_review_gate.prompts import build_system_prompt, build_user_prompt
    from claude_review_gate.sanitize import redact_secrets
    from claude_review_gate.verdict import parse_and_validate_verdict
    from context import TAG, excerpt
    from present import History, Placement, Scope, code, place, render
    from related import CONTRACT as RELATED_CONTRACT, TAG as RELATED_TAG, cited, prompt_section, resolve

    stage("workflow-run binding")
    number, head, base = target(e)
    stage("default branch and review history")
    earlier = history(e)
    if earlier is None:
        return None
    client = github(e, number, head, base)
    stage("pull request state")
    ctx, opted_in = snapshot(client, e, number, head, base)
    stage("diff coverage and size")
    diff, reason, _ = client.get_compare_diff(
        REPO, base, head, max_files=MAX_FILES, max_diff_bytes=MAX_PATCH_BYTES,
        expected_changed_files=ctx.changed_files, expected_additions=ctx.additions,
        expected_deletions=ctx.deletions,
    )
    if diff is None and reason in ("TOO_MANY_FILES", "DIFF_TOO_LARGE", "DIFF_TRUNCATED", "EMPTY_DIFF"):
        raise Skip(reason)
    require(diff and diff.coverage_verified)
    # A file name with control characters could forge a prompt section.
    skip_unless(not any(re.search(r"[\x00-\x1f\x7f]", f.filename + f.previous_filename) for f in diff.files),
                "UNSAFE_FILE_NAME")
    # The replacement has no underscore, so nested tags cannot recombine into a real one.
    prompt = re.sub(f"{TAG}|{RELATED_TAG}", "neutralized-tag", build_user_prompt(ctx, diff), flags=re.IGNORECASE)

    def public(text):
        return redact_secrets(text) == text and "PRIVATE KEY-----" not in text

    def request(content, use_related=False):
        system = build_system_prompt() + CONTRACT + guidance()
        if use_related:
            system += RELATED_CONTRACT
        payload = {"model": MODEL, "max_tokens": OUTPUT_LIMIT, "service_tier": "standard_only",
                   "thinking": {"type": "between_tools"}, "system": system,
                   "messages": [{"role": "user", "content": content}]}
        return json.dumps(payload, separators=(",", ":")).encode()

    stage("prompt safety and request size")
    skip_unless(public(prompt), "SECRET_LIKE_CONTENT")
    body, context_files = request(prompt), 0
    skip_unless(len(body) <= MAX_REQUEST_BYTES, "REQUEST_TOO_LARGE")
    refs = resolve(call, REPO, opted_in) if opted_in else {}
    related = prompt_section(refs)
    if related:
        fuller = request(prompt + related, use_related=True)
        if public(related) and len(fuller) <= MAX_REQUEST_BYTES:
            body, prompt = fuller, prompt + related
        else:
            refs = {}
    if re.fullmatch(r"[0-9a-f]{40}", client.merge_base):
        extra, count = excerpt(diff, base_reader(e, client.merge_base), MAX_REQUEST_BYTES - len(body))
        fuller = request(prompt + extra, use_related=bool(refs))
        if count and public(extra) and len(fuller) <= MAX_REQUEST_BYTES:
            body, context_files = fuller, count
    stage("identity exchange")
    token = exchange(e)
    stage("revision freshness")
    require(snapshot(client, e, number, head, base) == (ctx, opted_in))
    stage("provider response")
    reply = call("api.anthropic.com", "POST", "/v1/messages",
                 {"Authorization": "Bearer " + token, "anthropic-version": "2026-10-21",
                  "Content-Type": "application/json"}, body)
    require(reply["type"] == "message" and reply["role"] == "assistant" and reply["model"] == MODEL)
    stage("complete model output")
    require(reply["stop_reason"] == "end_turn" and len(reply["content"]) == 1)
    block = reply["content"][0]
    require(block["type"] == "text")
    stage("model JSON and revision binding")
    obj = json.loads(block["text"], object_pairs_hook=unique)
    require(obj["reviewed_head_sha"] == head and obj["reviewed_base_sha"] == base)
    # Schema and exact revisions here. place() then checks every quote against the diff, so one
    # bad quote withholds that finding and marks the review incomplete instead of losing it all.
    stage("verdict schema and usage")
    result = parse_and_validate_verdict(
        block["text"], expected_head_sha=head, expected_base_sha=base, repository=REPO,
        pr_number=number, provider="anthropic", model=MODEL,
    )
    require(result.exact_head_verified)
    require(result.reason_code in ("APPROVED", "BLOCKING_FINDINGS", "CHANGES_REQUESTED"))
    n, m = reply["usage"]["input_tokens"], reply["usage"]["output_tokens"]
    require(type(n) is int and type(m) is int and 0 < n <= 32000 and 0 < m <= OUTPUT_LIMIT)
    offers, links = {}, {}
    for finding in obj["findings"]:
        if not isinstance(finding, dict):
            continue
        ref = cited(finding.get("related"), refs)
        if "suggestion" not in finding and ref is None:
            continue
        key = (finding["file"].strip(), finding["line"], finding.get("side", "RIGHT").strip().upper(),
               finding["title"].strip())
        if "suggestion" in finding:
            offers[key] = finding["suggestion"]
        evidence = (finding.get("evidence"), finding.get("description"), finding.get("recommendation"))
        if ref is not None and all(isinstance(text, str) for text in evidence):
            links[key + tuple(text.strip() for text in evidence)] = ref
    stage("finding verification")
    placement = place(result.findings, diff, offers, links)
    scope = Scope(REPO, number, head, base, CI_NAME, e["CI_RUN_ID"], MODEL, n, m, context_files)
    stage("revision freshness")
    require(snapshot(client, e, number, head, base) == (ctx, opted_in))
    stage("review rendering")
    # Preserve the original paths: the engine normalizes filename edge whitespace.
    paths = {item["filename"]: item.get("previous_filename") for item in client.compare_files
             if isinstance(item.get("filename"), str)}
    if any(isinstance(key, str) and key.startswith(BODY_KEY_PREFIX) for key in earlier.keys):
        empty = History("", {}, {}, False)
        seen = dict(earlier.keys)
        sources = {item.filename: item for item in diff.files}
        for item in placement.items:
            if item.finding.severity == "info" or item.key in seen:
                continue
            rendered = render(result, Placement([item], ()), diff, empty, scope,
                              merge_base=client.merge_base, paths=paths)["body"]
            if any(key in seen for key in _candidate_body_keys(item, rendered, sources.get(item.finding.file), code)):
                seen[item.key] = True
        earlier = earlier._replace(keys=seen)
    return render(result, placement, diff, earlier, scope, merge_base=client.merge_base, paths=paths)


if __name__ == "__main__":
    # Only fixed stage names may enter the diagnostic, never exceptions or response data.
    phase = "trusted engine verification"

    def record_stage(label):
        global phase
        phase = label

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        verify_engine(Path("engine/src/claude_review_gate"))
        # Isolated mode omits the script directory. It comes from the trusted base checkout.
        sys.path.append(str(Path(__file__).resolve().parent))
        checked = review(os.environ, record_stage)
        record_stage("report encoding")
        if checked is None:
            print("Already reviewed this exact pair.")
            sys.exit(0)
        if not checked["body"] and not checked["comments"]:
            print("No new publishable findings.")
            sys.exit(0)
        encoded = json.dumps(checked, separators=(",", ":")).encode()
        require(len(encoded) <= MAX_PAYLOAD_BYTES)
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text(checked["fallback"], encoding="utf-8")
        # Encode the bounded review as data for the separate publisher.
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            print("report=" + base64.b64encode(encoded).decode(), file=stream)
            for key in ("pr", "head", "base"):
                print(f"{key}={checked[key]}", file=stream)

    except Skip as skipped:
        # Fixed text only. A skip is a decision, not a fault, so the run stays green.
        print(f"::notice title=ApprovaBot skipped ({skipped.reason})::{SKIP_REASONS[skipped.reason]}")
        sys.exit(0)
    except FederationDenied as failure:
        sys.exit(f"Anthropic federation refused the verified workflow-run identity (HTTP {failure.args[0]}).")
    except Exception:
        sys.exit(f"No verified report. Failed during {phase}.")
