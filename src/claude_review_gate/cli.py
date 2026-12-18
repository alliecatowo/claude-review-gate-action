"""Command-line entry point for preflight, review, gate, publish-comment, and engine-digest."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Sequence

from .anthropic_wif import MAX_IDENTITY_TOKEN_CHARS, WifConfig, WifCredentialSource, WifTokenExchanger
from .comment import GitHubCommentClient
from .github_api import GitHubReadOnlyClient
from .integrity import compute_engine_digest
from .models import CommentPublishResult, GateConfig
from .policy import context_from_github_event, parse_allowed_associations
from .provider import CREDENTIAL_KIND_API_KEY, CREDENTIAL_KIND_WIF
from .runner import (
    append_step_summary,
    build_review_comment_payload_b64,
    finalize_gate_comment_payload_b64,
    format_comment_publish_summary,
    format_gate_summary,
    format_preflight_summary,
    format_review_summary,
    load_event_payload,
    run_gate,
    run_preflight,
    run_publish_comment,
    run_review,
    write_github_output,
)
from .sanitize import redact_secrets, sanitize_error_detail


_BOOL_TRUE_VALUES = frozenset({"1", "true", "yes"})
_BOOL_FALSE_VALUES = frozenset({"0", "false", "no"})
_BOOL_ACCEPTED_FORMS = "'true', 'false', 'yes', 'no', '1', '0'"
_INT_RE = re.compile(r"[+-]?[0-9]+")
_MAX_INT_STR_LEN = 20


def _format_received_value(raw: object) -> str:
    if isinstance(raw, str):
        redacted = redact_secrets(raw)
        if len(redacted) > 80:
            return repr(redacted[:77] + "...")
        return repr(redacted)
    text = redact_secrets(repr(raw))
    if len(text) > 80:
        return text[:77] + "..."
    return text


def _parse_bool(raw: str | None, *, default: bool = False, setting: str = "boolean setting") -> bool:
    expected = (
        f"one of {_BOOL_ACCEPTED_FORMS} "
        f"(case-insensitive, or empty for default {str(default).lower()})"
    )
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {setting} value {_format_received_value(raw)}; expected {expected}")
    lowered = raw.strip().lower()
    if not lowered:
        return default
    if lowered in _BOOL_TRUE_VALUES:
        return True
    if lowered in _BOOL_FALSE_VALUES:
        return False
    raise ValueError(f"Invalid {setting} value {_format_received_value(raw)}; expected {expected}")


def _parse_int(
    raw: str | None,
    *,
    default: int,
    setting: str = "integer setting",
    valid_range: str | None = None,
) -> int:
    range_clause = f" in {valid_range}" if valid_range else ""
    expected = (
        f"a base-10 integer{range_clause} "
        f"(no units or separators, or empty for default {default})"
    )
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {setting} value {_format_received_value(raw)}; expected {expected}")
    stripped = raw.strip()
    if not stripped:
        return default
    if len(stripped) <= _MAX_INT_STR_LEN and _INT_RE.fullmatch(stripped):
        try:
            return int(stripped)
        except ValueError:
            pass
    raise ValueError(f"Invalid {setting} value {_format_received_value(raw)}; expected {expected}")


def _parse_bool_or_default(raw: str | None, *, default: bool = False) -> bool:
    try:
        return _parse_bool(raw, default=default)
    except ValueError:
        return default


def _parse_int_or_default(raw: str | None, *, default: int) -> int:
    try:
        return _parse_int(raw, default=default)
    except ValueError:
        return default


def _config_from_env() -> GateConfig:
    errors: list[str] = []

    try:
        max_diff_bytes = _parse_int(
            os.environ.get("CLAUDE_GATE_MAX_DIFF_BYTES"),
            default=120_000,
            setting="max_diff_bytes (CLAUDE_GATE_MAX_DIFF_BYTES)",
            valid_range="[1024, 500000]",
        )
    except ValueError as exc:
        max_diff_bytes = 120_000
        errors.append(str(exc))

    try:
        max_files = _parse_int(
            os.environ.get("CLAUDE_GATE_MAX_FILES"),
            default=40,
            setting="max_files (CLAUDE_GATE_MAX_FILES)",
            valid_range="[1, 200]",
        )
    except ValueError as exc:
        max_files = 40
        errors.append(str(exc))

    try:
        allow_draft = _parse_bool(
            os.environ.get("CLAUDE_GATE_ALLOW_DRAFT"),
            default=False,
            setting="allow_draft (CLAUDE_GATE_ALLOW_DRAFT)",
        )
    except ValueError as exc:
        allow_draft = False
        errors.append(str(exc))

    return GateConfig(
        mode=os.environ.get("CLAUDE_GATE_MODE", "report-only").strip(),
        opt_in_mode=os.environ.get("CLAUDE_GATE_OPT_IN_MODE", "label").strip(),
        opt_in_label=os.environ.get("CLAUDE_GATE_OPT_IN_LABEL", "claude-review").strip(),
        provider=os.environ.get("CLAUDE_GATE_PROVIDER", "none").strip(),
        model=os.environ.get("CLAUDE_GATE_MODEL", "").strip(),
        max_diff_bytes=max_diff_bytes,
        max_files=max_files,
        allowed_associations=parse_allowed_associations(
            os.environ.get("CLAUDE_GATE_ALLOWED_ASSOCIATIONS", "OWNER,MEMBER,COLLABORATOR")
        ),
        allow_draft=allow_draft,
        config_errors=tuple(errors),
    )


def _cmd_preflight() -> int:
    config = _config_from_env()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    payload = load_event_payload(event_path)
    result, _ = run_preflight(
        event_name=event_name,
        repository=repository,
        event_payload=payload,
        config=config,
    )

    write_github_output(
        github_output,
        {
            "eligible": "true" if result.eligible else "false",
            "reason_code": result.reason_code,
            "head_sha": result.head_sha,
            "base_sha": result.base_sha,
            "pr_number": str(result.pr_number),
            "repository": result.repository,
            "enforcement_mode": result.mode,
            "config_valid": "true" if result.config_valid else "false",
        },
    )
    append_step_summary(step_summary, format_preflight_summary(result))
    print(f"[preflight] eligible={result.eligible} reason={result.reason_code}: {result.reason_detail}")
    return 0 if result.config_valid else 1


def _identity_token() -> str:
    """Read only the short-lived JWT explicitly supplied by a trusted parent job."""
    token = os.environ.get("ANTHROPIC_IDENTITY_TOKEN", "")
    return token if len(token) <= MAX_IDENTITY_TOKEN_CHARS else ""


def _wif_source() -> WifCredentialSource:
    # Reject ambiguity by name, without loading any competing credential values.
    forbidden = {
        "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE",
        "ANTHROPIC_IDENTITY_TOKEN_FILE",
    }
    if forbidden.intersection(os.environ):
        raise ValueError("Remove conflicting Anthropic credential settings for WIF")
    cfg = WifConfig(
        federation_rule_id=os.environ.get("ANTHROPIC_FEDERATION_RULE_ID", ""),
        organization_id=os.environ.get("ANTHROPIC_ORGANIZATION_ID", ""),
        service_account_id=os.environ.get("ANTHROPIC_SERVICE_ACCOUNT_ID", ""),
        workspace_id=os.environ.get("ANTHROPIC_WORKSPACE_ID", ""),
    )
    if (
        not re.fullmatch(r"fdrl_[A-Za-z0-9]+", cfg.federation_rule_id)
        or not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", cfg.organization_id)
        or (cfg.service_account_id and not re.fullmatch(r"svac_[A-Za-z0-9]+", cfg.service_account_id))
    ):
        raise ValueError("Invalid Anthropic WIF identifiers")
    return WifCredentialSource(WifTokenExchanger(cfg, _identity_token))


def _cmd_review() -> int:
    config = _config_from_env()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    github_api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    auth = os.environ.get("CLAUDE_GATE_ANTHROPIC_AUTH", CREDENTIAL_KIND_API_KEY)
    if auth not in (CREDENTIAL_KIND_API_KEY, CREDENTIAL_KIND_WIF):
        raise ValueError("Unknown Anthropic authentication mode")
    wif_source = _wif_source() if auth == CREDENTIAL_KIND_WIF else None
    anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY", "") if auth == CREDENTIAL_KIND_API_KEY else ""

    payload = load_event_payload(event_path)
    event_ctx = context_from_github_event(event_name, repository, payload)
    expected_head_sha = event_ctx.head_sha
    expected_base_sha = event_ctx.base_sha

    client = GitHubReadOnlyClient(token=github_token, api_url=github_api_url)
    verdict = run_review(
        event_name=event_name,
        repository=repository,
        event_payload=payload,
        config=config,
        github_client=client,
        anthropic_api_key=anthropic_api_key,
        anthropic_auth=auth,
        wif_source=wif_source,
    )

    reviewed_base_sha = verdict.base_sha if verdict.exact_head_verified else ""
    comment_payload_b64 = build_review_comment_payload_b64(
        verdict,
        expected_head_sha=expected_head_sha,
        expected_base_sha=expected_base_sha,
        enforcement_mode=config.mode,
    )

    write_github_output(
        github_output,
        {
            "verdict": verdict.verdict,
            "reason_code": verdict.reason_code,
            "reviewed_head_sha": verdict.reviewed_head_sha,
            "reviewed_base_sha": reviewed_base_sha,
            "exact_head_verified": "true" if verdict.exact_head_verified else "false",
            "blocking_count": str(verdict.blocking_count),
            "findings_count": str(len(verdict.findings)),
            "provider": verdict.provider,
            "model": verdict.model,
            "comment_payload_b64": comment_payload_b64,
        },
    )
    append_step_summary(step_summary, format_review_summary(verdict))
    print(
        f"[review] verdict={verdict.verdict} reason={verdict.reason_code} "
        f"provider={verdict.provider} exact_head_verified={verdict.exact_head_verified}"
    )
    return 0


def _cmd_gate() -> int:
    mode = os.environ.get("CLAUDE_GATE_MODE", "report-only").strip()
    configured_provider = os.environ.get("CLAUDE_GATE_PROVIDER", "none").strip()
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    preflight_eligible = _parse_bool_or_default(
        os.environ.get("PREFLIGHT_ELIGIBLE"),
        default=False,
    )
    repository = os.environ.get("PR_REPOSITORY", os.environ.get("GITHUB_REPOSITORY", "")).strip()
    pr_number = _parse_int_or_default(
        os.environ.get("PR_NUMBER"),
        default=0,
    )

    # A missing Actions output is an empty string. Only an explicit "0" clears the gate.
    raw_blocking = os.environ.get("BLOCKING_COUNT", "")
    blocking_count = int(raw_blocking) if re.fullmatch(r"0|[1-9][0-9]{0,8}", raw_blocking) else None

    decision = run_gate(
        mode=mode,
        configured_provider=configured_provider,
        configured_model=os.environ.get("CLAUDE_GATE_MODEL", "").strip(),
        preflight_result=os.environ.get("PREFLIGHT_RESULT", "").strip(),
        preflight_eligible=preflight_eligible,
        preflight_reason_code=os.environ.get("PREFLIGHT_REASON_CODE", "").strip(),
        expected_head_sha=os.environ.get("EXPECTED_HEAD_SHA", "").strip(),
        expected_base_sha=os.environ.get("EXPECTED_BASE_SHA", "").strip(),
        review_result=os.environ.get("REVIEW_RESULT", "").strip(),
        review_verdict=os.environ.get("REVIEW_VERDICT", "").strip(),
        review_reason_code=os.environ.get("REVIEW_REASON_CODE", "").strip(),
        reviewed_head_sha=os.environ.get("REVIEWED_HEAD_SHA", "").strip(),
        reviewed_base_sha=os.environ.get("REVIEWED_BASE_SHA", "").strip(),
        exact_head_verified=_parse_bool_or_default(
            os.environ.get("EXACT_HEAD_VERIFIED"),
            default=False,
        ),
        blocking_count=blocking_count,
        review_provider=os.environ.get("REVIEW_PROVIDER", "").strip(),
        review_model=os.environ.get("REVIEW_MODEL", "").strip(),
    )

    comment_payload_b64 = finalize_gate_comment_payload_b64(
        decision=decision,
        preflight_eligible=preflight_eligible,
        repository=repository,
        pr_number=pr_number,
        review_comment_payload_b64=os.environ.get("REVIEW_COMMENT_PAYLOAD_B64", ""),
    )

    write_github_output(
        github_output,
        {
            "verdict": decision.verdict,
            "reason_code": decision.reason_code,
            "reviewed_head_sha": decision.reviewed_head_sha,
            "expected_head_sha": decision.expected_head_sha,
            "reviewed_base_sha": decision.reviewed_base_sha,
            "expected_base_sha": decision.expected_base_sha,
            "enforcement_mode": decision.enforcement_mode,
            "gate_passed": "true" if decision.gate_passed else "false",
            "comment_payload_b64": comment_payload_b64,
        },
    )
    append_step_summary(step_summary, format_gate_summary(decision))
    print(
        f"[gate] verdict={decision.verdict} reason={decision.reason_code} "
        f"mode={decision.enforcement_mode} exit_code={decision.exit_code}"
    )
    return decision.exit_code


def _cmd_publish_comment() -> int:
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    publish_error = ""
    try:
        publish_enabled = _parse_bool(
            os.environ.get("CLAUDE_GATE_PUBLISH_COMMENT"),
            default=False,
            setting="publish_comment (CLAUDE_GATE_PUBLISH_COMMENT)",
        )
    except ValueError as exc:
        publish_enabled = False
        publish_error = str(exc)

    trust_config = _config_from_env()
    config_errors: list[str] = []
    if publish_error:
        config_errors.append(publish_error)
    if publish_enabled and trust_config.config_errors:
        config_errors.extend(trust_config.config_errors)

    if config_errors:
        result = CommentPublishResult(
            action="skipped",
            reason_code="INVALID_CONFIG",
            reason_detail="; ".join(config_errors),
        )
        write_github_output(
            github_output,
            {
                "comment_action": result.action,
                "comment_id": "",
                "reason_code": result.reason_code,
            },
        )
        append_step_summary(step_summary, format_comment_publish_summary(result))
        print(
            f"[publish-comment] action={result.action} reason={result.reason_code}: "
            f"{result.reason_detail}"
        )
        return 1

    comment_payload_b64 = os.environ.get("CLAUDE_GATE_COMMENT_PAYLOAD_B64", "")
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    github_api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")

    payload = load_event_payload(event_path)
    client = GitHubCommentClient(token=github_token, api_url=github_api_url)
    result = run_publish_comment(
        publish_enabled=publish_enabled,
        comment_payload_b64=comment_payload_b64,
        event_name=event_name,
        repository=repository,
        event_payload=payload,
        trust_config=trust_config,
        comment_client=client,
    )

    write_github_output(
        github_output,
        {
            "comment_action": result.action,
            "comment_id": str(result.comment_id) if result.comment_id is not None else "",
            "reason_code": result.reason_code,
        },
    )
    append_step_summary(step_summary, format_comment_publish_summary(result))
    print(
        f"[publish-comment] action={result.action} reason={result.reason_code}: "
        f"{result.reason_detail}"
    )
    return 0


def _cmd_engine_digest() -> int:
    pkg_dir = Path(__file__).resolve().parent
    print(compute_engine_digest(pkg_dir))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI dispatcher failing closed on any unhandled error."""
    parser = argparse.ArgumentParser(prog="claude-review-gate")
    parser.add_argument(
        "command",
        choices=["preflight", "review", "gate", "publish-comment", "engine-digest"],
    )
    args = parser.parse_args(argv)

    try:
        if args.command == "preflight":
            return _cmd_preflight()
        if args.command == "review":
            return _cmd_review()
        if args.command == "gate":
            return _cmd_gate()
        if args.command == "publish-comment":
            return _cmd_publish_comment()
        if args.command == "engine-digest":
            return _cmd_engine_digest()
        return 1
    except Exception as exc:  # pragma: no cover - fail closed safety net
        if args.command == "review" and os.environ.get(
            "CLAUDE_GATE_ANTHROPIC_AUTH", CREDENTIAL_KIND_API_KEY
        ) != CREDENTIAL_KIND_API_KEY:
            # Never serialize an exception from an identity supplier or load an ambient key.
            print("[review] fatal error in credentialed review (failing closed)", file=sys.stderr)
            return 1
        safe_exc = sanitize_error_detail(
            str(exc),
            secrets=(
                os.environ.get("ANTHROPIC_API_KEY", ""),
                os.environ.get("GITHUB_TOKEN", ""),
            ),
            fallback=type(exc).__name__,
        )
        print(f"[{args.command}] fatal error (failing closed): {safe_exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
