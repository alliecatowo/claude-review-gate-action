"""Strict unified diff parser, truncation detector, and changed-line evidence validator."""

from __future__ import annotations

import re
from typing import Any

from .models import DiffBundle, DiffFile, Finding

HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_WS_RE = re.compile(r"\s+")


def normalize_ws(value: str) -> str:
    """Collapse internal whitespace for stable verbatim code evidence matching."""
    return _WS_RE.sub(" ", (value or "").strip())


def _non_negative_int(raw: Any) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return None
    return raw


def parse_and_verify_file_patch(
    *,
    filename: str,
    status: str,
    additions: Any,
    deletions: Any,
    changes: Any,
    patch_raw: Any,
    previous_filename: str = "",
) -> tuple[DiffFile | None, str, str]:
    """Parse a single GitHub compare file entry and fail closed on any truncation/omission."""
    cleaned_name = filename.strip()
    cleaned_status = status.strip().lower()
    cleaned_prev = previous_filename.strip()

    if not cleaned_name:
        return None, "DIFF_UNAVAILABLE", "File entry missing filename"
    if cleaned_name.startswith("/") or ".." in cleaned_name.split("/"):
        return None, "DIFF_UNAVAILABLE", f"Unsafe file path in diff: {cleaned_name!r}"

    adds = _non_negative_int(additions)
    dels = _non_negative_int(deletions)
    chgs = _non_negative_int(changes)
    if adds is None or dels is None or chgs is None:
        return None, "DIFF_UNAVAILABLE", f"Invalid line counts for {cleaned_name!r}"

    if adds + dels != chgs:
        return (
            None,
            "DIFF_TRUNCATED",
            (
                f"Line count mismatch for {cleaned_name!r}: "
                f"additions({adds}) + deletions({dels}) != changes({chgs})"
            ),
        )

    # Pure rename without content changes legitimately has no patch hunks.
    if patch_raw is None or patch_raw == "":
        if cleaned_status == "renamed" and chgs == 0 and cleaned_prev:
            return (
                DiffFile(
                    filename=cleaned_name,
                    status=cleaned_status,
                    additions=0,
                    deletions=0,
                    changes=0,
                    patch="",
                    previous_filename=cleaned_prev,
                ),
                "OK",
                "Pure rename verified",
            )
        return (
            None,
            "DIFF_TRUNCATED",
            (
                f"Patch omitted/truncated or binary file for {cleaned_name!r} "
                f"(status={cleaned_status!r}, changes={chgs}); failing closed"
            ),
        )

    if not isinstance(patch_raw, str):
        return None, "DIFF_UNAVAILABLE", f"Invalid patch type for {cleaned_name!r}"

    lines = _split_patch_lines(patch_raw)
    if not lines:
        return None, "DIFF_TRUNCATED", f"Empty patch text for {cleaned_name!r}"

    changed_new_lines: set[int] = set()
    changed_old_lines: set[int] = set()
    hunk_new_lines: set[int] = set()
    new_line_texts: list[tuple[int, str]] = []
    old_line_texts: list[tuple[int, str]] = []

    in_hunk = False
    old_lineno = 0
    new_lineno = 0
    old_expected = 0
    new_expected = 0
    old_seen = 0
    new_seen = 0
    total_adds_seen = 0
    total_dels_seen = 0
    hunk_count = 0

    for raw_line in lines:
        if raw_line.startswith("@@ "):
            if in_hunk and (old_seen != old_expected or new_seen != new_expected):
                return (
                    None,
                    "DIFF_TRUNCATED",
                    (
                        f"Truncated hunk in {cleaned_name!r}: expected -{old_expected}/+{new_expected}, "
                        f"observed -{old_seen}/+{new_seen}"
                    ),
                )
            match = HUNK_HEADER_RE.fullmatch(raw_line)
            if not match:
                return (
                    None,
                    "DIFF_TRUNCATED",
                    f"Malformed hunk header in {cleaned_name!r}: {raw_line!r}",
                )
            old_lineno = int(match.group(1))
            old_expected = 1 if match.group(2) is None else int(match.group(2))
            new_lineno = int(match.group(3))
            new_expected = 1 if match.group(4) is None else int(match.group(4))
            old_seen = 0
            new_seen = 0
            in_hunk = True
            hunk_count += 1
            continue

        if not in_hunk:
            return (
                None,
                "DIFF_TRUNCATED",
                f"Unexpected content before first hunk header in {cleaned_name!r}",
            )

        if raw_line.startswith("\\"):
            # e.g. "\ No newline at end of file"
            continue
        if raw_line.startswith("+"):
            changed_new_lines.add(new_lineno)
            hunk_new_lines.add(new_lineno)
            new_line_texts.append((new_lineno, raw_line[1:]))
            new_lineno += 1
            new_seen += 1
            total_adds_seen += 1
        elif raw_line.startswith("-"):
            changed_old_lines.add(old_lineno)
            old_line_texts.append((old_lineno, raw_line[1:]))
            old_lineno += 1
            old_seen += 1
            total_dels_seen += 1
        elif raw_line.startswith(" "):
            hunk_new_lines.add(new_lineno)
            old_lineno += 1
            new_lineno += 1
            old_seen += 1
            new_seen += 1
        else:
            return (
                None,
                "DIFF_TRUNCATED",
                f"Malformed or truncated diff line in {cleaned_name!r}",
            )

    if hunk_count == 0 or not in_hunk:
        return None, "DIFF_TRUNCATED", f"Patch for {cleaned_name!r} contained zero valid hunks"

    if old_seen != old_expected or new_seen != new_expected:
        return (
            None,
            "DIFF_TRUNCATED",
            (
                f"Truncated final hunk in {cleaned_name!r}: expected -{old_expected}/+{new_expected}, "
                f"observed -{old_seen}/+{new_seen}"
            ),
        )

    if total_adds_seen != adds or total_dels_seen != dels:
        return (
            None,
            "DIFF_TRUNCATED",
            (
                f"Patch line counts do not match metadata for {cleaned_name!r}: "
                f"patch=+{total_adds_seen}/-{total_dels_seen}, metadata=+{adds}/-{dels}"
            ),
        )

    return (
        DiffFile(
            filename=cleaned_name,
            status=cleaned_status,
            additions=adds,
            deletions=dels,
            changes=chgs,
            patch=patch_raw,
            previous_filename=cleaned_prev,
            changed_new_lines=frozenset(changed_new_lines),
            changed_old_lines=frozenset(changed_old_lines),
            hunk_new_lines=frozenset(hunk_new_lines),
            new_line_texts=tuple(new_line_texts),
            old_line_texts=tuple(old_line_texts),
        ),
        "OK",
        "Patch verified",
    )


def _split_patch_lines(patch: str) -> list[str]:
    """Split on LF only (CRLF tolerated); form feed, U+2028, etc. stay inside a line."""
    lines = patch.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def format_numbered_patch(diff_file: DiffFile) -> str:
    """Render a file patch with explicit 1-based line numbers for accurate finding citations."""
    if not diff_file.patch:
        if diff_file.status == "renamed" and diff_file.previous_filename:
            return f"(pure rename from {diff_file.previous_filename} to {diff_file.filename})"
        return ""

    out: list[str] = []
    old_lineno = 0
    new_lineno = 0
    for raw_line in _split_patch_lines(diff_file.patch):
        if raw_line.startswith("@@ "):
            match = HUNK_HEADER_RE.fullmatch(raw_line)
            if match:
                old_lineno = int(match.group(1))
                new_lineno = int(match.group(3))
            out.append(raw_line)
            continue
        if raw_line.startswith("\\"):
            out.append(raw_line)
        elif raw_line.startswith("+"):
            out.append(f"R{new_lineno}: {raw_line}")
            new_lineno += 1
        elif raw_line.startswith("-"):
            out.append(f"L{old_lineno}: {raw_line}")
            old_lineno += 1
        elif raw_line.startswith(" "):
            out.append(f"  {new_lineno}: {raw_line}")
            old_lineno += 1
            new_lineno += 1
        else:
            out.append(raw_line)
    return "\n".join(out)


def validate_finding_against_diff(finding: Finding, diff: DiffBundle) -> tuple[bool, str]:
    """Verify finding file, line number, side, and verbatim evidence against changed lines."""
    file_map = {item.filename: item for item in diff.files}
    diff_file = file_map.get(finding.file)
    if diff_file is None:
        return False, f"Finding references file {finding.file!r} not present in immutable diff"

    if finding.line < 1:
        return False, f"Finding line must be >= 1 for {finding.file!r}, got {finding.line}"

    if finding.side == "LEFT":
        changed_lines = diff_file.changed_old_lines
        line_texts = diff_file.old_line_map()
    elif finding.side == "RIGHT":
        changed_lines = diff_file.changed_new_lines
        line_texts = diff_file.new_line_map()
    else:
        return False, f"Invalid finding side {finding.side!r}"

    if finding.line not in changed_lines:
        return (
            False,
            (
                f"Finding cites unchanged line {finding.file}:{finding.line} "
                f"(side={finding.side}); must reference an actual changed diff line"
            ),
        )

    primary_text = line_texts.get(finding.line, "")
    norm_primary = normalize_ws(primary_text)
    norm_evidence = normalize_ws(finding.evidence)

    if not norm_evidence:
        return False, f"Finding for {finding.file}:{finding.line} is missing verbatim evidence"

    # Reject trivial 1-2 character evidence unless the changed line itself is that short.
    min_len = min(3, len(norm_primary)) if norm_primary else 1
    if len(norm_evidence) < min_len:
        return (
            False,
            f"Finding evidence for {finding.file}:{finding.line} is too short to be actionable",
        )

    if norm_primary and norm_evidence in norm_primary:
        return True, "Evidence verified on exact changed line"

    # Allow multi-line verbatim snippets spanning contiguous changed lines starting at finding.line.
    run_lines: list[int] = [finding.line]
    cursor = finding.line + 1
    while cursor <= finding.line + 3 and cursor in line_texts:
        run_lines.append(cursor)
        cursor += 1
    if len(run_lines) > 1:
        full_run = normalize_ws(" ".join(line_texts[ln] for ln in run_lines))
        rest_after_primary = normalize_ws(" ".join(line_texts[ln] for ln in run_lines[1:]))
        if norm_primary and norm_evidence in full_run and norm_evidence not in rest_after_primary:
            return True, "Evidence verified across contiguous changed lines"

    return (
        False,
        (
            f"Finding evidence for {finding.file}:{finding.line} ({finding.side}) "
            "does not match changed line content in immutable diff"
        ),
    )
