#!/usr/bin/env python3
"""PreToolUse hook: deny a Write that would delete findings from a findings file.

`Write` replaces a file wholesale. A stage resumed for a later round
reads part of its own findings file, writes "its" findings, and silently
destroys every earlier round's — which is exactly what happened in
one case: a resumed iac-author wrote F160-F167 over a file that also
held F80-F89 and F140-F148, deleting 19 findings the report cited in 36
places.

Nothing caught it. `chain.py verify` reported **intact** the whole time,
because `Write` is a tracked tool and the PostToolUse hook dutifully
sealed the smaller file as a legitimate change. The evidence chain
proves a sealed file has not changed by means the chain cannot see; it
says nothing about whether the contents shrank. The loss surfaced only
because a downstream stage's `linkcheck` failed on the orphaned
citations.

So this hook closes the gap the chain structurally cannot: it compares
the `### F<N>` findings in the proposed payload against those already on
disk and denies any Write that drops one. Growing a file, reordering it,
or rewriting a finding's body are all allowed — only *losing* a finding
is refused.

An `Edit` / `MultiEdit` (and Antigravity's `replace_file_content` /
`multi_replace_file_content`) can drop a finding too: an `old_string`
that spans a whole `### F80:` block replaced by an empty `new_string`.
So an edit is applied to the on-disk text in memory and the result is
compared the same way. The first write of a new file is untouched. Only
writes to an existing `findings/*.md` are examined.

Fail-open by design, like the other hooks here: any error exits 0
silently. A guard that blocks real work when it malfunctions is worse
than the failure mode it guards against.
"""

import json
import re
import sys
from pathlib import Path

WRITE_ONLY_TOOLS = {"Write", "write_file", "write_to_file"}
EDIT_TOOLS = {"Edit", "MultiEdit", "replace_file_content", "multi_replace_file_content", "edit_file"}
FINDINGS_FILE = re.compile(r"^.*/cases/[^/]+/findings/[^/]+\.md$")
FINDING_ID = re.compile(r"^###\s+(F\d+)\s*:", re.M)


def parse_event(data):
    """Extract (is_antigravity, tool_name, tool_input) from a hook payload."""
    if "toolCall" in data:
        tc = data.get("toolCall") or {}
        return True, tc.get("name", ""), tc.get("args") or {}
    return False, data.get("tool_name", ""), data.get("tool_input") or {}


def deny_payload(reason, is_antigravity=False):
    if is_antigravity:
        return {"decision": "deny", "reason": reason}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _edits(tool_input):
    """(old, new, replace_all) triples from any supported edit payload."""
    if isinstance(tool_input.get("edits"), list):
        items = tool_input["edits"]
    elif isinstance(tool_input.get("ReplacementChunks"), list):
        items = tool_input["ReplacementChunks"]
    else:
        items = [tool_input]
    out = []
    for e in items:
        if not isinstance(e, dict):
            continue
        old = e.get("old_string", e.get("TargetContent"))
        new = e.get("new_string", e.get("ReplacementContent"))
        if isinstance(old, str) and isinstance(new, str):
            out.append((old, new, bool(e.get("replace_all") or e.get("AllowMultiple"))))
    return out


def edited_content(file_path, tool_input):
    """The file's text after the edit, or None when it cannot be applied."""
    path = Path(file_path).resolve()
    if not FINDINGS_FILE.match(str(path)) or not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    edits = _edits(tool_input)
    if not edits:
        return None
    for old, new, every in edits:
        if not old or old not in text:
            return None  # the tool itself will reject a non-matching edit
        text = text.replace(old, new) if every else text.replace(old, new, 1)
    return text


def lost_findings(file_path, content):
    """Finding IDs present on disk but absent from the proposed content."""
    path = Path(file_path).resolve()
    if not FINDINGS_FILE.match(str(path)) or not path.is_file():
        return []
    existing = FINDING_ID.findall(path.read_text(encoding="utf-8", errors="replace"))
    if not existing:
        return []
    proposed = set(FINDING_ID.findall(content or ""))
    # Order-preserving, so the message reads like the file does.
    return [fid for fid in existing if fid not in proposed]


def deny_reason(lost, file_path):
    name = Path(file_path).name
    shown = ", ".join(lost[:12]) + (" …" if len(lost) > 12 else "")
    return (
        f"Blocked: this write would delete {len(lost)} finding(s) already in "
        f"{name} — {shown}. `Write` replaces the whole file, so a payload "
        "containing only the round you are working on destroys every earlier "
        "round's findings, which the report and the evidence chain both cite. "
        "The chain will NOT catch this: Write is a tracked tool, so the "
        "overwrite gets sealed as a legitimate change.\n\n"
        "Use `Edit` to append or amend in place. If you genuinely need a "
        "whole-file Write, build the payload from the file's *current* full "
        "contents (Read it first) so no finding is lost. If a finding really "
        "should be removed, that is the lead's call, not a side effect of a "
        "write."
    )


def main():
    try:
        data = json.load(sys.stdin)
        is_agy, tool_name, tool_input = parse_event(data)
        if tool_name not in WRITE_ONLY_TOOLS | EDIT_TOOLS:
            return
        file_path = (
            tool_input.get("file_path")
            or tool_input.get("Path")
            or tool_input.get("TargetFile")
        )
        if not file_path:
            return
        if tool_name in EDIT_TOOLS:
            content = edited_content(file_path, tool_input)
            if content is None:
                return
        else:
            content = (
                tool_input.get("content")
                or tool_input.get("Content")
                or tool_input.get("CodeContent")
                or ""
            )
        lost = lost_findings(file_path, content)
        if lost:
            json.dump(
                deny_payload(deny_reason(lost, file_path), is_antigravity=is_agy),
                sys.stdout,
            )
    except Exception:
        pass
    finally:
        sys.exit(0)


if __name__ == "__main__":
    main()
