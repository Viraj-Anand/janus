#!/usr/bin/env python3
"""PreToolUse hook: deterministic enforcement of two JANUS invariants.

Prompt-level rules can be skimmed or forgotten; this hook makes two of
them mechanical (pattern adopted from aws/agent-toolkit-for-aws):

1. Secret material must never enter the context window. Findings and
   reports are committed to git and handed to humans — a dumped
   kubeconfig token or Secret payload would persist there. Bulk secret
   dumps are denied: `oc/kubectl get secret` with any whole-object
   output (`yaml`, `json`, `go-template`, `template`, `custom-columns`,
   or a jsonpath over all of `.data` / `.stringData`), in any argument
   order and with quoting stripped; `oc extract secret`; kubeconfig
   credential reads (`config view --raw|--flatten`, `whoami -t`, reading
   a kubeconfig file); `aws secretsmanager get-secret-value`. Reading a
   single named non-credential key via `-o jsonpath='{.data.<key>}'`
   stays possible.

2. JANUS never mutates an AWS support case (doc-search is granted only
   read-only describe_* MCP tools; this closes the AWS-CLI side path).

Reads the PreToolUse JSON from stdin; exits 0 with a deny decision on
stdout to block, exits 0 silently to allow.
"""

import json
import re
import sys

SEGMENT_SPLIT = re.compile(r"\|\|?|;|&&?|\n|\$\(|`")
KUBE_CLI = re.compile(r"(?:^|[\s/])(oc|kubectl)(?:\s|$)", re.I)
SECRET_RESOURCE = re.compile(r"(?:^|\s)secrets?(?:[/\s]|$)", re.I)
OUTPUT_VALUE = re.compile(r"(?:^|\s)(?:-o|--output)(?:=|\s*)(\S+)", re.I)
# jsonpath that names one key under .data/.stringData is a scoped read;
# `{.data}`, `{.data.*}`, `{..data}` and range/items forms dump them all.
JSONPATH_ONE_KEY = re.compile(
    r"^jsonpath=\{\.(?:data|stringData)\.[A-Za-z0-9_.\\-]+\}$"
)


class _SecretDump:
    """oc/kubectl get secret with a whole-object output, any arg order."""

    def search(self, command):
        for seg in SEGMENT_SPLIT.split(command):
            flat = seg.replace('"', "").replace("'", "")
            if not KUBE_CLI.search(flat) or not re.search(r"(?:^|\s)get(?:\s|$)", flat):
                continue
            if not SECRET_RESOURCE.search(flat):
                continue
            for m in OUTPUT_VALUE.finditer(flat):
                fmt = m.group(1)
                low = fmt.lower()
                if low.startswith(("yaml", "go-template", "template", "custom-columns")):
                    return True
                if low.startswith("json") and not low.startswith("jsonpath"):
                    return True
                if low.startswith("jsonpath") and not JSONPATH_ONE_KEY.match(fmt):
                    if re.search(r"(?<![A-Za-z])(data|stringData)\b|\.\.|\*|items", fmt) or fmt.lower() in (
                        "jsonpath", "jsonpath=", "jsonpath={}", "jsonpath={.}"
                    ):
                        return True
        return False


KUBE_SECRET_DUMP = _SecretDump()
KUBECONFIG_READ = re.compile(
    r"\b(oc|kubectl)\b[^|;&]*\bconfig\s+view\b[^|;&]*--(raw|flatten)\b"
    r"|\b(oc|kubectl)\b[^|;&]*\bwhoami\b[^|;&]*(\s-t\b|--show-token\b)"
    # A file reader in command position whose argument is a kubeconfig
    # *path* (`~/.kube/config`, `$KUBECONFIG`, `auth/kubeconfig`), so prose
    # in a heredoc that merely says "kubeconfig" is not a read.
    r"|(?:^|[|;&(\n]|\$\()\s*(?:sudo\s+)?"
    r"(cat|less|more|head|tail|bat|strings|xxd|od|base64|grep|awk|sed)\s"
    r"[^|;&\n]*?(\.kube/config\b|\$\{?KUBECONFIG\b|/kubeconfig\b|(?<=\s)kubeconfig(?=\s*$))",
    re.I,
)
KUBE_SECRET_EXTRACT = re.compile(
    r"\b(oc|kubectl)\b[^|;&]*\bextract\b[^|;&]*\bsecrets?[/ ]", re.I
)
ASM_GET = re.compile(
    r"\baws\b[^|;&]*\bsecretsmanager\b[^|;&]*"
    r"\b(batch-)?get-secret-value\b",
    re.I,
)
AWS_SUPPORT_WRITE = re.compile(
    r"\baws\b[^|;&]*\bsupport\b[^|;&]*"
    r"\b(create-case|resolve-case|add-communication-to-case|"
    r"add-attachments-to-set)\b",
    re.I,
)

RULES = [
    (
        KUBE_SECRET_DUMP,
        "Blocked: full Secret dumps put credential material into the "
        "context window (findings/reports are committed to git). Read "
        "the specific non-credential key you need with "
        "-o jsonpath='{.data.<key>}', or leave secret inspection to "
        "the human.",
    ),
    (
        KUBE_SECRET_EXTRACT,
        "Blocked: `oc extract secret` writes credential material to "
        "disk and into the context window. Read the specific "
        "non-credential key you need with -o jsonpath='{.data.<key>}', "
        "or leave secret inspection to the human.",
    ),
    (
        KUBECONFIG_READ,
        "Blocked: this prints kubeconfig credentials (bearer tokens, "
        "client keys) into the context window. Point the CLI at the "
        "kubeconfig with --kubeconfig/$KUBECONFIG instead of reading it, "
        "and leave credential inspection to the human.",
    ),
    (
        ASM_GET,
        "Blocked: fetching Secrets Manager values puts credentials "
        "into the context window. JANUS stages never need secret "
        "values — leave secret inspection to the human.",
    ),
    (
        AWS_SUPPORT_WRITE,
        "Blocked: JANUS never creates, replies to, or resolves an AWS "
        "support case — only the read-only describe_* operations are "
        "allowed.",
    ),
]


# Monitor runs its `command` in the same shell environment as Bash.
BASH_TOOLS = {"Bash", "Monitor", "run_command"}


def parse_event(data):
    """Extract (is_antigravity, tool_name, tool_input) from a hook payload."""
    if "toolCall" in data:
        tc = data.get("toolCall") or {}
        return True, tc.get("name", ""), tc.get("args") or {}
    return False, data.get("tool_name", ""), data.get("tool_input") or {}


def denied_reason(tool_name, command):
    """The deny reason if this command violates secret/support safety, else None."""
    if tool_name not in BASH_TOOLS or not command:
        return None
    for pattern, reason in RULES:
        if pattern.search(command):
            return reason
    return None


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


def deny(reason, is_antigravity=False):
    json.dump(deny_payload(reason, is_antigravity=is_antigravity), sys.stdout)
    sys.exit(0)


def main():
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        sys.exit(0)

    if not isinstance(data, dict):
        sys.exit(0)
    is_agy, tool_name, tool_input = parse_event(data)
    if not isinstance(tool_input, dict):
        sys.exit(0)
    command = tool_input.get("command") or tool_input.get("CommandLine") or ""
    reason = denied_reason(tool_name, str(command))
    if reason:
        deny(reason, is_antigravity=is_agy)

    sys.exit(0)


if __name__ == "__main__":
    main()
