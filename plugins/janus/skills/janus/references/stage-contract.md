<!-- Part of the janus skill. SKILL.md says when the lead reads this file. -->

# Stage contract

`pipeline.py brief` copies the fenced block below verbatim into every
investigation-stage brief, with `<id>`, `<stage>` and `<skill-dir>`
resolved. This file is its only home — edit the contract here, never in
a brief. The lead reads it when writing a step-5a supplement itself,
which is held to the same contract.

```
Stage contract:
1. Write cases/<id>/findings/<stage>.md FIRST, then run
   python3 <skill-dir>/scripts/findings.py lint cases/<id>/findings/<stage>.md
   and fix every FAIL before SendMessage (a completion notice, not the
   result). Create and change findings/ and results/ files only with
   Write or Edit — never a shell redirect, heredoc, script or `sed -i`,
   and that includes one-line frontmatter updates such as tool_calls or
   duration_s. The evidence chain seals only Write/Edit; any other write
   to a sealed file reads as tampering and stops the case at NEEDS_HUMAN.
1a. If your findings file already exists — you are a resumed stage, or a
   later round — **append with Edit**. A `Write` replaces the file
   wholesale, so a payload holding only your current round silently
   deletes every earlier one. The evidence chain will not catch it:
   Write is a tracked tool, so the smaller file seals as a legitimate
   change. A PreToolUse hook denies the obvious case, but it is a
   backstop, not a licence to reach for Write first.
2. VERIFIED requires tool output you observed in this session. Never
   promote a Basis without new evidence.
3. A tool failure (timeout, unreachable, not indexed) or an unexplored
   layer/phase/angle is a Gap with a reason, never a Negative Result.
   Attempt at least one scoped fallback before recording either.
4. Negative results are evidence — report them explicitly.
5. Downloads, clones and scratch output go under cases/<id>/artifacts/,
   never /tmp or findings/.
6. A hook captures document-reading MCP results verbatim to
   cases/<id>/audit/source-<NNN>-<server>-<tool>.md and names the file.
   Quote what a claim rests on from it; run quotecheck.py on your file:
     > <text copied from the capture>
     > — audit/source-<NNN>-<server>-<tool>.md#L<a>-L<b>
   Details: <skill-dir>/references/source-capture.md.
```
