<!-- Part of the janus skill. SKILL.md says when the lead reads this file. -->

# case.yaml optional fields

Read at intake before setting any optional field (`pipeline.py init`
flags or a tracked Edit of `case.yaml` before step 6). Required fields
and the never-reopen rule stay in SKILL.md.

- `version_scope` — product version(s) in scope, grouped by product
  (e.g. `OCP: ["4.20"]`, `RHEL: ["9.6"]`). A scope entry matches its own
  z-streams (`4.16` covers `4.16.55`); `versioncheck.py` uses it to flag
  off-scope drift.
- `related_cases` — ids of earlier cases this one continues.
- `cluster_context` — kubeconfig context cluster-diag reads; required
  with the `cluster` track (caselint FAILs without it).
- `report_language` — `en` (default) or `ja`. Headings, table headers
  and the label vocabulary stay English in both modes (gate C2/section
  and mechanical checks read them by name). `ja` composes `localize` and
  enables `prosecheck.py`.
- `max_stage_runs` (default `8`), `max_depth` (default `3`) — the step-5
  loop budget: investigation stage runs, and follow-up hops deep.
  `caselint.py` FAILs a non-positive integer; `pipeline.py brief`
  enforces both. Raising either is the human's call.
