# Reporting and state templates

## Investigation
Scope (root, depth, account/ownership interpretation), start/observation time, excluded branches, files/folders/shortcuts/unknown size, complete/partial/unknown, failed pages, candidate evidence, no-change statement. For capacity include bin unit/boundaries and managed/other/unknown logical bytes; actual quota unavailable unless measured.

## Plan (human-readable companion to plan.json)
Plan ID / revision / policy version / plan digest / inventory reference. Include full membership in authorized attachment if too large. Show paths, names, IDs (may abbreviate for display only when full mapping exists), exact action and target, purpose, size, keep ID/evidence, ownership/visibility/dependency status, confidence, blockers and dependencies. One row per operation; grouped view must expand to all members.

| Operation | Action | Source → target | Evidence | Safety gates | Status |
|---|---|---|---|---|---|
| M01 | move | current path → verified target | purpose | all checked at preflight | proposed |

Approval: UI when supported, default unchecked, select only eligible group members, all-select excludes trash, explicit submit naming exact plan/revision/IDs. Otherwise ask for explicit ID list or concrete operation. Trash requires separate explicit per-item wording. A large group must display counts and all members, not silently include held entries. New or altered items require review. No live mutation in proposal-only step. A UI that cannot actually submit is not an approval mechanism.

## Execution report
Plan ID/revision, approved count, attempted count, verified count, failed (known not applied), unknown, blocked, declined, already at target (unattributed). List before/after parent/name and evidence per operation; no secret content. Record canonical preservation, coverage of access/link checks, any mismatch, remaining IDs and safe reversal conditions. Counts must reconcile; no estimates counted as verified. No automatic reversal.

## Handoff
Scope/account/policy (not credentials); active plan revision; inventory and checkpoint references; complete vs incomplete scan, cursor/failed branch summary; exact pending, blocked, unknown and verified operations; next action (read-only unless explicitly authorized); save location and known persistence limits. No task claim for missing logs. When allowed save machine-readable records with schema version plus readable Markdown. When not authorized to write Drive logs, return in chat or local attachment and say where actually saved.

Legacy v2 `last_scan` is not automatically a completed watermark. Import candidate IDs only; validate against live metadata. See execution-ledger and scheduled references.
