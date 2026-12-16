# Connector adaptation & capability selection

Discover live tool schemas on every new surface; never assume unverified query syntax or field availability.

## 1. Capability Profile Selection Flow

1. **Profile A — Direct API (existing authorized runtime only)**: If the environment already has authorized Drive v3 API access in Python/CLI without requesting credentials, use `files.list` (`trashed = false`, `'<id>' in parents`, explicit `fields` including `sha256Checksum,owners,permissions,trashed,version`) and `changes.list`.
2. **Profile B — Full Folder Listing Connector**: When a connector exposes `list_folder_page` (or verified unbounded parent listing), run BFS folder traversal with `drive_audit.py commit-page` per page.
3. **Profile C — Search-Capped Connector** (e.g., `search_files` / `list_recent_files` / `get_file_metadata` where `topn` or query syntax varies): Check the live tool schema first (e.g., `parentId = '...'` vs `'<id>' in parents`). Combine folder/parent queries, `list_recent_files`, and `createdTime`/`modifiedTime` half-open window splits. If `search_cap_hit` occurs or complete enumeration cannot be proven, mark `completeness = "partial"`.
4. **Profile D — Local Inventory Only**: When no live Drive connector exists, analyze authorized local JSONL/TSV via `drive_audit.py analyze-all` and report `scope_coverage = "unknown"` unless paired with a valid `scan.json`.

## 2. Field Mapping & Error Handling

- `inventory_common.normalize()` maps heterogeneous fields (`id`/`file_id`, `title`/`name`, `fileSize`/`size`/`size_bytes`, `parentId`/`parents`/`parent_ids`, `owner`/`owner_account`, `sha256`/`sha256Checksum`/`sha256_checksum`, `trashed`, `version`/`etag`) and detects intra-row alias conflicts after type normalization.
- **Permissions & ownership**: Missing `permissions` or `visibility_status == "access_not_verified"` cannot prove access preservation. Never infer ownership from the connector account.
- **Pagination & errors**: Follow `next_page_token` even on empty pages; `drive_audit.py commit-page` detects repeated tokens or identical ID-set loops. Stop on `403` (never bypass). On `404`, rediscover from parent listing. On `429`/timeout, back off exponentially keeping the committed cursor. On `invalid argument`, verify exact live schema before retrying or splitting.

*(Note: Historical `legacy-connector.md` observations are superseded by Profile C above.)*

## 3. Page Size & Concurrency Policy (v4.1 Release)

- **Page size**: Always use the runtime connector's supported maximum `page_size` (e.g. `50` for `drive:search_files`) to minimize pagination round-trips.
- **Small vs Large Scans**: Use sequential traversal as the provisional default for small-scale scans. For large-scale scans, parallel sharded workers are selectable (provisional conservative default: 2 concurrent workers; final worker-count policy to be determined via A–E comparative tests).
- **Audit Timing (J1/J2)**: Record `start_utc`, `end_utc`, and `monotonic_ms` per tool call in `trace_<shard>.jsonl`, and pass `parent_phase_elapsed_sec` to `drive_audit.py merge` so parent elapsed time, `trace_span_sec`, and `cumulative_api_ms` remain strictly separated.
