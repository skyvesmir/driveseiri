# Connector adaptation

Discover live tool schemas on every new surface. Current observed tool definitions (2026-12-09) below are not guarantees of returned fields, rights or throughput. Read the installed Drive skill too. Use provider IDs/URLs as required and verify them; avoid unbounded broad search. Keep connector and legacy argument shapes distinct.

| Capability | Current interface | Notes |
|---|---|---|
| profile | `get_profile({})` | current account, not proof of file ownership |
| direct listing | `list_folder_page({url,page_size,page_token})` | canonical folder URL or root; maximum 1000; follow next_page_token even on empty page |
| metadata | `get_file_metadata({fileId,fields})` | output may have id,title,mime_type,size,parent_ids,modified_time,md5_checksum,sha256_checksum,permissions,source_visibility_status,shortcut_target_id; fields selection does not guarantee exposed owner/capability fields |
| search | `search({query,special_filter_query_str,topn,best_effort_fetch:false})` | raw Drive v3 q, `trashed = false`, `'<folder>' in parents`; legacy search may be capped. Explicit item_type/page_token metadata paging when supported; use list for all direct children. |
| content | `fetch({url})`, native document tools | readable representation may be truncated/transformed; not raw proof |
| raw | `fetch({url,download_raw_file:true,include_base64:false})` | file_uri may be connector-only, not a local path; raw limits vary. A past 347.61 MB archive failed with 413/256 MiB cap. Do not assume universal threshold. |
| versions | `list_file_revisions({fileId,pageSize,pageToken})`, `fetch_file_revision` | history may be partial; compare relevant versions only |
| mkdir | `create_folder({name,parent_folder})` | authorized only, verify target and inherited visibility |
| move | `update_file({fileId,addParents,removeParents})` | source ID from latest metadata, target ID verified; omit name and file_uri |
| rename | `update_file({fileId,name})` | separate authorized operation, Obsidian constraints apply |
| trash | `trash_file({url})` | only if explicitly approved per item and policy permits; never delete_file |

If current tool result says visibility `access_not_verified`, or permissions are omitted, do not call private. Owner role in complete permissions or reliable ownership evidence may establish ownership; if unavailable, hold. Check source and destination permissions, inherited audience, needed access and shared drive restrictions. Never change access directly. A limited `canShare` is not a guarantee of move capability. Do not mistake a file owner for the connector account. Search results and folder IDs can be stale or incomplete.

List pagination: hold queue and cursor, mark folder complete only once terminal page succeeds. Repeated token/error/incomplete response -> partial; invalid cursor -> restart that folder and dedupe by full ID. Search no hits is not proof of no references. Do not run browser bulk mutations to compensate for missing tools. Use explicit capability fallbacks.

Error handling: 403 stop; 404 verify ID and access from parent; 413 use metadata/partial evidence and hold unsupported conclusions; 429/timeout/limit reconcile state before retry; never blindly replay writes. Native export is not raw binary equality; API quotas and field availability vary. If using legacy connector see `legacy-connector.md` only when that schema actually exists.
