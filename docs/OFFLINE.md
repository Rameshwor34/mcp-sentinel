# Offline inspection

Run from the repository root with Python 3.12. All four commands accept `--out NEW.json` instead of printing the report. Existing output files are never replaced. Exit 0 means report generation succeeded, so inspect the report for findings. Invalid command inputs or output errors return 2.

## Profile inventory

```powershell
python -m cli.main inventory --fixture demo-home --out before.json
python -m cli.main inventory --home demo-home --workspace demo-home --previous before.json
python -m cli.main inventory .mcp.json --cwd . --cwd tests --budget 1048576
```

Select explicit local files or known locations under a supplied home and workspace. Add `--boundary PATH` to search ancestor workspaces up to that directory. Repeat `--exclude DIR` to skip trees. Only config bytes count toward the default 4 MiB budget. Keep the search scope constant for meaningful snapshot differences. The boundary limits parent discovery and does not sandbox file access. Use local paths and local PATH entries. Script checks cover relative Python, JS, PowerShell and shell paths. Inventory does not run launchers. Reports may reveal names and filesystem paths.

## Catalogs

Save two tools/list results as JSON, each with a tools array, optionally inside result.

```powershell
python -m cli.main schema-review first.json --search count --csv fields.csv
python -m cli.main manifest-diff first.json second.json
```

Order snapshots oldest first. Matching input schemas suggest possible renames. The schema report checks common scalar types, bounds, lengths and enum membership. It does not resolve remote references, run regular expressions or certify full schema validity. Search filters field rows only. Keep diffs private since they include changed description words and schema values.

## Sessions

Save one session as UTF-8 JSON Lines with elapsed integer milliseconds.

```jsonl
{"ms":0,"from":"client","message":{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}}
{"ms":4,"from":"server","message":{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}}
{"ms":5,"from":"client","message":{"jsonrpc":"2.0","method":"notifications/initialized"}}
```

Run `python -m cli.main transcript session.jsonl --svg sequence.svg`. Pairing distinguishes request directions. Pending lines may reflect truncated recordings or canceled calls. Lifecycle warnings are diagnostic. This checks envelope structure and ordering, not every MCP method schema. Diagrams contain method names. Use bounded files since reports accumulate in memory.

## Reference material

The implementation uses [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901.txt) for path escaping, [JSON-RPC 2.0](https://www.jsonrpc.org/specification) for response shape and standard errors, and [MCP lifecycle 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle) for initialization order. No downloads occur during analysis.

## Roadmap coverage

The [600 proposals](ZERO_COST_IDEAS_600.md) remain a backlog. This first increment addresses discovery (1â€“20), selected manifest and schema review items (63â€“67, 72â€“73, 78â€“79, 104â€“108, 112â€“117, 120), and saved transcript diagnostics (122â€“123, 141â€“148, 150â€“151, 155â€“157, 159â€“160). Runtime enforcement and dashboard work are separate. See [tests](../tests/test_offline.py) for exercised behavior.

## Audit and SQLite archives

Use trusted local copies with their SQLite sidecar files where applicable. SQLite opens the source in read-only mode. A rehearsal needs temporary disk space for a full copy. Integrity checks concern SQLite structure. Use `audit verify` separately for ledger verification.

```powershell
python -m cli.main storage-review archive.db --baseline older.db --rehearse --minimum-free 104857600
python -m cli.main investigate archive.db --anchor 2025-05-01T01:05:00Z --neighbors 3 --gap 90
python -m cli.main investigate archive.db --case case.json --handoff references.json
```

A case file may contain `{"filters":{"decision":"DENY"},"bookmarks":["evt-1"],"notes":"local only","questions":["Which rule applied?"]}`. Store it in a private case folder. Filter keys are trace_id, agent_id, server_id, tool_name, decision, rule_id and method. The handoff includes only event references and the supplied questions. Review questions for sensitive text yourself. Gaps and clock regressions use sequence order within the selected rows. Monthly sizes estimate JSONL exports of those rows. SQLite object sizes require the optional built-in dbstat table.

## Graph exploration

```powershell
python -m cli.main explore --start agent:quant_alpha --target tool:submit_order --graphml example.graphml
python -m cli.main explore --fixture graph.txt --relation Uses
```

Use `--file` for SentinelGraph JSON or save these lines as graph.txt.

```text
node a Tool "File viewer"
node b Tool "Folder viewer"
node k Credential
edge a Uses k
edge b Uses k
```

Use `--previous` for a snapshot comparison, `--hops` for the undirected neighborhood radius and repeated `--relation` flags to select edges. Routes follow edge direction and stop at five alternatives or 10,000 expansions. The report flags truncated searches. The upstream list includes all reachable predecessors.

These commands address portions of roadmap items 301â€“306, 308â€“315, 318, 320â€“321, 323, 329â€“330, 334â€“335, 337, 341â€“344, 346â€“351, 355â€“356 and 358â€“360.

## Evaluation reports

```powershell
python -m cli.main eval --profile --report run1.json
python -m cli.main eval --profile --report run2.json
python -m cli.main eval-diff run1.json run2.json
python -m cli.main eval --shard 1 2
python -m cli.main eval --shard 2 2
```

Reports include per-category scores, expected allow/block counts and Wilson intervals. Check denominators before interpreting scores. Shards select cases by position starting at one. Run the complete suite for release thresholds. Comparisons assume stable case IDs. Changed outcomes across identical inputs warrant investigation, while deliberate policy edits may also explain a change. Timings are nanoseconds accumulated across profiled runs. This expands items 563â€“569, 572â€“573 and 579.
