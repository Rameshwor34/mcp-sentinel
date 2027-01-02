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
