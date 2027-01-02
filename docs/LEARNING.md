# Sentinel local workshop

The examples run with standard Python and the project sources. An installed wheel also includes the exercises. No account, remote model or running MCP server is needed.

## Five minutes in a fictional workspace

Run `python -m cli.main learn --progress-file lessons.json`. A temporary folder holds the fictional home, policy, tool descriptions and SQLite ledger. Only the progress file persists. Running the same command again skips completed exercises. Select a lesson by name with --lesson to repeat it. The progress file records passing exercise names and UTC timestamps.

### Discovery and configuration

The discovery exercise reports a missing relative script. A host that launches from another directory may see a different file. Compare --cwd values using inventory before changing the config.

| Example entry | How to read it |
|---|---|
| `{"command":"python","args":["notes.py"]}` | stdio launcher with one relative script. Check where the host starts. |
| `{"command":"python","args":["-m","demo"],"env":{"DEMO":"${env:DEMO}"}}` | A name reference is visible in inventory. Whether substitution occurs depends on the host. |
| `{"url":"http://127.0.0.1:8420"}` | Local URL example for discovery only. This port serves the control plane, so do not register it as a tool server. |

Place a named entry under mcpServers or servers. Inspect fictional configs without launching a process. Try the config glossary with the following command.

```powershell
python -m cli.main review --glossary
```

### Manifest review

Run `python -m cli.main learn --lesson manifest`. Compare the required list before and after the change. Older calls containing id alone need region. Stage a revised catalog against a disposable pin database, read the proposed changes and check your saved calls with schema-review --corpus. Reject a surprise revision by leaving it unaccepted. The native pin covers server, name, description and input schema.

### Policy workshop

```powershell
python -m cli.main design --example
```

Save the example to a file with --out. First read the routine ALLOW case. Change the subject to a name outside the staff group, rerun design and observe the fallback denial. Restore the original subject and change args.amount from 25 to 101. Review the first rule and the shadowed matches. Now try a cap of 100 and note the difference between gt and gte. Update expect only after reviewing the outcome. The design format is a simulator. Use study for the actual Python policy engine.

### From one call to an audit entry

Run `python -m cli.main learn --lesson audit`. The exercise submits two in-memory read requests. Follow the event sequence to identify which one was denied.

1. The client prepares tools/call with a tool name and an arguments object.
2. SentinelGatewayProcessor handles the request. Depending on the call it consults the pinned manifest, argument constraints, local guardrails and PolicyEngine.
3. The gateway records a SecurityEvent through AuditLedger. The ledger serializes concurrent writers and links each row to the previous digest.
4. An allowed call would be forwarded by the proxy. In this exercise no upstream process is launched. The second request references a sensitive file and should be denied.
5. Compare rule_id, trace_id and seq. Trace ID groups related events. Sequence shows insertion order. A denial is an enforced decision, not proof of an incident.

### Read a graph and calculate a tradeoff

Run `python -m cli.main learn --lesson graph`. The edge caller invokes viewer points from the caller to the tool. The edge viewer reads source indicates a direct dependency. A reverse query from source identifies both upstream nodes.

For a small RBCO calculation, assume one path with two edge probabilities of 0.4 and 0.8 and a sink sensitivity of 1. At uncertainty scale 1.25 the edge factors are 0.5 and 1.0. Their product gives 0.5 modeled exposure. Removing either edge leaves zero for this one path. With a utility cost of 0.6 and penalty 0.15, the objective after removal is 0.09. A budget of 0.4 excludes that intervention. A budget of 0.6 admits it unless a protected workflow uses the edge. Real networks can have overlapping paths. This sum is a model score and can exceed one.

## Other fictional examples

These commands emit example data. The docs checker recognizes only exact built-in examples and runs them without a shell.

```powershell
python -m cli.main plan --example
python -m cli.main lineage --example
python -m cli.main deliveries --example
python -m cli.main capacity --example
python -m cli.main trends --example
python -m cli.main study --example
python -m cli.main mask --demo
```

## Decision glossary

| Term | Project meaning |
|---|---|
| ALLOW | Forwarding is permitted for this decision. The server can still fail. |
| DENY | The original call is blocked. Inspect rule_id before changing policy. |
| REQUIRE_HITL | Human review is required. A saved approval does not rerun an operation. |
| Taint | An input classification that can affect a downstream decision. |
| Manifest drift | The observed definition differs from its baseline. Review before updating a pin. |
| Fallback | No explicit rule matched in the design lab. Its fallback is DENY. |
| Blast radius | The graph engine's modeled exposure across selected paths. |

## Troubleshooting by symptom

- If the command is missing, run `python -m cli.main manual --doctor` from the checkout. If Python cannot import cli, check the selected environment and working directory.
- If discovery is empty, select the workspace explicitly. If the diary says missing, inspect the file location. If the result says syntax, inspect the indicated line and column in strict JSON.
- If a tool is blocked, inspect the rule ID. For a manifest mismatch, compare snapshots. For missing inputs, check the field pointer. For pending approval, check the review queue.
- If the inspector is empty, check whether snapshot mode or a filter is active. For a live view, ensure the proxy and UI use the same MCP_SENTINEL_DB path.
- If a migration stops, review the pending journal and current fingerprint. Preserve both copies until the discrepancy is understood.
- If a rehearsal fails, compare the suite digest and host identifier before drawing conclusions about speed or memory.

## Local privacy map

| Component | Data retained |
|---|---|
| Scanner and inventory | Reports may include local paths, server names and findings. The older scan command can show launch details. |
| Pin and approval storage | SQLite stores manifests, reviewers, redacted arguments and review notes. |
| Audit and investigation | Event IDs, timestamps, decisions, selected argument data and investigation sidecars. |
| Migration | Journals and staged copies contain original config secrets. Store in a private directory. |
| Dashboard and editor | Browser storage holds preferences, saved graph positions and optional policy drafts. Event snapshots are explicit downloads. |
| Gateway supervision | Lifecycle reports contain identifiers, variable names, operator bookmarks and diagnostic fingerprints. |
| Learning and rehearsal | Temporary exercises are removed. An explicitly selected registry stores seeds and run metadata. |
| SDK and connectors | Fixture recordings and local outboxes are files the operator selects. Live connectors contact their configured destinations only when used. |

## Uninstall checklist

1. Stop the local proxy and UI. Restore wrapped host configurations from reviewed migration journals before removing Python packages.
2. Confirm each host's original startup entry. Preserve required audit and backup records under the operator's retention policy.
3. If installed through pip, remove the distribution with `python -m pip uninstall mcp-sentinel`. A checkout can be retained separately.
4. Review the default .sentinel directory under the home folder, custom database paths, reports, journal directories and browser storage. Removing the distribution does not remove those records.
5. Remove optional shell completion lines and local environment settings you added. Confirm the host no longer depends on the removed interpreter.

## Contributor ownership and starter work

| Module | Responsibility | Small contribution |
|---|---|---|
| sentinel_core/inventory.py | Config discovery | Add a synthetic portable-profile fixture to test_offline.py. |
| sentinel_core/catalog_review.py | Schema and definition deltas | Add an omitted versus null default example. |
| sentinel_core/gateway.py | Runtime decisions and forwarding | Add a synthetic response test to the gateway suite. |
| sentinel_core/audit.py | Ordered ledger persistence | Exercise reader and writer overlap using disposable SQLite files. |
| sentinel_core/planner.py | Offline policy cuts | Add a graph with equal-cost alternatives. |
| cli/offline.py | Report commands | Extend a command example and test its exit status. |
| web/workspace.js | Event inspection | Test a narrow layout using browser_checks.py. |
| sdks | Public clients | Check a response with an optional property missing in both clients. |

For release fragments use filenames such as gateway.001.md and sdk.002.md in a local folder. Run `python -m cli.main docs --fragments changes --notes release.md`. Use `python -m cli.main docs manifest drift` to search indexed lines and `python -m cli.main docs --verify` to check the designated examples.
