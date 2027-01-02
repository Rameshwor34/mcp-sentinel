# Offline inspection

Run from the repository root with Python 3.12. Report commands accept `--out NEW.json` instead of printing the report. Existing output files are never replaced. Exit 0 means report generation succeeded, so inspect the report for findings. Invalid command inputs or output errors return 2.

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

Use the [numbered roadmap](ZERO_COST_IDEAS_600.md) to find the original requirements. The sections below describe supported workflows, commands and limitations.

## Configuration review and migration

For roadmap 21–40, run a local review with masked config evidence. Scope is the selected server configs and config detectors. Use tool manifests separately for tool-level checks.

```powershell
python -m cli.main review --glossary
python -m cli.main review .mcp.json --out baseline.json
python -m cli.main review .mcp.json --baseline baseline.json --settings review.json --gate
python -m cli.main review .mcp.json --server demo --rule CONFIG_SHELL_EXEC
```

Example review.json using a finding ID from baseline.json

```json
{"owners":{".":"platform"},"notes":{"ID":"Reviewed locally"},"exceptions":{"ID":{"reason":"Synthetic example","expires":"2028-01-01"}}}
```

The expiration date is the first local date when a finding returns. A gate returns 1 for newly active findings and 2 for incomplete input. Compare identical file, server and detector scopes. The notebook reports which dismissed IDs still match. Reports include server names, declared permissions, environment key names, reviewer text and paths. Avoid secrets in those fields.

For roadmap 41–60, preview changes on disposable copies first. Only apply a trusted preview with the same input arguments. Use an installed Python environment containing Sentinel when launching outside the source checkout.

```powershell
python -m cli.main migrate --echo
python -m cli.main migrate .mcp.json --server demo --stage staged
python -m cli.main migrate .mcp.json --server demo --journal private-history --out preview.json
python -m cli.main migrate .mcp.json --server demo --journal private-history --apply preview.json
```

Use `--restore PATH_TO_JOURNAL_ENTRY` in both the preview and apply steps to undo a change. To restore individual entries add `--server NAME`. Keep staged files and journals outside version control in a private directory. They contain original command and environment values. Receipts omit those values. Rotation retains five journals per config by default. Set `--keep` to adjust. Inputs must be strict UTF-8 JSON. Indentation, newline style and BOM are retained for typical consistently formatted files. Whitespace around individual values may change.

Each replacement is atomic per file. A group of files is preflighted together but may be partially applied if interrupted. Review any .pending journal before proceeding. Compare its original and proposed fingerprints with the current preview's original fingerprint. Archive the pending file outside the journal once reconciled. Re-preview the remaining files. Avoid simultaneous writers. Existing wrappers are reported and skipped. The echo check runs a bundled synthetic child, never the commands in the input config.

## Local masking and lineage

For items 261–280 the mask command checks a local JSON document. It prints aggregate diagnostics and placeholder samples. Only demo mode prints the original fictional document.

```powershell
python -m cli.main mask --demo
python -m cli.main mask report.json --policy policy.json --export sanitized.json
```

A policy such as `{"style":"alias","budget":10,"fields":{"/client/id":"fixed"},"headers":["Content-Type"]}` assigns per-report pseudonyms, retains at most ten masked samples, and hides a chosen field using a fixed token. Other supported styles are category and fixed. Header names are case-insensitive. Secrets identified by key are masked even if their header is listed. Embedded JSON must occupy a complete string. Text patterns have limited coverage. Inspect the result before sharing it. This is a separate artifact inspector and leaves runtime gateway behavior unchanged.

For items 281–300, use field-level transfer metadata with a unique event ID for each field observation.

```powershell
python -m cli.main lineage --example --out flow.json
python -m cli.main lineage flow.json --out history.json --evidence links.json
python -m cli.main lineage flow.json --focus three --depth 5 --label private
python -m cli.main lineage flow.json --previous history.json
```

Each event inherits the union of parent labels plus its own labels, except categories explicitly released with a reason. The report records observed durations, loops, missing references, destinations and label origins. Exit 1 means an expected label set differed. Exit 2 includes incomplete ancestry. A focus query bounds parent traversal. A label filter narrows displayed events. Evidence contains only selected identifiers and links. Use non-sensitive IDs. These files describe a supplied history or synthetic scenario. They do not infer individual field transitions from ordinary gateway logs.

## Approval review

Items 241–260 use the local approval queue. Practice with a dedicated new database.

```powershell
python -m cli.main reviews training.db --training
python -m cli.main reviews training.db --one --policy checks.json
python -m cli.main reviews training.db --policy checks.json --change action.json
```

Example checks.json

```json
{"version":"local-v1","abandoned_seconds":3600,"tools":{"transfer":{"priority":4,"ttl_seconds":600,"checklist":["Verify scope"]}}}
```

Use one action per invocation, always supplying the ID and latest version from the report. For example, `{"id":"apr_example","version":0,"actor":"amy","action":"claim"}`. Use the same policy file throughout a review. Previously claimed queue items require the reviews command. Legacy decisions continue to work on unclaimed requests.

| Action | Extra fields or effect |
|---|---|
| claim | Start a review and capture the checklist |
| draft | decision APPROVED or DENIED plus note or preset |
| undo | Discard an unsent draft |
| clarify | note with missing context, blocks submission |
| pause | until as ISO timestamp with offset |
| resume | note required for early resume |
| handoff | to and note, clears draft |
| refresh | Capture updated policy and discard draft |
| submit | checked array with checklist texts for approvals |

This records decisions locally. It does not execute a tool or authenticate reviewer names. Treat the policy, action files and database as trusted local inputs. Restrict their filesystem permissions. Receipt timing splits first claim from subsequent elapsed review time, including pauses. Similarity uses the available redacted arguments, so masked differences may be invisible.

## Incident response

Items 421–440 use a local SQLite case database. Use `--exercise` consistently for simulations. The exercise namespace is separate from live records. Start from the rows of an investigate report.

```powershell
python -m cli.main incidents cases.db --exercise --alerts audit.json --change create.json
python -m cli.main incidents cases.db --exercise --change next.json
python -m cli.main incidents cases.db --exercise --since 2026-01-01T00:00:00Z
python -m cli.main incidents cases.db --exercise --archived --search demo
python -m cli.main incidents cases.db --exercise --postmortem CASE_ID review.md
```

For create.json use `{"action":"create","owner":"team","actor":"sam","title":"Demo","events":["EVENT_ID"]}`. Local defaults assign critical for confirmed_loss true, high for a denial or three or more traces, medium for more than two affected names, otherwise low. Check those defaults against local practice.

Other actions include id, version and actor. Use `{"id":"CASE_ID","version":1,"actor":"sam","action":"advance","to":"investigating"}` to start. The subsequent stages are contained, recovered and closed. Actions title, owner, note and factor take text. Link takes other with a related case ID. Task takes text and kind (containment, recovery or followup). Followups require due as YYYY-MM-DD. Complete takes the exact task text. Containment and recovery each require completed criteria. All tasks must be done before closure. Closed cases stay searchable.

## SDK sessions and API contracts

For items 521–560 run the fictional Python client or generate an offline reference.

```powershell
python -m sdks.python.mcp_sentinel_sdk
python -m cli.main contract --html reference.html --types api.d.ts --out contract.json
python -m cli.main contract --previous earlier-openapi.json --coverage tested.json
node tests/sdk_contract.mjs
```

The last command uses a local Node installation with TypeScript stripping (tested on Node 24). It intercepts fetch with fictional data. The Python client uses only the standard library and Sentinel. Supply a JSON array of tested operations such as `["GET /healthz"]` for a coverage comparison. Type declarations model the supported object, array, primitive and nullable shapes. Unknown shapes become unknown. The source checkout supports comparison with TypeScript routes. The Python wheel includes the control plane specification.

```python
from sdks.python.mcp_sentinel_sdk import SentinelClient, deadline, correlation

with SentinelClient() as client, deadline(5), correlation("local-review"):
    for event in client.events(size=25):
        print(event["seq"])
```

Use `from_config` with a JSON file containing base_url and timeout. Pass credentials separately. Optional before and after callbacks receive masked request metadata. Use `async_call("health")` for a single request in an asyncio worker. The shared deadline limits remaining socket timeout and checks elapsed time after return. It cannot forcibly cancel a running transport. Set record=True to keep masked responses keyed by request path and call save with a new local path. Review fixtures for unrecognized sensitive data before sharing.

The events API accepts limit from 1 to 500 and an exclusive before sequence number. An intermediate page looks like `{"events":[{"seq":2}],"next_before":2}`. The final page can return `{"events":[{"seq":1}],"next_before":null}`. An empty page has events set to an empty array. Both clients accept an omitted final cursor. Bad pagination returns HTTP 400 with error invalid_page. Readiness failures return 503 with ready false and either audit status or error. An unknown route returns 404 with an error field. SDK TransportError covers HTTP and connection failures. ValidationError covers invalid shapes and arguments.

## Reproducible replay

For items 221–240 start with a fictional comparison. The strict candidate deliberately exceeds the zero-denial budget and returns 1.

```powershell
python -m cli.main study --example --out candidates.json
python -m cli.main study candidates.json --save-expected expected.json --out comparison.json
python -m cli.main study candidates.json --golden expected.json --checkpoint state.json
```

For historical runs use `--events` with the JSON array from audit list. Remove the synthetic list from the settings if it is unwanted. Each candidates entry accepts PolicyConfig fields. The optional settings tools, from (inclusive ISO time), until (exclusive ISO time), exclude (event ID to reason), sample, seed, weights (tool to nonnegative weight), slice_hours and checkpoint_every select the study. Sampling preserves at least one representative per observed decision. Reuse only trusted checkpoints from identical inputs and software. Start a fresh checkpoint when the evaluator changes. Reports include event references, policy settings and outcomes. Review redacted inputs before relying on replay since omitted values can change the decision. Within budget, lower weighted change ranks first. A changed expected outcome also returns 1.

## Behavior and metrics

For items 381–420 choose an investigate report, audit list array or generated example.

```powershell
python -m cli.main trends --example --out observations.json
python -m cli.main trends observations.json --out baseline.json
python -m cli.main trends observations.json --previous baseline.json --freeze --hours 24 --unit s
```

A local config file accepted by --config can contain `{"minimum":5,"threshold":3,"utc_offset_minutes":60,"series_limit":100,"objective":{"latency_ms":100,"success_pct":99}}`. Optional exclude pairs are half-open ISO maintenance intervals. Roles map tool names to groups and feedback maps event IDs to reviewer classifications. When present, args_bytes, error and counter provide size, error streak and restart information. Missing optional data cannot establish whether errors occurred. Trace IDs approximate sessions. Profiles use median and scaled median absolute deviation. Frozen comparisons retain prior reference profiles. The reset preview lists those profiles without modifying them. Agent counters are bounded. Exact cardinality counts, session analysis and the input array still require memory proportional to the data. The artifact size estimate covers serialized aggregates, not total process memory.

## Policy design lab

Roadmap 181–220 uses a local JSON design format. It never installs a policy or changes the live gateway. The existing PolicyConfig study command is the runtime simulator. This design lab checks first-match draft rules and compares wildcard matching to a compiled inventory expansion over the included scenarios.

```powershell
python -m cli.main design --example --out demo.json
python -m cli.main design demo.json --editor draft.html --boolean tainted --offset 345 --subject demo
python -m cli.main design demo.json --at 2027-02-01T12:00:00Z --format formatted.json
```

Open draft.html locally for synthetic draft editing. It saves to browser storage when available. Download a JSON copy, keep any included files alongside it, then run design again. Use JSON comment or rationale fields to preserve notes during formatting. The formatter accepts strict JSON. File includes use an include array of relative paths under the root policy directory. Included rules take precedence in listed order.

Rules have a unique id, an effect (ALLOW, DENY or REQUIRE_HITL), a tool glob, optional subject (literal, * or @group), owner, rationale and when list. A condition is a named snippet or an array with field, comparison (eq, ne, lt, lte, gt, gte) and literal. Use dot paths for arguments. Missing conditions fail to match. No match defaults to DENY. Define hour schedules with utc_offset_minutes and optional expires timestamps. Scope uses only identity, tool and supplied time. Complete context belongs in cases. The first matching rule wins. A failed expect assertion or disagreement between expanded and unexpanded matches returns 1.

## Dashboard and accessibility

Run `python -m cli.main ui`, then open the loopback address it prints. The interface scripts and translation file are served from the same origin under the existing content security policy. No CDN is required.

For items 481–520 press Ctrl+K (Cmd+K on macOS) or select Find a view. The inspector displays the latest 500 events, refreshed every ten seconds while the page is visible. Pause retains the newest page in memory and counts unseen IDs in that page. Use audit exports for longer histories. Snapshot mode suspends live polling and replaces only the event selection and its overview count. Other panels retain the preceding workspace data. Snapshot exports contain identifiers. They exclude call arguments and results. Treat them as private.

Use View options for width, density, text spacing, start view and language previews. Selected columns and preferences are browser-local. The inspector height is resizable. Reset view leaves the source records alone. Filters and event sorting are temporary. Graph nodes support left/right navigation and up/down neighbor selection. The browser contrast and target-size check is a diagnostic aid. The editable web/labels.json catalog covers navigation and common controls. Data and explanatory text remain in English.

Optional browser regression tests use a locally available Playwright Python package and installed Edge or Chrome. Run `python tests/browser_checks.py` with BROWSER_CHANNEL set to msedge or chrome. Tests use temporary storage and fictional configs.

## Catalog acceptance, locks and schema examples

For items 61–80 start with a disposable database. Provide tools, optional resources (keyed by uri), and optional prompts (keyed by name) in a single snapshot.

```powershell
python -m cli.main catalog trial.db --server local --stage server.json
python -m cli.main catalog trial.db --server local --accept REVIEW_TOKEN --author demo --comment "Compared with approved revision"
python -m cli.main catalog trial.db --server local --tool lookup --field /properties/query --rehearse
```

Stage and review one server at a time. Acceptance updates native tool pins in the selected database. Existing pins for absent tools remain in place. Output schemas, annotations, resources and prompt changes are tracked in the version history. They do not expand the native gateway's hash inputs. Rehearsal compares restored native pins against the current catalog. Catalogs and comments may contain sensitive metadata.

For items 81–100 use the portable lock command. Paths resolve in lexical order, with the first definition winning. Within a file the servers map precedes mcpServers.

```powershell
python -m cli.main locks a.json b.json --root . --write base.lock
python -m cli.main locks a.json b.json --root . --base base.lock --frozen
python -m cli.main locks a.json b.json --root . --base base.lock --only demo --write next.lock
python -m cli.main locks --base base.lock --merge left.lock right.lock --write merged.lock
python -m cli.main locks --base base.lock --fixture demo
python -m cli.main locks --schema
```

Use --platform for separate overlay entries, --history repeatedly in chronological order for first occurrence, --budget for serialized size warnings, and --upgrade with --base and --write for a separate v2 copy. Legacy entries keep their prior digests until refreshed. Regenerate from source for full v2 coverage. Frozen drift returns 1. Historical and extension metadata are retained during updates and may contain sensitive fields. Inspect the masked category counts and use --fixture for a minimal reproduction.

For items 101–120 add --examples, --html tree.html or --corpus calls.json to schema-review. The corpus is an array such as `[{"name":"lookup","arguments":{"query":"demo"}}]`. Validation failure returns 1. Recursive references, oneOf overlap and nullable fields appear in the report. Generated calls are suggestions for supported constraints. The bounded example checker reports unsupported keywords and never invokes tools or retrieves external schemas.

## Supervised gateway and load experiments

Items 121–180 include an opt-in supervised stdio process. Use only trusted local child commands. First verify the launcher and inspect environment key names without starting anything.

```powershell
python -m cli.main proxy --server-id demo --preflight -- python demo_server.py
python -m cli.main proxy --server-id demo --lifecycle session.jsonl --supervision schedule.json --control state.json -- python demo_server.py
python -m cli.main transcript session.jsonl --playback replay.html
python -m cli.main capacity --example --out load.json
python -m cli.main capacity load.json
```

Example schedule.json

```json
{"ready_ms":30000,"idle_ms":60000,"partial_ms":5000,"write_ms":5000,"drain_ms":5000,"deadline_ms":30000,"frame_bytes":1048576,"queue_bytes":1048576,"concurrency":4,"tools":{"lookup":2},"interactive":["confirm"],"reserve":1,"per_second":8,"quiet_hours":[0,1],"warnings":32,"restarts":0}
```

Write `{"mode":"pause","bookmark":"maintenance"}` to state.json to hold queued tool calls. Use run to resume and drain to finish queued work and close the upstream input. Intake is bounded. The lifecycle file records environment names, warning fingerprints, process IDs, counts, outstanding request identifiers and operator bookmarks. Keep it private. Readiness requires an initialize reply. An optional restart budget applies only to immediate failures before intake opens. Forwarded operations are never automatically retried. Queue deadlines cover waiting and policy evaluation, not upstream execution. The write timeout monitors the child input pipe. Slow readers on the host output side can still block the proxy. Each supervised process handles a single host identity. Multi-session scheduling and retry estimates are available in the capacity simulator.

### Test the gateway policy without running tools

Download both fictional files from the [incident drill](https://rameshwor34.github.io/mcp-sentinel/#freeze).
Open **Inspect the example policy** to find the two downloads. Run the check
from their folder with the current Sentinel CLI installed.

```sh
sentinel policy-check --policy-file sentinel-read-only-example.json --cases sentinel-cases.json
```

For lint alone, omit `--cases`. A signed snapshot can use the same
`--policy-manifest` and `--policy-public-key` as the gateway. The check
uses the launch policy schema, independently of the offline `design`
draft format. It never executes an MCP tool, opens a pin store or appends
an audit event. Exit 0 means the assertions and lint checks passed. Exit 1
signals a lint finding or failed expectation. Exit 2 signals invalid input.

Supply 1 to 500 fictional cases as a UTF-8 JSON array, up to 1 MiB. The
following example expects an unreviewed reader to be rejected by the drill
policy when no observed manifest digest is supplied.

```json
[
  {
    "id": "needs-discovery",
    "server_id": "docs",
    "tool_name": "read_document",
    "arguments": {"path": "notes.md"},
    "expect": "DENY",
    "rule_id": "tool_manifest_required"
  }
]
```

Every case needs a unique `id`, separate `server_id` and `tool_name`, and
an `expect` decision of `ALLOW`, `DENY` or `REQUIRE_HITL`. Optional fields
include `rule_id` to assert the exact rule, `arguments` (default empty),
`session_tainted` (default false), `pinned_match` (default true) and
`observed_hash` (default empty, otherwise a lowercase SHA-256 digest).
These inputs model a decision. They do not run discovery, schema validation,
DLP, transport checks or external services. The result cannot authorize a call.

Lint checks include denied or unreachable controls, shadowed allow entries
and required numeric arguments with no permitted values. Coverage counts
the configured allow, deny and tool control selectors exercised by fixtures.
Failed assertions count as exercised. Missing cases are informational.
Review case IDs and tool names before sharing a report. It omits raw arguments.

To use the same checks interactively, start a loopback dashboard with a
private operator token file (32 to 256 URL-safe ASCII characters).

```sh
sentinel ui --token-file ~/.sentinel-ui-token --policy-file sentinel-read-only-example.json
```

Sign in using the username `sentinel` and the token as the password. In
**RedTeam Eval**, load the fictional example or open the downloaded case
file and select **Run checks**. Only submit synthetic data. The loopback
API accepts the array at `POST /api/policy/check` with `application/json`
and operator authentication. The dashboard uses its startup snapshot.
Restart it to check a different version. No live gateway is reconfigured.

### Restrict tool arguments and freeze writes

Add this configuration to a local policy JSON file. This example denies
every tool call until you replace the all-zero digest with the reviewed
definition of your own reader.

```json
{
  "default_allow_tools": false,
  "allowed_tools": ["docs::read_document", "docs::publish"],
  "emergency_read_only": true,
  "tool_controls": {
    "docs": {
      "read_document": {
        "access": "read_only",
        "manifest_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "reject_extra": true,
        "arguments": {
          "path": {"required": true, "enum": ["notes.md"]},
          "limit": {"min": 1, "max": 50}
        }
      },
      "publish": {"access": "mutating"}
    }
  }
}
```

1. Inspect `sentinel pins list`, including the server, tool, description,
   schema and approval history available to you. Inspect `sentinel pins drifts`.
   Independently verify the server and its behavior. Automatic first-use pinning
   is not operator review. Copy the reviewed `pinned_sha256` to `manifest_sha256`.
2. Save the file as `incident.json`. Run
   `sentinel proxy --server-id docs --policy-file incident.json --reload-policy -- python docs_server.py`
   with your own server command. The policy also works with supervised stdio and
   `http-proxy`. Use signed files where required and sign each replacement.
3. Request `tools/list` in the same session before using a digest-bound tool.
   Only matching discovery responses qualify. A fresh discovery or
   `notifications/tools/list_changed` clears prior approvals. Read pages in
   sequence using the returned `nextCursor`. In authenticated HTTP each subject
   needs its own discovery. Follow the MCP [tool discovery](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)
   and [pagination](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination) conventions.
4. For a running gateway with reload enabled, atomically replace the policy
   file to change the freeze. Validate with a fictional read and write first.
   A missing or malformed profile denies the next evaluation. Apply changes to
   each gateway. This cannot cancel already forwarded operations or prevent
   direct access outside the proxy.

The freeze covers `tools/call`. Only an explicitly classified reader with
an observed matching digest can pass. Known write and high-risk names stay
blocked. Empty controls freeze all tools. Existing deny rules and checks
continue to apply. When the freeze is off, a configured manifest digest is
still required. Explicitly mutating tools acquire write risk for taint checks
and supervised timeouts without lowering a higher built-in risk tier.

Argument constraints match exact top-level names. Omitted fields are optional
unless `required` is true. Numeric bounds include both endpoints and reject
booleans, strings and nonfinite values. Choices compare both type and value.
`reject_extra` denies undeclared keys. A field with only `required` can
still contain any value, including null. Apply schema checks separately.

Replay uses the recorded manifest digest and redacted inputs. Earlier records
may lack discovery context. A replay cannot prove that a historical session
completed discovery, nor can a manifest prove server behavior.

### Pin a stdio version and bound running tools

The optional `--protocol-version 2025-06-18` switch checks a single exact date
on both sides of the [MCP initialization exchange](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle).
Use a date supported by your host and server. A matching request ID, version,
capabilities object and host initialization notification are required before
normal operations. A server mismatch requires a new session. This checks the
handshake only. It does not establish full support for every method in a version.

For supervised mode, put the following options in a local `limits.json` file.

```json
{"runtime_ms":60000,"risk_timeouts_ms":{"read_only":10000,"reversible_write":30000,"irreversible_external":45000,"irreversible_financial":15000},"cancel_grace_ms":2000}
```

```sh
sentinel proxy --server-id notes --protocol-version 2025-06-18 --lifecycle session.jsonl --supervision limits.json -- python notes.py
```

The execution clock starts when the supervisor queues a call for upstream
delivery. It is independent of the waiting deadline. Risk overrides use
Sentinel's tool-name classifier. A zero or omitted runtime disables the default
timeout. Overrides must be positive integers in milliseconds. Progress updates
do not extend the deadline. On expiry Sentinel reports an unknown outcome,
requests cancellation, and discards a late response. If the server sends no
terminal response within the grace period (default 1,000 ms), the supervisor
terminates the child. This ends other calls on that child as well. Verify side
effects independently before retrying a write.

For synthetic message transcripts use --minimize LINE NEW_JSONL to keep initialization, a selected request and response, and related progress notifications. This copies selected raw lines. Do not use real secrets. Pagination and capability warnings operate on recorded frames and do not modify live traffic.

## Loopback connector laboratory

Items 441–460 use fictional webhook payloads. The outbox and queue files preserve fixture bodies. Use only synthetic data.

```powershell
python -m cli.main deliveries --example --out sample.json
python -m cli.main deliveries sample.json --out plan.json
python -m cli.main deliveries sample.json --previous plan.json --loopback --queue pending.json
python -m cli.main deliveries pending.json
```

Edit mapping from destination field to fictional event key, required field names, destination labels and response sequences in the sample. Destinations are diagram labels. The transport connects only to a temporary local HTTP listener. The literal disconnect simulates an interrupted response. A response sequence defaults to success once exhausted. Expected_order optionally asserts successful delivery order. Repeat --select to exercise specific IDs. Queue exports retain unselected and failed entries. Batch sizing is a preview. The dispatcher delivers individual signed messages.

## Maintenance and graph planning

For items 301–340 add --folder NEW_FOLDER to investigate. Open timeline.html to select values and remove active filters. The folder also contains an event reference index and a case.json sidecar for private notes and bookmarks. Files include identifiers. Store them privately.

```powershell
python -m cli.main maintenance archive.db --verify --progress --history checks.db --dry-run
python -m cli.main maintenance archive.db --backups private-copies --count 2 --interval 60
python -m cli.main maintenance --benchmark 100
```

Use a separate history database. The forecast linearly extrapolates observed file size changes. Short intervals may give misleading estimates. The dry run rehearses native schema initializers on a temporary copy only. The compatibility check expects Sentinel user_version 0. Explicit --checkpoint performs a passive WAL checkpoint on the supplied database and can write pages. Backup schedules run in the foreground with a delay in seconds between copies. Use count zero to list local copies only. Snapshots contain all original records. The disposable benchmark measures insert, lock acquisition and commit durations on this machine.

For items 341–380 generate a worksheet from the reference graph and open the resulting standalone page.

```powershell
python -m cli.main plan --example --out worksheet.json
python -m cli.main plan worksheet.json --html graph.html --out result.json
python -m cli.main plan edited.json --previous result.json
```

Each workflow path is a list of adjacent node IDs. Protected paths exclude their edges from proposed cuts. Other workflow weights add a one-time loss when any edge on that path is cut. Each scenario can override weights and the utility penalty. Dependencies use cut and requires pairs. The deterministic greedy solver considers eligible changes that immediately improve its objective. It can miss a globally better combination. It uses the same six-edge path bound and highest uncertainty scale as the reference engine. Unreachable goals refer to this model. A timeout returns partial results and exit 1. The HTML budget slider selects precomputed points. Move nodes with the pointer or arrow keys, save a layout and use the minimap to navigate. No live graph or policy changes occur.

## Terminal and release tools

For items 461–480 run manual --guide for a guided command preview, manual --doctor for local dependencies and manual --exits for the exit status guide. Search the guides with `python -m cli.main manual snapshot`. Generate Bash or PowerShell completions using manual --completion. The output is a script for inspection and is not installed automatically.

Use scan --config - --json to read an isolated config from standard input. The JSON severity gate honors --fail-on-high. The newer report commands support --fields for top-level fields, --table with --width, --pager on interactive input, --quiet to suppress successful output, --progress-log, --timing, --origins and --reproduce. Output is plain text by default. Progress and timings go to standard error. The reproduction command displays a template with private values omitted. Use --profile-file options.json --profile-name brief with settings such as `{"brief":{"table":true,"width":72,"fields":["summary"]}}`. Command arguments override display defaults. Choose fields present in the selected report.

For items 561–600 see the [workshop](LEARNING.md). Use rehearse --seed 42 --registry seeds.db --out baseline.json to store fixture provenance and baseline measurements. Compare with --previous baseline.json and --ratio 1.5 on the same machine and repeat count. Machine load affects these diagnostic comparisons. The check exercises components locally and measures Python allocations. Run the full test suite separately with `python -m pytest -q`.

### Review and export regressions

Each exception in `review --settings` can include a `rule` and a synthetic server
entry under `fixture`. For example, use `"rule":"CONFIG_SHELL_EXEC","fixture":{"command":"demo"}`
alongside the reason and expiry. An unexpected match returns exit code 1 even
when the finding is suppressed. The report omits the fixture body. Similarity
checks stop after 20,000 pairs and skip names longer than 256 characters.
Check `comparison_truncated` before treating the name list as complete.

Run `sentinel mask fixtures.json --review` with a list such as
`[{"channel":"headers","sample":{"Cookie":"fictional"},"expected_mask":true}]`.
Use audit, dashboard, file, console, headers, connector or sdk as the channel.
A mismatch exits 1. Coverage describes the supplied samples run through the
export masker. Test live integrations separately.

With `schema-review --examples`, each bound includes a validated field example,
a validation error or a reason for skipping it. The generated boundary values
share a 256 KiB JSON budget. Use `lineage flow.json --html flow.html` to follow
links between visible events. Each mutually reachable group appears once.

### Report files

Use `trends data.json --html activity.html --baseline-out aggregate.json --out run.json`.
The HTML report shows local hourly gaps, daily changes against previous matching
weekdays, latency, remaining error allowance and estimated Python memory for
retained aggregates. The baseline file omits event IDs. Pass the full report as
`--previous run.json` to preserve revisions to the config's feedback map, or
use `--previous aggregate.json --freeze` for a portable reference. Starting a
new run without a reference resets the learned state and preserves old files.
Use `rehearse --html coverage.html` for expected decision counts and coverage gaps.

### Recovery and compatibility

After an interrupted migration has stopped, run
`sentinel migrate settings.json --recover private/RECORD.pending` with the exact
journal name shown by a preview. Review whether the file is unchanged, applied
or in conflict. Repeat with `--finalize` to archive a reconciled journal in
the same private directory. This requires hard link support. Config files are
never changed by recovery. Keep the journals private, including cancelled ones.

Use `sentinel manifest-diff old.json new.json --corpus calls.json` with an array
of objects containing `name` and `arguments`. Each revision lists newly invalid
calls by zero-based index. A previously invalid call is excluded from the delta.
Compare one server per batch. Results reflect the supported schema subset.
The report can include schema defaults and property names.

### Supervised backpressure

In supervised mode a pause rejects new tool calls, while previously queued calls
wait for resume or drain. Protocol setup and replies continue. The write timeout
applies to both upstream and host pipes. A blocked host can prevent delivery of
the final reply. Inspect the lifecycle log for the side, exit reason, unfinished
IDs, child pipe status and host writer status. The optional restart window
(`restart_window_ms`, default 50) applies only before opening intake.

### Additional offline views

- Run `sentinel explore current.json --earlier first.json --previous recent.json --timeline changes.html` to browse changes from left to right. Each snapshot compares with its predecessor. Text graph edges carry fixture line numbers.
- The policy editor includes a scenario selector. The saved policy is evaluated in Python for the original examples and single-field variants at boolean and numeric boundaries. The winner links to its source definition. Download edited JSON and regenerate the editor to update these results.
- Approval receipts include elapsed review time, deferred time and active time. Deferred time covers pauses and clarification requests until a resume or refresh.
- Run `sentinel deliveries --example --profile slack --out demo.json` for a fictional card. Other templates include teams, splunk, datadog, pagerduty and generic. `sentinel deliveries demo.json --loopback` uses a private listener and a local test envelope. This checks the bundled formatters and retry flow. External services are never contacted.
- Select **Save offline report** in the execution inspector to produce a script-free HTML table of visible columns and selected rows. Exported identifiers can be sensitive.

## Server adoption and internal cost allocation

Run `sentinel usage audit.db` to count all recorded tools/call decisions per server in a local SQLite ledger. Add `--catalog units.json --csv` for spreadsheet output including idle catalog entries. A sample units.json follows.

```json
{
  "docs": {"unit": "Engineering"},
  "finance": {"unit": "Operations", "micro_usd_per_allow": 50}
}
```

Keys match server IDs exactly. Group by unit and sum micro_usd for internal estimates. The optional rate is a nonnegative integer in millionths of a dollar per ALLOW and defaults to zero. No payment or network request occurs. An authorization does not confirm delivery. Repeated records count separately. Distinct nonempty agent IDs are counted within each server, so adding agent counts can double-count people or services. Unmapped servers have a blank unit. Review server and unit names before sharing. CSV prefixes potentially active spreadsheet cells with an apostrophe. Use JSON for exact names.

Desktop **Decision mix** saves an expandable HTML report of all event types in the current filtered selection. The viewer reads up to 5,000 rows and labels partial sources. Open the report locally without a web server.

## Monitor an existing SQLite audit ledger

Run `sentinel audit-monitor audit.db --minimum-free 1073741824` for a read-only chain check and a 1 GiB free-space threshold. Each check prints one JSON line. Exit codes are 0 for healthy, 1 for broken, empty, unavailable or low space, and 2 for invalid options. Free space refers to the ledger volume. The default threshold is zero.

Add `--daily` to keep the foreground process running. It checks immediately and waits 24 hours after each check. Monitor the healthy field on stdout for alerts. Ctrl+C stops the process. No system service is installed.

The daily process remembers the last intact nonempty chain length and final hash in memory. The desktop Verify ledger button keeps a separate baseline per opened path during the session. A shorter chain or a different hash at that position reports changed history. Investigate unexpected changes against an independently retained backup. Restarts reset the in-memory baseline. Use a saved checkpoint below to verify an earlier prefix across restarts. Initial checks cannot establish completeness or identify prior truncation. A quiet ledger may be intact even when a gateway has stopped reporting.

### Carry a trusted checkpoint across restarts

1. On a trusted, nonempty ledger, run `sentinel audit-monitor audit.db --save-checkpoint baseline.json`. Choose a fresh filename. Existing files are never replaced.
2. Keep a protected copy separate from the ledger. Anyone who can replace both files can substitute a different history. This checkpoint is unsigned.
3. Run `sentinel audit-monitor audit.db --checkpoint baseline.json` after a restart. Add `--daily` for ongoing checks with that baseline. The process loads the checkpoint once and tracks newer entries in memory. Export a new checkpoint periodically to cover newer entries across restarts.
4. To advance the baseline, run `sentinel audit-monitor audit.db --checkpoint baseline.json --save-checkpoint next.json`. A mismatch blocks export. Preserve earlier checkpoints for investigation.

On desktop, open the SQLite ledger and use **Ledger > Save checkpoint** or **Ledger > Compare checkpoint**. The check covers the whole ledger regardless of filters. Select the trusted file again after restarting.

The sentinel-merkle-v1 JSON file stores only the format, event count and SHA-256 Merkle root. Leaves hash a zero byte followed by the raw event digest in sequence order. Parents hash byte 01 followed by the left and right digests. Unpaired nodes move up unchanged. Comparison verifies the full chain and the saved prefix, allowing later appends. The monitor reports checkpoint_mismatch for a conflicting prefix and unavailable for unreadable checkpoints or failed exports.

## Investigate an unknown HTTP tool outcome

A 502 response with rule_id upstream_response_unavailable means the gateway could not return a usable reply. Look up the returned event_id in the desktop viewer. A gateway/delivery denial can follow an allowed tool call. The upstream operation may have completed. Confirm its state before retrying a write.

Check the server connection, configured frame limit and response headers. Send one decimal Content-Length on requests. The HTTP gateway accepts uncompressed replies with a single valid length, chunked transfer, or connection-close framing. It rejects conflicting framing, truncated declared bodies and repeated Content-Encoding headers. Custom Python senders also undergo JSON serialization and frame checks.

## HTTP proxy listener boundaries

The default listener is 127.0.0.1 on port 8430. Use `--host ::1` for IPv6 loopback and connect to `http://[::1]:8430/`. The localhost option always binds 127.0.0.1. The loopback listener requires a matching Host header or localhost with the listener port. Browser requests must use the same HTTP origin. Native MCP clients may omit Origin.

Network-facing HTTP proxy listeners require a signing secret of at least 32 bytes after trimming whitespace. Prefer `--signing-secret-file`. Network listeners reject browser Origin headers. POST requires a valid bearer token. Health and discovery remain public. The proxy listener itself speaks plain HTTP, so keep it behind a trusted TLS terminator and restrict access. Binding :: can accept both IPv6 and IPv4 on systems with dual-stack sockets. Apply network rules to both families. These changes apply to http-proxy only.

To investigate a returned event_id, open the ledger in the desktop viewer and press Ctrl+G. Paste the exact ID. The viewer searches the loaded rows across all current filters, opens the matching trace, and preserves the previous view. Duplicate IDs and unloaded events cannot be selected this way.

## Bound HTTP connections and drain active calls

The HTTP proxy accepts up to 64 simultaneous connections by default. Adjust with `--max-connections`. Excess connections receive a best-effort 503 and close before tool processing. Under saturation a client may see a disconnect. GET /health includes the connection limit, active connections including the probe, rejected connections since startup, and drain state.

Client socket inactivity and upstream socket operations default to 15 seconds. Tune with `--idle-seconds` and `--upstream-timeout`. These limits do not impose a total execution deadline. A 504 with rule upstream_timeout means the tool outcome is unknown. Check the server before retrying a write. Use Ctrl+G in the desktop viewer to locate the returned event ID.

On Ctrl+C or a handled SIGTERM the CLI stops accepting connections and waits up to 30 seconds for admitted calls. Set `--drain-seconds` to change that window. Allow additional time in the process supervisor. Forced termination or expiry can interrupt replies while upstream work continues.

## Investigate withheld upstream diagnostics

The HTTP and stdio proxies replace upstream JSON-RPC error messages with fixed descriptions. They preserve the request ID and numeric code, discard upstream error data and extensions, and return a local event ID. MCP tool results marked isError true use a short failure message containing that ID. A malformed nonboolean isError flag follows the same protective path. Successful results still follow the configured content inspection and masking policy.

Open the ledger in the desktop viewer and press Ctrl+G to find the event. A gateway/response denial under upstream_diagnostics_blocked records suppression of diagnostic content. The upstream may already have acted. Check the operation with the server owner before retrying. Clients that depend on vendor-specific error data should use the numeric code and local event reference instead. The response filter covers protocol replies. The proxy handles process diagnostics separately.

## Local process diagnostics

Ordinary stdio proxy runs discard the child process's stderr. On a launch failure, nonzero exit or forced shutdown, Sentinel emits a fixed message with an audit event ID. Press Ctrl+G in the desktop viewer to open that event. If the direct child has not exited five seconds after its input closes, the proxy stops it and returns code 2. Check the operation before retrying any write. This does not terminate an entire descendant process tree.

Use --preflight with the same --clean-env and --pass-env options to review the environment names selected for launch. Preflight checks executable availability and the working directory without starting the server. A supervised run with --lifecycle records diagnostic fingerprints and repeat counts. Keep these reports private. The proxy cannot control separate logs a server writes itself.

## Approve a local MCP server launch offline

Install the optional signing dependency with `python -m pip install ".[signing]"` or use a local wheel mirror. Use an Ed25519 private PEM key on the signing machine and provision its trusted public PEM separately. Review the executable, script and invocation first. This example uses an absolute interpreter path and assumes the same installation paths and working directory at verification.

```sh
sentinel launch-sign --server-id notes --private-key sign.pem --out notes.launch --file notes.py -- /usr/bin/python3 notes.py
sentinel proxy --server-id notes --launch-record notes.launch --launch-public-key verify.pem --clean-env --preflight -- /usr/bin/python3 notes.py
sentinel proxy --server-id notes --launch-record notes.launch --launch-public-key verify.pem --clean-env -- /usr/bin/python3 notes.py
```

On Windows use an absolute path to python.exe. Batch launchers are excluded. The first command writes a new record without starting the child. The second checks approval without executing it. The third rechecks immediately before spawning. Supervised startup retries also recheck the signed record. A mismatch blocks launch. Use the event ID with Ctrl+G in the desktop viewer to investigate. The option is off by default. Protect the host configuration so the guard cannot be removed or the trusted key replaced.

The record binds the server ID, working directory, resolved executable path, SHA-256 of its contents, a digest of the exact argument vector and each file explicitly included with --file. Repeat --file for scripts and configuration. Keep secrets out of arguments. The record includes paths and hashes. Keep private keys outside child access.

Protect approved directories from writes. Files can change between verification and OS execution. Environment values, imported dependencies, descendants and files omitted from the command's --file list are outside the check. Older valid records remain usable until removed from trusted configuration. Use operating-system isolation to constrain the process after launch.
