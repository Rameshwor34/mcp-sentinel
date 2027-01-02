# MCP Sentinel

[**Open the website**](https://rameshwor34.github.io/mcp-sentinel/) · [Try the policy playground](https://rameshwor34.github.io/mcp-sentinel/#demo) · [Review a manifest](https://rameshwor34.github.io/mcp-sentinel/#manifest) · [Install locally](https://rameshwor34.github.io/mcp-sentinel/#start)

[![CI](https://github.com/Rameshwor34/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Rameshwor34/mcp-sentinel/actions)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-cyan.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-blue.svg)](pyproject.toml)

MCP Sentinel sits between AI hosts (**Claude Desktop, Claude Code, Cursor, VS Code, custom agentic pipelines**) and external **Model Context Protocol (MCP)** servers to provide deterministic runtime protection, cryptographic manifest pinning, taint-flow tracking, graph-based RBCO risk optimization, and tamper-evident governance.

Start with the [local workshop](docs/LEARNING.md) or the [offline command guide](docs/OFFLINE.md). Run `python -m cli.main learn` for five fictional exercises and `python -m cli.main rehearse` for local release checks.

---

## Choose a local interface

Run `sentinel ui` for the browser dashboard or `sentinel-desktop` for the
native read-only event viewer after installing with `python -m pip install .`.
From a checkout use `python -m cli.desktop`. The native viewer requires a
graphical session and Python with Tk. It opens the existing local ledger if
present. Use Ctrl+O for a different ledger or a dashboard JSON snapshot, Ctrl+F
to filter, and F5 to reload. It displays up to the latest 5,000 ledger events
or the first 5,000 snapshot rows (16 MiB file limit). Both interfaces export
metadata that can include tool, server and trace identifiers. Review before
sharing. The viewer does not start the gateway.

In **Execution Inspector**, open **Advanced search and saved views**.
For example, `tool:write -server:test | decision:deny` selects writes
outside test servers plus all denied calls. Matches are case-insensitive
substrings on the loaded rows. Save up to 20 named filters in this browser
or create a link to the applied filters. Links carry the terms and time
bounds in the URL fragment. Review them before sharing. The recipient needs
their own dashboard access at the same address. Links do not load snapshots.

Try `sentinel-desktop --demo` to explore fictional events without opening
your ledger. Use `sentinel-desktop --open PATH` to start with a specific file.
In a trace window, choose **Save printable review** to export an offline HTML
timeline. Add impact and remediation notes in your browser and print to PDF
before closing the page. Edits last only until reload. Reports include only
the matching events loaded in the viewer and omit arguments and results.

Choose **Latency map** to export an offline [interactive heatmap](https://rameshwor34.github.io/mcp-sentinel/latency.html).
It groups the filtered gateway timings into four-hour UTC windows across all selected dates.
Switch between P50, P95 and P99 and check sample counts before interpreting slow decisions.
Missing measurements are excluded. Review server names before sharing.

The [latency budget](https://rameshwor34.github.io/mcp-sentinel/latency.html#budget)
compares three sample targets and ranks up to five servers by slow decisions.
For a custom check run `sentinel latency-budget snapshot.json --limit-ms 20 --target-bp 9900`.
This requires 99% of the selected observations to finish within 20 ms.
Exit 0 means the target was met, 1 means it was missed and 2 means the
input was invalid, incomplete, empty or truncated. The viewer reads up to
5,000 rows. A filtered snapshot cannot establish service uptime.

The same desktop export includes a [30-day storage forecast](https://rameshwor34.github.io/mcp-sentinel/latency.html#volume).
Run `sentinel log-forecast snapshot.json --daily-events 10000 --days 30`
for a custom estimate. The optional `usd-per-gb` flag (`--usd-per-gb`)
defaults to zero. This models compact metadata JSON lines with one LF per
record and decimal GB. It excludes database overhead and raw payloads.
Choose a representative sample. The viewer caps input at 5,000 rows and
the CLI reports whether it truncated the source.

Use **Save alert groups** to group the filtered denials and review requests
by server, tool, rule and decision. A gap over five minutes starts a new
group. The offline HTML report includes event and trace identifiers. Review
them before sharing. [Explore a fictional report](https://rameshwor34.github.io/mcp-sentinel/alerts.html).

Select a decision count to filter the search results. Select a row for local
rule guidance. F3 and Shift+F3 cycle through events with the same rule in
the visible sort order. Press Enter on an event
to inspect its trace across all loaded rows, including decisions hidden by
filters. Choose **Verify ledger** to check the full SQLite chain in a background
thread. This checks the records present at verification time. It cannot establish
whether the tail was removed without a separately preserved checkpoint. JSON
snapshots contain metadata only and cannot verify the ledger.

## Set a strict stdio policy

By default, a tool call that passes the configured checks is allowed. To deny
unlisted tools, save the following as `strict.json`.

```json
{"default_allow_tools": false, "allowed_tools": ["notes::list_notes"]}
```

Run `sentinel proxy --server-id notes --policy-file strict.json -- python notes.py`
with your own upstream launcher in place of `python notes.py`. Use this proxy
command in the host configuration. Both standard and supervised stdio modes read
the file at launch. Restart after editing unless you enable `--reload-policy`. An empty allowlist in strict mode denies
all tool calls. The UI and public playground do not configure the proxy.

The gateway also inspects MCP resources, prompts and server-initiated requests. Add these optional keys to the same policy file:

```json
{"default_allow_tools": true, "allowed_resource_prefixes": ["file:///workspace/"], "allowed_root_uris": ["file:///workspace"], "allow_server_sampling": false, "max_sampling_tokens": 2048, "block_sensitive_elicitation": true}
```

* `allowed_resource_prefixes` restricts resource reads, subscriptions and unsubscriptions. Include a trailing slash when restricting a directory. An empty list permits any URI.
* `allowed_root_uris` filters workspace roots disclosed to servers to exact local file URIs, stripping labels and extra metadata. An empty list withholds all roots. Omit this field to pass through the original response. Use OS permissions or sandboxing to restrict actual filesystem access.
* Both stdio modes return sampling and elicitation denials to the server that asked. The HTTP proxy supports individual JSON exchanges only.
* `allow_server_sampling` and `max_sampling_tokens` govern server-initiated `sampling/createMessage` requests.
* `block_sensitive_elicitation` denies `elicitation/create` prompts that ask for passwords, card numbers or other secrets.
* Suspicious text or hidden Unicode in tool, resource or prompt responses marks the session as tainted, so later writes and financial calls require review. These switches apply to both stdio and HTTP modes and reload with `--reload-policy`.

### Protect a local server

```sh
sentinel proxy --server-id notes --policy-file strict.json --reload-policy --clean-env --metadata-only -- python notes.py
```

* `--reload-policy` validates the file at startup and reads it again at each tool policy decision. Replace the file atomically. A missing or invalid file denies calls until corrected. Existing calls and manifest pins stay unchanged.
* `--clean-env` passes only PATH, SYSTEMROOT, WINDIR, TEMP, TMP, TMPDIR, LANG and LC_ALL when present. Repeat `--pass-env NAME` for required variables. Use trusted executable paths. This limits inheritance and leaves filesystem and network permissions unchanged.
* `--metadata-only` omits arguments, free-text reasons and taint source names from new SQLite security events. Tool, agent and server identifiers remain visible. This also works with `http-proxy`. It leaves existing rows, manifest storage and upstream logs unchanged.

For tool-specific argument limits and an emergency write freeze, see
[the offline policy guide](docs/OFFLINE.md#restrict-tool-arguments-and-freeze-writes)
and [try the interactive incident drill](https://rameshwor34.github.io/mcp-sentinel/#freeze).

For optional version pinning and tool execution deadlines, see [supervised session limits](docs/OFFLINE.md#pin-a-stdio-version-and-bound-running-tools).

The stdio switches also apply with `--lifecycle`. Run `python -m cli.main eval --fail-under-f1 0.85 --fail-over-asr 0` to reproduce the CI thresholds.

See the [500 enterprise requirements](docs/ENTERPRISE_ROADMAP_500.md#numbered-requirements) and [600 offline proposals](docs/ZERO_COST_IDEAS_600.md). Use `python tools/roadmap.py --roadmap enterprise --item 182` to inspect individual evidence. A named workflow test may cover only part of a proposal.

### Mask sensitive values

New gateway audit records mask recognized secrets, sensitive fields and
13–19 digit card candidates that pass Luhn validation. To add literal terms
or mask selected response content, save a private JSON profile outside the
repository and pass `--dlp-profile privacy.json` to `proxy` or `http-proxy`.

```json
{"terms":["Project Willow","Example Holdings"],"template":"[MASKED:{type}]","mask_responses":true}
```

The profile accepts up to 100 case-insensitive literal terms of 2–128
characters. It is loaded at startup. Requests authorized by policy still
send their original arguments upstream. Response masking is opt-in and
runs after inspection, so masking a suspicious instruction cannot erase
the taint signal. It covers text and structured values under `content`,
`structuredContent`, `contents`, `messages`, `description`, and error messages
and data. It can change field types and affect downstream schema validation.
It does not inspect encoded attachments or mask object keys, tool
definitions, transport identifiers or existing logs. Test with synthetic
data before relying on any detector.

### Verify policies with a public key

Install the optional signing library with `python -m pip install ".[signing]"`.
The core has no required third-party runtime dependencies. This example uses
OpenSSL on a trusted signing machine. Keep the unencrypted private PEM in a
protected location outside both the policy directory and version control.
Use a new filename for each key and distribute the public key independently.

```sh
openssl genpkey -algorithm ED25519 -out signer.pem
openssl pkey -in signer.pem -pubout -out trusted.pem
sentinel bundle-sign --dir rules --private-key signer.pem --version 1.0.0 --out release.json
```

On the gateway, use the trusted public key and the signed manifest. The
example assumes a top-level `rules/active.json` containing a valid policy.

```sh
sentinel bundle-verify --dir rules --public-key trusted.pem --manifest release.json
sentinel proxy --server-id notes --policy-file rules/active.json --policy-public-key trusted.pem --policy-manifest release.json --reload-policy -- python notes.py
```

Directory verification checks every included JSON and Rego file. Signing
rejects symbolic links. Each file and the detached manifest must fit within
4 MiB. At runtime both `proxy` and `http-proxy` verify the signature and
digest of the selected top-level JSON before parsing those exact bytes.
With reloading enabled, missing or inconsistent files deny policy checks
until a valid pair is present. The trusted key is fixed at launch. Restart to
rotate it. Signed versions are descriptive and do not prevent rollback.
Use distinct keys for different trust domains. Keep the manifest outside
the signed directory. Signing Rego files does not activate a Rego runtime.

### Authenticate an HTTPS upstream

```sh
sentinel http-proxy --server-id notes --upstream https://notes.example/mcp --ca-bundle ca.pem --client-cert client.pem --client-key client.key --tls13-only --metadata-only --policy-file strict.json --reload-policy
```

Supply your own PEM files. Restrict the unencrypted client key file to the gateway account. The CA bundle replaces the default trust roots for this upstream. Redirects and compressed messages are rejected. The HTTP and standard stdio proxies limit each JSON frame to 2 MiB. Supervised stdio defaults to 1 MiB and accepts a configurable frame_bytes limit. All three reject duplicate JSON fields, non-finite numbers and ambiguous envelopes. Standard stdio requires newline-terminated frames. It does not implement resumable streaming.

Two optional `http-proxy` switches protect upstream delivery.

* `--require-idempotency` requires an `Idempotency-Key` header on every
  `tools/call`, including reads. Use a unique value of 8–128 ASCII letters,
  digits or `._:-` per operation. Reuse it for retries. SQLite stores a digest
  scoped to the subject and server for one hour. Duplicates return HTTP 409
  even after an upstream timeout. Check the original outcome before issuing
  a new key. No response is cached. The limit is 100,000 live keys per
  database. This only coordinates processes using that same SQLite file.
* `--circuit-breaker` pauses this listener after three consecutive failed
  upstream exchanges. After 30 seconds it admits one recovery request.
  A valid JSON-RPC error counts as a working connection. No automatic
  retries occur. An open circuit returns 503 without reserving a key.

A policy ALLOW records authorization only. A separate `gateway/delivery`
denial records a later stop. Neither confirms successful execution.

These TLS options apply only to the upstream. Keep the HTTP listener on loopback. To verify incoming bearer tokens, set `--signing-secret-file` to a protected UTF-8 file with one high-entropy HS256 secret (32 to 4,096 bytes) and `--audience` to the expected resource identifier. The secret is loaded at startup. Without a signing secret, the listener accepts anonymous requests. With verification enabled, each subject has its own trace, call budget and taint state for the lifetime of this process. Manifest pins remain shared for the server. At 1,024 distinct subjects, the gateway rejects new subjects instead of discarding history. Unauthenticated traffic uses a single identity. This is single-process state, with no cross-replica synchronization.

### Restrict local dashboard access

`sentinel ui` uses loopback by default and permits anonymous access. Keep it off shared networks. For one local operator, generate a token once in a private directory outside the repository, then launch with the same file each time.

```sh
python -c "from pathlib import Path; import secrets; (Path.home()/'.sentinel-ui-token').open('x').write(secrets.token_urlsafe(32))"
sentinel ui --token-file ~/.sentinel-ui-token
```

Use `sentinel` as the browser username and the file contents as the password. SDK clients can send the same token as a bearer credential. Limit file access to your account. The protected mode requires loopback, checks every GET including health probes, and reads the file again on each request. Replace the token atomically to revoke earlier credentials. Close the browser session to clear cached HTTP credentials. This mode provides one shared identity without user roles or SSO.

### Test a policy before roll-out

Download the example policy and four cases from [the incident drill](https://rameshwor34.github.io/mcp-sentinel/#freeze).
Run these commands from the download folder after installing the CLI and
creating your private operator token above.

```sh
sentinel policy-check --policy-file sentinel-read-only-example.json --cases sentinel-cases.json
sentinel ui --token-file ~/.sentinel-ui-token --policy-file sentinel-read-only-example.json
```

Open **RedTeam Eval** to compare expected and actual decisions, filter failed
checks and see which configured tools have no cases. This tests the static
policy loaded at startup. No upstream calls are made by the policy checker.
[Read the fixture format and exit codes](docs/OFFLINE.md#test-the-gateway-policy-without-running-tools).

### Check policies from an application

The [Python](sdks/python/mcp_sentinel_sdk.py), [TypeScript](sdks/typescript/index.ts)
and [Go](sdks/go/README.md) clients support authenticated policy checks on a
local dashboard. Pass the token privately and load the same array of test cases
as in the CLI. The TypeScript POST uses Node.js. The browser dashboard has
its own same-origin form. These methods return a report even when expectations
fail, so check the report status before promoting a policy.

| Client | Call | Check |
| --- | --- | --- |
| Python | `client.check_policy(cases)` | `report["ok"]` |
| Node.js | `await client.checkPolicy(cases)` | `report.ok` |
| Go | `client.CheckPolicy(ctx, cases)` | `err == nil && report.OK` |

The [API contract](docs/openapi.json) includes a sample request and response.
The [interoperability test](tests/test_sdk_interop.py) compares all three clients
with the policy engine using the same temporary loopback server.

## Check MCP files before committing

Run `sentinel repo-check --staged` in a Git checkout to inspect the versions
of MCP files staged for commit. Run `sentinel repo-check` to check the entire
index, as this repository does in CI. Neither command starts configured tools.
Reports contain repository paths and rule IDs. Exit codes are 0 for a clean
scan, 1 for findings and 2 when Git is unavailable. Check the file count
because a scan of zero matching files also returns 0.

Recognized config names are `.mcp.json`, `mcp.json`, `mcp_config.json` and
`claude_desktop_config.json`. Save a tools list under `mcp-tools.json` or
`mcp-manifest.json` with an array at `tools` or `result.tools`. Files must be
regular UTF-8 JSON blobs up to 2 MiB. Checks include duplicate fields, known
secret patterns, raw shell launchers, insecure remote HTTP, direct unpinned
npx packages, duplicate tool names and suspicious manifest text. These
heuristics cannot establish the safety of a package or verify its provenance.

The optional Git hook in [`.githooks/pre-commit`](.githooks/pre-commit)
requires the installed `sentinel` executable on PATH. Use
`git config --local core.hooksPath .githooks` in this checkout if you have
no existing hooks. With an existing hook, add `sentinel repo-check --staged`
to it and propagate failure. For the pre-commit framework the hook ID is
`sentinel-mcp`. Pin the repository revision to a reviewed commit.

## Roadmap evidence

From a source checkout, run `python tools/roadmap.py` for an index summary or
`python tools/roadmap.py --roadmap offline --item 64` for one entry. Use
`--out evidence.json` to write the full index. The offline list has 600 proposals.
The enterprise plan names 500 requirements in 20 categories.
A named test points to reviewed assertions. A numbered reference points to a
source comment or checklist. Section-only entries still need individual review.
These counts describe traceability. Run `python -m pytest` to check behavior.

## Key Capabilities (Implemented in This Release)

| Subsystem | Module | Status | What It Does |
| :--- | :--- | :--- | :--- |
| **Sentinel Scan** | `sentinel_core/scanner.py` | ✅ Live | Auto-discovers Claude Desktop, Claude Code, Cursor & VS Code MCP configs; detects tool poisoning, hidden Unicode/HTML instructions, cross-server tool shadowing, excessive permissions & hardcoded credentials. |
| **Manifest Pinning** | `sentinel_core/pinning.py` | ✅ Live | SHA-256 cryptographic pinning of complete tool manifests (`name`, `description`, `inputSchema`). Instantly detects silent `listChanged` **rug-pull updates**. |
| **Sentinel Gateway** | `sentinel_core/gateway.py` | ✅ Live | Protocol-aware `stdio` JSON-RPC proxy supporting strict allowlists, manifest hash pinning, inline DLP redaction, taint-label propagation, and HITL gating for irreversible actions (e.g., QuantAI financial caps). |
| **Sentinel Identity & Policy** | `sentinel_core/policy.py` + `policies/` | ✅ Live | Deterministic policy evaluator mirroring OPA/Rego (`policies/base/default_deny.rego` & `policies/packs/financial/quantai_guard.rego`) with `ALLOW`, `DENY`, and `REQUIRE_HITL` decisions. |
| **Tamper-Evident Audit** | `sentinel_core/audit.py` | ✅ Live | SQLite-backed append-only **SHA-256 hash-chained** audit ledger with built-in integrity verification (`sentinel audit verify`). |
| **Sentinel Graph + RBCO** | `sentinel_core/graph.py` | ✅ Live | Typed property graph (`Agent`, `MCPServer`, `Tool`, `Credential`, `DataSource`), shortest attack-path discovery, blast-radius estimation, and **RBCO distributionally robust minimal-utility-loss policy cut optimizer**. |
| **Sentinel RedTeam** | `sentinel_core/eval_harness.py` | ✅ Live | Reproducible adversarial evaluation harness measuring **ASR, FPR, Precision, Recall, and F1** over labeled benign & malicious MCP scenarios (`eval/suites/mcp_attacks_v1.json`). |
| **Sentinel Gateway (HTTP + OAuth 2.1)** | `sentinel_core/http_gateway.py` + `auth.py` + `ratelimit.py` | ✅ Live | Remote Streamable HTTP gateway enforcing **OAuth 2.1 + mandatory RFC 8707 audience binding**, RFC 9728 metadata discovery, token-bucket rate limiting & emergency kill switches. |
| **Behavioral Drift Monitor** | `sentinel_core/behavioral.py` | ✅ Live | Online Welford z-score fingerprinting over payload size, Shannon entropy, and error rates to detect silent server-side rug pulls even with identical manifests. |
| **Sentinel Governance & HITL** | `sentinel_core/governance.py` | ✅ Live | SQLite HITL approval queue, readiness mappings (NIST AI RMF, OWASP LLM Top 10, SOC 2, ISO 27001, EU AI Act) & JSON/Markdown evidence report exporter. |
| **Kubernetes Helm Chart** | [Deployment guide](docs/enterprise/HELM.md) | Render-tested | Non-root UI pods, default-deny network policy and optional single-writer SQLite storage. |
| **RBCO Policy Compiler** | `sentinel_core/policy_compiler.py` | ✅ Live | Compiles optimal graph intervention cuts directly into executable OPA/Rego bundles (`sentinel compile-rbco`). |
| **SSRF / Egress Guard** | `sentinel_core/egress.py` | ✅ Live | Blocks cloud metadata (`169.254.169.254`), private/loopback IPs, and disallowed domains in `tools/call` arguments. |
| **Policy Simulation Replay** | `sentinel_core/replay.py` | ✅ Live | Replays recorded audit events through candidate policies to surface exact decision diffs before rollout (`sentinel replay`). |
| **Prometheus Metrics** | `sentinel_core/metrics.py` | ✅ Live | Exports `/metrics` (v0.0.4) with decision counters, DLP redactions, drift blocks, and p50/p95/p99 latency quantiles. |
| **Enterprise Suite (Passes 1–10)** | `sentinel_core/enterprise_*.py` | ✅ Live | Zero-dep implementations covering Auth/SSO/SCIM/WebAuthn/DPoP/PAR, RBAC/ABAC/SoD/JIT, BYOK/HYOK/FIPS/HSM, Protocol completeness, Scale/DR, Policy/DLP/Residency, AI guardrails/Sandboxing, Supply chain/STIX/Canary, Audit/WORM/15 Compliance frameworks, SIEM/SOAR/HITL cards, Fleet/Multi-tenancy, Licensing/ROI/Support bundle. |
| **Live Wire Connectors** | `sentinel_core/enterprise_connectors.py` | ✅ Live | Real HTTP/JSON clients for Vault KV v2/AppRole, OIDC/JWKS, SCIM 2.0, Splunk HEC, Datadog, PagerDuty, Slack, Teams, ServiceNow, Jira, ClickHouse, S3 Object Lock WORM, and signed webhooks with retry + DLQ. |
| **Postgres & Redis Backends** | `sentinel_core/enterprise_backends.py` | ✅ Live | Optional `psycopg` PostgreSQL 16+ RLS backend + pure-stdlib Redis RESP2 client for shared rate limits & global kill switches. |
| **OpenAPI 3.1 & SDKs** | `docs/openapi.json`, `sdks/` | ✅ Live | Control-plane OpenAPI 3.1 spec served at `/openapi.json`, zero-dep Python SDK + agent tool-call wrapper (`guard_tool_call`), TypeScript and Go SDKs. |
| **Enterprise IaC & Kits** | `deploy/`, `policies/packs/`, `docs/enterprise/` | ✅ Live | PostgreSQL/ClickHouse/Neo4j schemas, Terraform (KMS + S3 Object Lock), K8s CRDs, Helm HA/air-gap overrides, Docker Compose stack, HIPAA/PCI/GDPR/Zero-Trust Rego packs, Security/Release CI workflows, `SECURITY.md`, SOC 2/ISO evidence matrix, pentest RoE, DR runbook, SIG/CAIQ & Cloud Marketplace kit. |
| **Command Center UI** | `sentinel_core/server.py` + `web/` | ✅ Live | Obsidian dark-mode (with Light Mode parity) control plane hardened with CSP/HSTS/X-Frame-Options headers, `/healthz`, `/readyz`, `/api/enterprise/status`, `/api/compliance/crosswalk`, `/api/ciso/kpi`, `/api/support-bundle`, and `/openapi.json`. |

---

## Quickstart (Zero Mandatory External Dependencies)

Runs directly on Python 3.12+ standard library.

```bash
git clone https://github.com/Rameshwor34/mcp-sentinel.git
cd mcp-sentinel

# 1. Auto-discover and scan MCP servers connected to Claude, Cursor & VS Code
python -m cli.main scan

# 2. Scan a specific Claude config file
python -m cli.main scan --config /path/to/claude_desktop_config.json

# 3. Verify tamper-evident audit chain integrity
python -m cli.main audit verify

# 4. Run Sentinel Graph attack-path & RBCO policy-cut analysis
python -m cli.main graph

# 5. Run the reproducible RedTeam adversarial benchmark suite
python -m cli.main eval

# 6. Launch the Obsidian Command Center Dashboard (http://127.0.0.1:8420)
python -m cli.main ui

# 7. Run automated unit & integration tests
pytest -v
```

### Wrapping a Claude Desktop / Claude Code MCP Server with Sentinel Gateway

Replace your direct MCP command inside `claude_desktop_config.json` or `.mcp.json` with `sentinel proxy`:

```json
{
  "mcpServers": {
    "filesystem-protected": {
      "command": "python",
      "args": [
        "-m", "cli.main", "proxy",
        "--server-id", "local-fs",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:\\safe\\dir"
      ]
    }
  }
}
```

Every `tools/list` response is hash-pinned, every `tools/call` payload is checked against policy + DLP + taint tracking, and every decision is recorded in a SHA-256 hash-chained SQLite audit log.

---

## Repository Structure

```text
mcp-sentinel/
├── sentinel_core/       # Zero-dependency core security engine (scanner, pinning, DLP, policy, gateway, graph/RBCO, audit, eval, UI server)
├── cli/                 # CLI entrypoint (`sentinel scan | pin | proxy | audit | graph | eval | ui`)
├── policies/            # Production OPA/Rego policy packs (base + financial/QuantAI)
├── eval/suites/         # Reproducible adversarial & benign MCP evaluation corpus
├── web/                 # Obsidian Command Center UI (Dark/Light mode)
├── docs/                # Architecture, Threat Model, Research Agenda & Evidence Reports
├── tests/               # Pytest suite for gateway behavior and security invariants
└── .github/workflows/   # Automated CI + RedTeam regression workflow
```

## Security & Scientific Integrity Commitments

- **Deterministic First:** LLM/ML classifiers are advisory signals only — never the sole enforcement gate for critical operations.
- **No Fabricated Metrics:** Every metric displayed in `sentinel eval` and the Command Center comes from actual execution telemetry or explicitly labeled sample scenarios.
- **Authorized Testing Only:** `eval/` executes strictly against local synthetic fixtures with zero external network egress.
- **No Unverified Compliance Claims:** Policy packs provide control mappings (NIST AI RMF, OWASP LLM Top 10, SOC 2), not formal certification.

## License

Apache License 2.0 — see [LICENSE](LICENSE).


## Collect support diagnostics

Run `sentinel support-bundle --out diagnostics.json` with a new filename.
The report contains the platform, Python version, collection time and names
of `MCP_SENTINEL_*` environment variables. Values are masked except for
recognized boolean settings of `MCP_SENTINEL_METADATA_ONLY`. Review the
file before sharing, particularly any custom variable names. The same
redaction applies to `/api/support-bundle`. No report is sent automatically.

## Verify a release locally

In a development environment with Git, Python 3.12, pip, setuptools 77+
and wheel installed, run `python tools/verify_release.py --output dist/verified`.
The command builds the **committed HEAD** twice from separate Git archives.
It disables package index access, fixes build timestamps to the commit time,
compares bytes and tests the installed wheel in an isolated Python process.
It checks documentation links, dashboard assets, desktop entry points and
the bundled evaluation. Omit `--output` to check without keeping a wheel.
An existing output file is never replaced.

Use the reported commit, Python and tool versions when comparing results.
Two matching builds on one host establish local repeatability only. They
do not authenticate the source or guarantee identical results across platforms.
