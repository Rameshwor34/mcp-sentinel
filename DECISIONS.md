# Architectural Decisions (`DECISIONS.md`)

1. **Zero Mandatory Runtime Dependencies for Core (`sentinel_core/`):**
   Every core engine module runs on Python 3.11+ standard library so CI, developer laptops, and air-gapped environments can deploy immediately without brittle dependency conflicts. Optional extras (`[api]`, `[graph]`, `[ml]`) are declared in `pyproject.toml`.

2. **Deterministic First, ML Advisory Only:**
   Critical enforcement (manifest hash pinning, schema validation, OAuth 2.1 RFC 8707 audience checks, SSRF/egress blocking, QuantAI notional caps) is strictly deterministic. Probabilistic/ML classifiers never serve as the sole enforcement gate.

3. **Explicitly Closing SQLite Handles on Windows/POSIX:**
   All SQLite stores use `@contextmanager` helpers that call `conn.close()` in `finally:` to prevent `[WinError 32]` file-lock leaks on Windows.

4. **Safe Read-Only Probe:**
   `sentinel probe` sends only `initialize` and `tools/list` with strict timeouts—it never invokes `tools/call`.

5. **RBCO-to-Rego Compilation:**
   `sentinel_core/policy_compiler.py` compiles optimal graph cuts directly into OPA/Rego rules (`deny`/`require_hitl`) so theoretical risk optimization translates directly into auditable production policy bundles.

6. **Policy-Simulation Replay Before Rollout:**
   `sentinel_core/replay.py` evaluates candidate policies over historical audit events to surface exact regressions/friction diffs prior to enforcing strict policies in production.
