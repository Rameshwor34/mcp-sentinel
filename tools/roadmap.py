"""Build an evidence inventory from the checkout without running product code."""

import argparse
import ast
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
AREAS = [
    ("inventory", "offline"),
    ("scan_review", "scan_review"),
    ("migration", "migration"),
    ("catalog_store catalog_review", "catalog_locks offline"),
    ("lock_review", "catalog_locks"),
    ("schema_examples catalog_review", "schema_examples offline"),
    ("supervisor transcript", "supervisor offline"),
    ("transcript", "offline supervisor"),
    ("traffic", "supervisor"),
    ("workbench", "workbench tests/browser_checks.py"),
    ("workbench policy", "workbench proxy_policy tests/browser_checks.py"),
    ("replay_study", "replay_study"),
    ("reviewer", "reviewer"),
    ("export_mask", "export_mask"),
    ("lineage", "lineage"),
    ("archive_review", "archives maintenance tests/browser_checks.py"),
    ("maintenance archive_review", "maintenance archives"),
    ("graph_review planner", "archives planner tests/browser_checks.py"),
    ("planner", "planner tests/browser_checks.py"),
    ("trends", "trends"),
    ("trends", "trends"),
    ("incidents", "incidents"),
    ("delivery_lab", "delivery_lab"),
    ("cli/console.py", "console"),
    ("web/workspace.js", "tests/browser_checks.py"),
    ("web/workspace.js web/workspace.css", "tests/browser_checks.py"),
    ("sdks/python/mcp_sentinel_sdk.py", "client_extensions"),
    (
        "contracts sdks/typescript/index.ts",
        "contracts tests/sdk_contract.mjs client_extensions",
    ),
    ("quality eval_harness", "learning_quality eval_reports"),
    ("learning", "learning_quality"),
]
# Only name individual cases after reviewing their assertions.
CASES = {
    "trends:test_behavior": [
        384,
        386,
        387,
        388,
        389,
        390,
        391,
        394,
        396,
        397,
        402,
        404,
        406,
        407,
        408,
        411,
        412,
        413,
        414,
        417,
        418,
    ],
    "trends:test_windows": [381, 382, 392, 395, 409, 410, 419, 420],
    "trends:test_calendar_metrics": [383, 385, 400, 401, 403, 416],
    "incidents:test_lifecycle": [
        421,
        422,
        423,
        424,
        425,
        426,
        427,
        428,
        429,
        430,
        431,
        432,
        434,
        435,
        436,
        438,
        439,
        440,
    ],
    "incidents:test_exercise_cli": [433, 437],
    "delivery_lab:test_templates": [443, 451, 453, 456, 458],
    "delivery_lab:test_loopback": [
        441,
        444,
        445,
        446,
        447,
        448,
        449,
        450,
        455,
        457,
        459,
        460,
    ],
    "delivery_lab:test_outbox": [442, 452, 454],
    "console:test_manual": [461, 463, 464, 477, 478],
    "console:test_profiles": [469, 470, 471, 472, 473, 474, 475],
    "console:test_scan_stdin": [465],
    "console:test_template_and_pager": [462, 466, 467, 468, 476, 479, 480],
    "browser:dashboard_check": [
        481,
        482,
        483,
        484,
        485,
        486,
        487,
        488,
        489,
        490,
        491,
        492,
        493,
        494,
        495,
        496,
        497,
        498,
        499,
        500,
        501,
        502,
        503,
        504,
        505,
        506,
        507,
        508,
        509,
        510,
        511,
        512,
        513,
        514,
        515,
        516,
        517,
        518,
        519,
        520,
    ],
    "client_extensions:test_async_and_record": [
        522,
        524,
        525,
        526,
        527,
        528,
        529,
        530,
        535,
        536,
    ],
    "client_extensions:test_loopback": [523],
    "client_extensions:test_helpers": [521, 531, 532, 533, 534, 537, 538, 539],
    "client_extensions:test_bad_cursor_and_leak": [540],
    "contracts:test_loopback_contracts": [541, 548, 549, 553, 560],
    "contracts:test_contract_diff": [542, 544, 545, 550, 551, 552, 554, 557],
    "contracts:test_sdk_examples": [555],
    "contracts:test_status_and_pages": [543, 546, 547, 556, 558, 559],
    "learning_quality:test_rehearsal": [561, 562, 570, 571, 575, 576, 577, 578, 580],
    "eval_reports:test_eval_compare": [563, 565, 566, 567, 568, 569, 573, 579],
    "eval_reports:test_shards": [572],
    "learning_quality:test_learning": [581, 582, 586, 587, 588, 589, 600],
    "learning_quality:test_guide": [583, 584, 585, 590, 591, 592, 593, 594],
    "learning_quality:test_docs": [595, 596, 597, 598, 599],
    "archives:test_archive": [
        302,
        303,
        304,
        305,
        306,
        308,
        309,
        310,
        311,
        312,
        313,
        314,
        318,
        320,
        321,
        329,
        334,
        337,
    ],
    "archives:test_schema_diff": [323, 330, 335],
    "maintenance:test_concurrent_ledger_and_backups": [
        301,
        315,
        316,
        317,
        319,
        322,
        326,
        327,
        328,
        331,
        332,
        336,
        338,
        339,
    ],
    "maintenance:test_compatibility": [324, 325, 333, 340],
    "browser:history_check": [307, 345, 346],
    "archives:test_graph": [
        341,
        342,
        343,
        344,
        347,
        348,
        349,
        350,
        351,
        356,
        358,
        359,
        360,
    ],
    "browser:plan_check": [352, 353, 354, 355, 357, 364, 365, 366],
    "planner:test_scenarios": [362, 363, 367, 368, 370, 373, 374, 375, 377, 378, 380],
    "planner:test_protection_and_ties": [361, 369, 371, 372, 376, 379],
    "reviewer:test_claim_and_checklist": [
        241,
        242,
        243,
        245,
        246,
        247,
        248,
        249,
        250,
        251,
        253,
        254,
        257,
    ],
    "reviewer:test_training": [244, 252, 256, 258, 259],
    "reviewer:test_active_review_time": [255, 260],
    "export_mask:test_preflight": [261, 262, 266, 278],
    "export_mask:test_clean": [263, 264, 269, 270, 271, 272, 273, 274, 275, 276, 280],
    "export_mask:test_overlap_and_boundaries": [265, 267, 268],
    "lineage:test_lineage": [
        281,
        282,
        283,
        284,
        286,
        287,
        288,
        289,
        293,
        294,
        295,
        296,
        299,
        300,
    ],
    "lineage:test_loops": [285, 290, 292, 297, 298],
    "offline:test_profile_tree": [2, 3, 6, 8, 10, 17, 20],
    "offline:test_paths_and_names": [4, 5, 11, 12, 13, 14, 15],
    "offline:test_bad_config": [9],
    "offline:test_keys": [18],
    "offline:test_dates_and_diagnostics": [1, 7, 16, 19],
    "scan_review:test_notes_exceptions_and_gate": [
        21,
        22,
        23,
        24,
        25,
        26,
        27,
        28,
        30,
        31,
        32,
        33,
        34,
        35,
        37,
        38,
        40,
    ],
    "scan_review:test_regression_fixtures": [29, 39],
    "scan_review:test_rating_explanation": [36],
    "migration:test_preview_apply_restore": [
        41,
        42,
        43,
        44,
        46,
        48,
        49,
        50,
        52,
        53,
        57,
        60,
    ],
    "migration:test_change_guard_and_conflict": [45, 56],
    "migration:test_preflight_and_stage": [51, 54, 58],
    "migration:test_interrupted": [47],
    "migration:test_recover_after_write": [55],
    "migration:test_echo": [59],
    "catalog_locks:test_pending_and_history": [61, 62, 68, 69, 70, 71, 75, 76, 77, 80],
    "catalog_locks:test_call_impact": [64, 65, 66, 67, 72, 74],
    "offline:test_catalog": [
        63,
        73,
        78,
        79,
        104,
        105,
        106,
        107,
        112,
        113,
        114,
        115,
        116,
        117,
        119,
    ],
    "catalog_locks:test_lock_report": [
        81,
        82,
        83,
        86,
        87,
        88,
        89,
        90,
        91,
        92,
        95,
        96,
        97,
        98,
        100,
    ],
    "catalog_locks:test_lock_merge": [84, 94],
    "catalog_locks:test_lock_upgrade_and_schema": [85, 93, 99],
    "schema_examples:test_examples": [101, 102, 108, 109, 110, 111, 118, 120],
    "schema_examples:test_boundary_values": [103],
    "supervisor:test_echo_and_report": [
        126,
        129,
        130,
        132,
        133,
        134,
        135,
        136,
        139,
        140,
    ],
    "supervisor:test_restart_window": [121, 128],
    "supervisor:test_interactive_deadlines": [124, 125, 137, 138, 174],
    "supervisor:test_drain_deadline": [127],
    "supervisor:test_stderr_budget": [131],
    "supervisor:test_partial_frame": [149],
    "offline:test_session": [
        122,
        123,
        141,
        143,
        144,
        145,
        146,
        147,
        148,
        151,
        156,
        159,
        160,
    ],
    "offline:test_invalid_frames": [142, 150, 153, 155, 157],
    "supervisor:test_pagination_and_minimization": [152, 154, 158],
    "supervisor:test_scheduler_limits": [
        161,
        162,
        163,
        165,
        166,
        167,
        170,
        172,
        175,
        176,
        179,
    ],
    "supervisor:test_queue": [164, 168, 171, 173, 177, 178, 180],
    "supervisor:test_output_backpressure": [169],
    "workbench:test_design": [
        181,
        182,
        191,
        204,
        206,
        208,
        211,
        213,
        214,
        215,
        216,
        217,
        218,
    ],
    "workbench:test_editor_evidence": [
        183,
        184,
        186,
        192,
        196,
        198,
        199,
        201,
        207,
        209,
        210,
        219,
        220,
    ],
    "workbench:test_includes": [185, 188, 194, 197, 212],
    "workbench:test_lints": [189, 190, 193, 195, 202],
    "browser:editor_check": [187, 200, 203, 205],
    "replay_study:test_cohort_evidence": [221, 229, 235, 238, 239],
    "replay_study:test_no_execution_and_change_gate": [
        222,
        223,
        224,
        231,
        232,
        233,
        236,
        237,
        240,
    ],
    "replay_study:test_interruption": [226],
    "replay_study:test_sampling_and_filters": [225, 227, 228, 230, 234],
    "export_mask:test_channel_expectations": [277, 279],
    "lineage:test_compressed_html": [291],
    "trends:test_report_history_and_portable_baseline": [393, 398, 399, 405, 415],
    "learning_quality:test_trial_detects_residue_and_reports_gaps": [564, 574],
}
MODULES = [
    "auth",
    "authz",
    "crypto",
    "protocol",
    "scale_storage",
    "policy_dlp",
    "ai_sandbox",
    "supply_threat",
    "audit_compliance",
    "siem_hitl",
    "fleet_cloud",
    "ui_commercial",
]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8-sig")


def expand(ids):
    for token in re.split(r"\s*[,&]\s*", ids):
        start, _, end = token.strip().partition("-")
        yield from range(int(start), int(end or start) + 1)


def enterprise():
    notes = defaultdict(list)
    doc = "docs/ENTERPRISE_ROADMAP_500.md"
    titles = {}
    for line, s in enumerate(read(doc).splitlines(), 1):
        if match := re.match(r"^(\d+)\. (.+)", s):
            ident = int(match[1])
            if ident != len(titles) + 1 or ident > 500:
                raise ValueError("Enterprise requirement numbering")
            titles[ident] = match[2]
        m = re.match(r"^- (\d+)\. (.+)", s)
        if m:
            notes[int(m[1])].append(dict(path=doc, line=line, description=m[2]))
    rows = []
    for idx, name in enumerate(MODULES):
        path = f"sentinel_core/enterprise_{name}.py"
        lo = idx * 25 + 1 if idx < 4 else 101 + (idx - 4) * 50
        n = 25 if idx < 4 else 50
        for line, s in enumerate(read(path).splitlines(), 1):
            m = (
                re.match(r"^# ([\d &\-]+)\. (.+)", s)
                if idx in (2, 3)
                else re.search(r'"""(.+?) \(items? ([\d ,\-&]+)\)', s)
            )
            if not m:
                continue
            ids, desc = m.groups() if idx in (2, 3) else m.groups()[::-1]
            for ident in expand(ids):
                if lo <= ident < lo + n:
                    notes[ident].append(dict(path=path, line=line, description=desc))
        test = "pass1" if idx < 2 else "pass2" if idx < 4 else "passes_3_to_10"
        for ident in range(lo, lo + n):
            rows.append(
                dict(
                    id=ident,
                    title=titles[ident],
                    source=[path],
                    tests=[f"tests/test_enterprise_{test}.py"],
                    references=notes[ident],
                    evidence="numbered reference" if notes[ident] else "section only",
                )
            )
    protocol = [
        "sentinel_core/gateway.py",
        "sentinel_core/policy.py",
        "sentinel_core/supervisor.py",
    ]
    for ident, sources, name in [
        (
            260,
            ["site/app.js", "tools/site_model.py", "sentinel_core/pinning.py"],
            "test_pin_review",
        ),
        (
            157,
            ["sentinel_core/policy_checks.py", "cli/main.py"],
            "test_policy_fixtures",
        ),
        (158, ["sentinel_core/policy_checks.py"], "test_policy_lint"),
        (
            168,
            ["sentinel_core/server.py", "docs/openapi.json", "web/workspace.js"],
            "test_authenticated_dry_run",
        ),
        (
            173,
            ["sentinel_core/policy_checks.py", "web/workspace.js"],
            "test_policy_coverage",
        ),
        (
            416,
            ["web/index.html", "web/workspace.js", "sentinel_core/server.py"],
            "dashboard_check",
        ),
        (
            422,
            [
                "cli/main.py",
                "sentinel_core/policy_fixtures.py",
                "sentinel_core/policy.py",
            ],
            "test_check_command",
        ),
        (
            417,
            [
                "sdks/python/mcp_sentinel_sdk.py",
                "sdks/typescript/index.ts",
                "sdks/go/client.go",
                "sdks/go/policy.go",
            ],
            "test_sdk_interop",
        ),
        (
            90,
            ["sentinel_core/delivery.py", "sentinel_core/http_gateway.py"],
            "test_delivery_controls",
        ),
        (
            91,
            ["sentinel_core/delivery.py", "sentinel_core/http_gateway.py"],
            "test_circuit_recovery",
        ),
        (
            304,
            ["cli/main.py", "sentinel_core/audit_monitor.py", "cli/desktop.py"],
            "test_merkle_checkpoint",
        ),
        (
            325,
            ["cli/main.py", "sentinel_core/audit_monitor.py", "cli/desktop.py"],
            "test_daily_integrity",
        ),
        (
            424,
            ["cli/main.py", "sentinel_core/usage.py"],
            "test_catalog_usage",
        ),
        (
            482,
            ["cli/main.py", "sentinel_core/usage.py"],
            "test_usage_allocation",
        ),
        (
            316,
            ["cli/main.py", "sentinel_core/latency_report.py"],
            "test_log_forecast",
        ),
        (
            367,
            ["cli/main.py", "sentinel_core/latency_report.py", "site/latency.html"],
            "test_latency_budget",
        ),
        (
            368,
            ["cli/desktop.py", "sentinel_core/latency_report.py", "site/latency.html"],
            "test_latency_heatmap",
        ),
        (370, ["cli/desktop.py", "site/alerts.html"], "test_alert_groups"),
        (457, ["web/workspace.js"], "dashboard_check"),
        (458, ["web/workspace.js"], "dashboard_check"),
        (267, ["tools/verify_release.py"], "test_reproducible_wheels"),
        (464, ["cli/desktop.py"], "test_window"),
        (465, ["cli/desktop.py"], "test_policy_guidance"),
        (
            36,
            ["sentinel_core/tool_controls.py", "sentinel_core/policy.py"],
            "test_parameter_constraints",
        ),
        (
            42,
            ["sentinel_core/tool_controls.py", "sentinel_core/supervisor.py"],
            "test_declared_write_timeout",
        ),
        (
            43,
            [
                "sentinel_core/tool_controls.py",
                "sentinel_core/gateway.py",
                "sentinel_core/policy.py",
                "site/app.js",
            ],
            "test_freeze_stdio",
        ),
        (
            48,
            ["sentinel_core/tool_controls.py", "sentinel_core/policy.py"],
            "test_emergency_freeze",
        ),
        (85, ["sentinel_core/supervisor.py"], "test_runtime_budget"),
        (
            86,
            [
                "sentinel_core/handshake.py",
                "sentinel_core/gateway.py",
                "sentinel_core/supervisor.py",
            ],
            "test_version_negotiation",
        ),
        (
            92,
            ["sentinel_core/supervisor.py", "sentinel_core/policy.py"],
            "test_runtime_budget",
        ),
        (402, ["cli/repo_check.py", "sentinel_core/scanner.py"], "test_staged_config"),
        (
            412,
            [
                ".githooks/pre-commit",
                ".pre-commit-hooks.yaml",
                ".github/workflows/ci.yml",
                "cli/repo_check.py",
            ],
            "test_manifest_and_index_types",
        ),
        (
            62,
            [
                "sentinel_core/signed_policy.py",
                "cli/main.py",
                "sentinel_core/policy.py",
            ],
            "test_verified_reload",
        ),
        (183, ["sentinel_core/dlp.py", "cli/main.py"], "test_stdio_masking"),
        (
            193,
            ["sentinel_core/dlp.py", "sentinel_core/gateway.py"],
            "test_mask_before_logging_and_after_inspection",
        ),
        (195, ["sentinel_core/dlp.py"], "test_pan_and_literal_rules"),
        (103, ["deploy/helm/mcp-sentinel/templates/hpa.yaml"], "test_release_routing"),
        (
            264,
            ["deploy/helm/mcp-sentinel/templates/_helpers.tpl"],
            "test_airgap_digest",
        ),
        (
            436,
            ["deploy/helm/mcp-sentinel/templates/deployment.yaml"],
            "test_restricted_pod_and_network",
        ),
        (449, ["deploy/helm/mcp-sentinel/templates/pdb.yaml"], "test_release_routing"),
        (80, protocol, "test_stdio_proxy_governs_resource_and_sampling"),
        (81, protocol, "test_prompt_template_inspection_flags_hidden_unicode"),
        (82, protocol, "test_stdio_proxy_governs_resource_and_sampling"),
        (83, protocol, "test_exact_roots_and_policy_replacement"),
        (84, protocol, "test_reverse_request_validation"),
        (9, ["sentinel_core/http_gateway.py", "cli/main.py"], "test_upstream_tls"),
        (65, ["sentinel_core/http_gateway.py", "cli/main.py"], "test_upstream_tls"),
        (97, ["sentinel_core/http_gateway.py", "cli/main.py"], "test_upstream_tls"),
        (99, ["sentinel_core/gateway.py", "cli/desktop.py"], "test_failure_diagnostics"),
        (93, ["sentinel_core/http_gateway.py", "cli/main.py"], "test_gateway_drain"),
        (124, ["sentinel_core/http_gateway.py", "cli/main.py"], "test_gateway_ipv6"),
        (89, ["sentinel_core/http_gateway.py"], "test_frame_boundaries"),
        (87, ["sentinel_core/http_gateway.py"], "test_frame_boundaries"),
        (
            314,
            ["sentinel_core/http_gateway.py", "sentinel_core/auth.py"],
            "test_subjects",
        ),
        (23, ["cli/main.py", "sentinel_core/server.py"], "test_operator_auth"),
        (468, ["web/workspace.js", "web/workspace.css"], "dashboard_check"),
        (473, ["web/workspace.js"], "dashboard_check"),
        (
            483,
            ["cli/main.py", "sentinel_core/enterprise_ui_commercial.py"],
            "test_support_bundle_privacy",
        ),
        (475, ["cli/desktop.py"], "test_printable_review"),
        (474, ["web/workspace.js", "web/dashboard.js"], "dashboard_check"),
        (108, ["sentinel_core/policy.py", "cli/main.py"], "test_reload_and_minimize"),
        (
            182,
            [
                "sentinel_core/audit.py",
                "sentinel_core/http_gateway.py",
                "sentinel_core/gateway.py",
            ],
            "test_reload_and_minimize",
        ),
        (224, [".github/workflows/ci.yml", "cli/main.py"], "test_asr_gate"),
        (
            242,
            ["cli/main.py", "sentinel_core/launch.py", "sentinel_core/gateway.py", "sentinel_core/supervisor.py"],
            "test_signed_launch",
        ),
        (
            241,
            ["cli/main.py", "sentinel_core/gateway.py", "sentinel_core/supervisor.py"],
            "test_child_environment",
        ),
    ]:
        row = rows[ident - 1]
        row["source"].extend(sources)
        test = {
            "test_version_negotiation": "tests/test_pinned_sessions.py",
            "test_runtime_budget": "tests/test_pinned_sessions.py",
            "test_staged_config": "tests/test_repo_check.py",
            "test_manifest_and_index_types": "tests/test_repo_check.py",
            "test_verified_reload": "tests/test_ed25519_bundles.py",
            "test_stdio_masking": "tests/test_redaction_profile.py",
            "test_mask_before_logging_and_after_inspection": "tests/test_redaction_profile.py",
            "test_pan_and_literal_rules": "tests/test_redaction_profile.py",
            "test_release_routing": "tests/test_chart.py",
            "test_airgap_digest": "tests/test_chart.py",
            "test_restricted_pod_and_network": "tests/test_chart.py",
            "test_pin_review": "tests/test_site.py",
            "test_printable_review": "tests/test_desktop.py",
            "test_reproducible_wheels": "tests/test_release.py",
            "test_support_bundle_privacy": "tests/test_ui_auth.py",
            "test_delivery_controls": "tests/test_http_isolation.py",
            "test_circuit_recovery": "tests/test_http_isolation.py",
            "test_merkle_checkpoint": "tests/test_desktop.py",
            "test_daily_integrity": "tests/test_desktop.py",
            "test_catalog_usage": "tests/test_desktop.py",
            "test_usage_allocation": "tests/test_desktop.py",
            "test_log_forecast": "tests/test_desktop.py",
            "test_latency_budget": "tests/test_desktop.py",
            "test_latency_heatmap": "tests/test_desktop.py",
            "test_alert_groups": "tests/test_desktop.py",
            "test_window": "tests/test_desktop.py",
            "test_sdk_interop": "tests/test_sdk_interop.py",
            "test_policy_fixtures": "tests/test_policy_checks.py",
            "test_policy_lint": "tests/test_policy_checks.py",
            "test_policy_coverage": "tests/test_policy_checks.py",
            "test_authenticated_dry_run": "tests/test_policy_interface.py",
            "test_check_command": "tests/test_policy_interface.py",
            "test_policy_guidance": "tests/test_desktop.py",
            "test_parameter_constraints": "tests/test_tool_controls.py",
            "test_declared_write_timeout": "tests/test_freeze_stdio.py",
            "test_freeze_stdio": "tests/test_freeze_stdio.py",
            "test_emergency_freeze": "tests/test_tool_controls.py",
            "dashboard_check": "tests/browser_checks.py",
            "test_operator_auth": "tests/test_ui_auth.py",
            "test_upstream_tls": "tests/test_http_isolation.py",
            "test_failure_diagnostics": "tests/test_freeze_stdio.py",
            "test_signed_launch": "tests/test_ed25519_bundles.py",
            "test_gateway_drain": "tests/test_http_isolation.py",
            "test_gateway_ipv6": "tests/test_http_isolation.py",
            "test_frame_boundaries": "tests/test_http_isolation.py",
            "test_subjects": "tests/test_http_isolation.py",
        }.get(
            name,
            "tests/test_protocol_coverage.py"
            if sources is protocol
            else "tests/test_gateway_controls.py",
        )
        row["tests"].append(test)
        line = next(
            i
            for i, s in enumerate(read(test).splitlines(), 1)
            if s.startswith(f"def {name}(")
        )
        row["case"] = dict(path=test, line=line, test=name)
        row["evidence"] = "named test"
    return rows


def offline():
    data = read("docs/ZERO_COST_IDEAS_600.md")
    rows = []
    cases = {}
    for pair, ids in CASES.items():
        module, name = pair.split(":")
        path = (
            "tests/browser_checks.py"
            if module == "browser"
            else f"tests/test_{module}.py"
        )
        tree = ast.parse(read(path))
        func = next(
            n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name
        )
        if not any(isinstance(n, ast.Assert) for n in ast.walk(func)):
            raise ValueError(pair)
        for ident in ids:
            if ident in cases or not 1 <= ident <= 600:
                raise ValueError(ident)
            cases[ident] = dict(path=path, line=func.lineno, test=name)
    for m in re.finditer(r"^(\d+)\. \*\*(.+?)\*\* . (.+)$", data, re.M):
        ident = int(m[1])
        src, tests = AREAS[(ident - 1) // 20]
        rows.append(
            dict(
                id=ident,
                title=m[2],
                goal=m[3],
                source=[
                    k if "/" in k else f"sentinel_core/{k}.py" for k in src.split()
                ],
                tests=[k if "/" in k else f"tests/test_{k}.py" for k in tests.split()],
                case=cases.get(ident),
                evidence="named test" if ident in cases else "section only",
            )
        )
    return rows


def inventory():
    result = {"enterprise": enterprise(), "offline": offline()}
    for key, size in [("enterprise", 500), ("offline", 600)]:
        rows = result[key]
        if [r["id"] for r in rows] != list(range(1, size + 1)):
            raise ValueError(f"incomplete {key} numbering")
        for path in {p for row in rows for p in row["source"] + row["tests"]}:
            if not (ROOT / path).is_file():
                raise FileNotFoundError(path)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="create new JSON inventory")
    parser.add_argument("--item", type=int)
    parser.add_argument("--roadmap", choices=["enterprise", "offline"])
    args = parser.parse_args()
    result = inventory()
    if args.roadmap:
        result = {args.roadmap: result[args.roadmap]}
    if args.item is not None:
        result = {k: [r for r in v if r["id"] == args.item] for k, v in result.items()}
        if not any(result.values()):
            parser.error("item outside selected roadmap")
    if args.out:
        with args.out.open("x", encoding="utf8") as stream:
            json.dump(result, stream, indent=2)
    if args.item is None:
        result = {
            key: Counter(r["evidence"] for r in rows) for key, rows in result.items()
        }
    print(json.dumps(result, indent=2))
