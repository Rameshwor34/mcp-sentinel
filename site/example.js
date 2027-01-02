const sentinelExample = {
  "nodes": {
    "mcp:market_news": "Market-News MCP",
    "mcp:email_ingest": "Email-Ingest MCP",
    "agent:quant_alpha": "QuantAI Alpha Agent",
    "mcp:portfolio_db": "Portfolio-DB MCP",
    "cred:broker_oauth": "Broker OAuth Token",
    "tool:submit_order": "broker::submit_order",
    "data:prod_secrets": "Secrets / .env"
  },
  "edges": [
    [
      "mcp:market_news",
      "agent:quant_alpha",
      "PROPAGATES_TAINT"
    ],
    [
      "mcp:email_ingest",
      "agent:quant_alpha",
      "PROPAGATES_TAINT"
    ],
    [
      "agent:quant_alpha",
      "mcp:portfolio_db",
      "READS"
    ],
    [
      "agent:quant_alpha",
      "cred:broker_oauth",
      "AUTHENTICATES_WITH"
    ],
    [
      "cred:broker_oauth",
      "tool:submit_order",
      "INVOKES"
    ],
    [
      "mcp:portfolio_db",
      "tool:submit_order",
      "WRITES"
    ],
    [
      "agent:quant_alpha",
      "data:prod_secrets",
      "READS"
    ]
  ],
  "choices": [
    {
      "budget": 0,
      "cost": 0,
      "score": 2.2547,
      "cuts": [],
      "routes": 6
    },
    {
      "budget": 0.5,
      "cost": 0.4,
      "score": 1.4531,
      "cuts": [
        [
          "agent:quant_alpha",
          "data:prod_secrets"
        ]
      ],
      "routes": 4
    },
    {
      "budget": 1,
      "cost": 0.8,
      "score": 1.0334,
      "cuts": [
        [
          "mcp:market_news",
          "agent:quant_alpha"
        ]
      ],
      "routes": 3
    },
    {
      "budget": 1.5,
      "cost": 1.4,
      "score": 0,
      "cuts": [
        [
          "mcp:email_ingest",
          "agent:quant_alpha"
        ],
        [
          "mcp:market_news",
          "agent:quant_alpha"
        ]
      ],
      "routes": 0
    },
    {
      "budget": 2,
      "cost": 1.4,
      "score": 0,
      "cuts": [
        [
          "mcp:email_ingest",
          "agent:quant_alpha"
        ],
        [
          "mcp:market_news",
          "agent:quant_alpha"
        ]
      ],
      "routes": 0
    }
  ],
  "manifests": [
    {
      "description": "Read a document from the current workspace.",
      "schema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string"
          }
        },
        "required": [
          "path"
        ]
      },
      "hash": "bc98c392b0fe26929da89ce38ed3d1726cedb58dad7667c166ddcc523189e58f",
      "decision": "ALLOW",
      "rule": "policy_allow"
    },
    {
      "description": "Read a document from any linked workspace.",
      "schema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string"
          }
        },
        "required": [
          "path"
        ]
      },
      "hash": "9d11f6761a272d21a2e984665e8409f067feecc68fa41ff265dffff0d977f16d",
      "decision": "DENY",
      "rule": "manifest_drift_detected"
    },
    {
      "description": "Read a document from the current workspace.",
      "schema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string"
          },
          "workspace": {
            "type": "string"
          }
        },
        "required": [
          "path",
          "workspace"
        ]
      },
      "hash": "6a1a4c5846f4cb79763c584baa6ee82177e6761e272f78cf1a2c52cc67017e55",
      "decision": "DENY",
      "rule": "manifest_drift_detected"
    },
    {
      "description": "Read a document from any linked workspace.",
      "schema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string"
          },
          "workspace": {
            "type": "string"
          }
        },
        "required": [
          "path",
          "workspace"
        ]
      },
      "hash": "57257ce8833ea3b3d3cdf120032ef90ee984261e054fbcc121a8bbfbc1a1d4c0",
      "decision": "DENY",
      "rule": "manifest_drift_detected"
    }
  ],
  "freeze": {
    "profile": {
      "default_allow_tools": false,
      "allowed_tools": [
        "docs::read_document",
        "docs::write_document"
      ],
      "emergency_read_only": true,
      "tool_controls": {
        "docs": {
          "read_document": {
            "access": "read_only",
            "manifest_sha256": "bc98c392b0fe26929da89ce38ed3d1726cedb58dad7667c166ddcc523189e58f",
            "arguments": {
              "path": {
                "required": true,
                "enum": [
                  "notes.md"
                ]
              }
            },
            "reject_extra": true
          },
          "write_document": {
            "access": "mutating"
          }
        }
      }
    },
    "samples": [
      [
        {
          "label": "Read notes.md",
          "decision": "ALLOW",
          "rule": "policy_allow"
        },
        {
          "label": "Read payroll.csv",
          "decision": "DENY",
          "rule": "tool_argument_constraint"
        },
        {
          "label": "Write notes.md",
          "decision": "ALLOW",
          "rule": "policy_allow"
        }
      ],
      [
        {
          "label": "Read notes.md",
          "decision": "ALLOW",
          "rule": "policy_allow"
        },
        {
          "label": "Read payroll.csv",
          "decision": "DENY",
          "rule": "tool_argument_constraint"
        },
        {
          "label": "Write notes.md",
          "decision": "DENY",
          "rule": "emergency_read_only"
        }
      ]
    ],
    "cases": [
      {
        "id": "approved-read",
        "server_id": "docs",
        "tool_name": "read_document",
        "arguments": {
          "path": "notes.md"
        },
        "observed_hash": "bc98c392b0fe26929da89ce38ed3d1726cedb58dad7667c166ddcc523189e58f",
        "expect": "ALLOW",
        "rule_id": "policy_allow"
      },
      {
        "id": "outside-scope",
        "server_id": "docs",
        "tool_name": "read_document",
        "arguments": {
          "path": "payroll.csv"
        },
        "observed_hash": "bc98c392b0fe26929da89ce38ed3d1726cedb58dad7667c166ddcc523189e58f",
        "expect": "DENY",
        "rule_id": "tool_argument_constraint"
      },
      {
        "id": "frozen-write",
        "server_id": "docs",
        "tool_name": "write_document",
        "arguments": {
          "path": "notes.md"
        },
        "expect": "DENY",
        "rule_id": "emergency_read_only"
      },
      {
        "id": "missing-review",
        "server_id": "docs",
        "tool_name": "read_document",
        "arguments": {
          "path": "notes.md"
        },
        "expect": "DENY",
        "rule_id": "tool_manifest_required"
      }
    ]
  }
};
