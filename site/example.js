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
  ]
};
