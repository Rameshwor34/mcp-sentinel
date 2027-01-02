# MCP Sentinel for Go

This Go 1.22+ module uses only the standard library and talks to the local
Sentinel dashboard. It does not start an MCP proxy or execute tools.

## Use a local checkout

In an existing Go module, replace the path below with the absolute path to
this directory. The replacement lets Go use your checkout offline.

```sh
go mod edit -replace github.com/Rameshwor34/mcp-sentinel/sdks/go=/path/to/mcp-sentinel/sdks/go
go mod edit -require github.com/Rameshwor34/mcp-sentinel/sdks/go@v0.0.0
```

Start Sentinel with a local operator token file and an existing policy file.

```sh
sentinel ui --token-file operator.token --policy-file policy.json
```

The example reads the same token from a local file. Keep token files private
and outside version control. Use fictional arguments for the policy check.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"
    "strings"
    "time"

    sentinel "github.com/Rameshwor34/mcp-sentinel/sdks/go"
)

func main() {
    token, err := os.ReadFile("operator.token")
    if err != nil { log.Fatal("Cannot read local token file") }
    c, err := sentinel.NewClient(sentinel.DefaultURL, strings.TrimSpace(string(token)))
    if err != nil { log.Fatal(err) }
    defer c.Close()
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    match := false
    report, err := c.CheckPolicy(ctx, []sentinel.PolicyCase{{
        ID: "changed-manifest", ServerID: "docs", ToolName: "read_document",
        PinnedMatch: &match, Expect: "DENY", RuleID: "manifest_drift_detected",
    }})
    if err != nil { log.Fatal(err) }
    fmt.Println("Assertions and lint passed", report.OK)
}
```

## API

* `Health`, `EnterpriseStatus`, `VerifyAudit`, `CISOKPI` and
  `ComplianceCrosswalk` take a context and return `(sentinel.Object, error)`.
  Numbers use `json.Number` so audit sequence numbers keep their precision.
* `Events(ctx, pageSize, visit)` calls `visit(sentinel.Object) error` for each
  event in descending sequence order. Choose a page size from 1 to 500.
  A visitor error stops pagination. Use a deadline on the context to limit
  the whole traversal.
* `CheckPolicy(ctx, cases)` accepts 1 to 500 fixtures up to 1 MiB. It returns
  `(*sentinel.PolicyReport, error)`. Check `report.OK` for failed assertions
  or lint findings after handling any error. A nil `PinnedMatch` defaults
  to true. Coverage counts configured selectors exercised by the cases.

The default origin is `http://127.0.0.1:8420`. Only HTTP loopback origins
on `127.0.0.1`, `localhost` (pinned to IPv4) and `[::1]` are accepted.
Use IPv4 for the dashboard's policy endpoint. Leave the token empty only for
GET requests to a dashboard without authentication. Requests ignore proxy
settings, reject redirects and time out after ten seconds or the earlier
context deadline. The response limit is 4 MiB per request. Reduce the page
size if an events response is too large. HTTP failures return
`*sentinel.HTTPError` with a numeric status code.

Run `go test ./...` and `go vet ./...` in this directory inside the
repository. Tests use local HTTP fixtures and the checked-in OpenAPI examples.
