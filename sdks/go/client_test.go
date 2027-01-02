package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureToken = "fixture_local_operator_123456789012345"

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	client, err := NewClient(s.URL, fixtureToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// TestOpenAPI runs the real contract examples against a loopback HTTP server.
func TestOpenAPI(t *testing.T) {
	data, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	type payload struct {
		Content map[string]struct{ Example json.RawMessage }
	}
	var spec struct {
		Paths map[string]map[string]struct {
			RequestBody payload
			Responses   map[string]payload
		}
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	operation := spec.Paths["/api/policy/check"]["post"]
	var cases []PolicyCase
	if err := json.Unmarshal(operation.RequestBody.Content["application/json"].Example, &cases); err != nil {
		t.Fatal(err)
	}
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fixtureToken || strings.Contains(r.RequestURI, fixtureToken) {
			t.Error("misplaced authorization")
		}
		if r.Method == "POST" {
			var got []PolicyCase
			if r.Header.Get("Content-Type") != "application/json" || r.ContentLength <= 0 ||
				json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, cases) {
				t.Error("wrong policy body")
			}
		}
		response := spec.Paths[r.URL.Path][strings.ToLower(r.Method)].Responses["200"]
		w.Header().Set("Content-Type", "application/json")
		w.Write(response.Content["application/json"].Example)
	})
	ctx := context.Background()
	for _, test := range []struct {
		fn    func(context.Context) (Object, error)
		field string
		want  any
	}{
		{client.Health, "status", "ok"},
		{client.VerifyAudit, "valid", true},
		{client.EnterpriseStatus, "compliance_frameworks", json.Number("15")},
		{client.CISOKPI, "total_calls", json.Number("0")},
		{client.ComplianceCrosswalk, "frameworks_covered", json.Number("15")},
	} {
		obj, err := test.fn(ctx)
		if err != nil || obj[test.field] != test.want {
			t.Errorf("%s: %v, %v", test.field, obj, err)
		}
	}
	if err := client.Events(ctx, 100, func(Object) error { return errors.New("expected empty page") }); err != nil {
		t.Fatal(err)
	}
	report, err := client.CheckPolicy(ctx, cases)
	if err != nil || !report.OK || len(report.Results) != 2 || report.Results[1].Actual != "DENY" || report.Coverage.Percent != nil {
		t.Fatalf("bad policy response: %+v, %v", report, err)
	}
}

func TestLoopbackOnly(t *testing.T) {
	for _, origin := range []string{"https://127.0.0.1", "http://127.0.0.1.example.org", "http://example.org",
		"http://0.0.0.0", "http://[::]", "http://127.0.0.1:0", "http://localhost:65536",
		"http://u:p@localhost", "http://localhost?token=x", "http://localhost/#foo", "http://localhost/api"} {
		if _, err := NewClient(origin, fixtureToken); err == nil {
			t.Errorf("accepted %s", origin)
		}
	}
	c, err := NewClient("http://localhost:8420/", "")
	if err != nil || c.base != DefaultURL {
		t.Fatalf("localhost not normalized: %v", err)
	}
	defer c.Close()
	if _, err := NewClient("", fixtureToken+"\r\n"); err == nil {
		t.Fatal("accepted invalid token")
	}
	if _, err := c.CheckPolicy(context.Background(), []PolicyCase{{ID: "a"}}); err == nil {
		t.Fatal("anonymous policy check")
	}
}

func TestNoRedirectOrCredentialLeak(t *testing.T) {
	var followed atomic.Bool
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Store(true) }))
	defer dest.Close()
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", dest.URL+"/"+fixtureToken)
		http.Error(w, fixtureToken, http.StatusTemporaryRedirect)
	})
	if strings.Contains(fmt.Sprintf("%v %+v %#v", c, c, *c), fixtureToken) {
		t.Fatal("token exposed")
	}
	ctx := context.Background()
	_, getErr := c.Health(ctx)
	_, postErr := c.CheckPolicy(ctx, []PolicyCase{{ID: "a", ServerID: "docs", ToolName: "read", Expect: "ALLOW"}})
	for _, err := range []error{getErr, postErr} {
		var status *HTTPError
		if !errors.As(err, &status) || status.StatusCode != 307 || strings.Contains(err.Error(), fixtureToken) {
			t.Errorf("unhandled redirect: %v", err)
		}
	}
	if followed.Load() {
		t.Error("redirect reached destination")
	}
}

func TestCursorAndVisitor(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("limit") != "1" {
			t.Error("missing page size")
		}
		switch r.URL.Query().Get("before") {
		case "":
			io.WriteString(w, `{"events":[{"seq":9007199254740993}],"next_before":9007199254740993}`)
		case "9007199254740993":
			io.WriteString(w, `{"events":[{"seq":1}],"next_before":null}`)
		default:
			t.Error("bad cursor")
		}
	})
	ctx := context.Background()
	var seq []string
	err := c.Events(ctx, 1, func(event Object) error { seq = append(seq, event["seq"].(json.Number).String()); return nil })
	if err != nil || strings.Join(seq, ",") != "9007199254740993,1" {
		t.Fatalf("event traversal: %v, %v", seq, err)
	}
	stop := errors.New("stop")
	if !errors.Is(c.Events(ctx, 1, func(Object) error { return stop }), stop) {
		t.Error("visitor error lost")
	}
	bad := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"events":[{}],"next_before":2}`)
	})
	visited := 0
	if err := bad.Events(ctx, 1, func(Object) error { visited++; return nil }); err == nil || visited != 1 {
		t.Error("repeating cursor accepted")
	}
}

func TestDeadlineAndBoundedResponse(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Health(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	for _, data := range []string{"{}{}", "[]", "null", "{", `{"v":"` + strings.Repeat("x", maxResponse) + `"}`} {
		bad := testClient(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, data) })
		if _, err := bad.Health(context.Background()); err == nil {
			t.Error("accepted invalid response")
		}
	}
}

func TestPolicyChecks(t *testing.T) {
	var count atomic.Int32
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		io.WriteString(w, `{"ok":false,"lint":[],"coverage":{"configured":1,"covered":1,"missing":[],"percent":100},
        "results":[{"id":"a","ok":false,"actual":"DENY","expected":"ALLOW","expected_rule_id":null,"rule_id":"explicit_tool_deny"}]}`)
	})
	ctx := context.Background()
	item := PolicyCase{ID: "a", ToolName: "read", ServerID: "docs", Expect: "ALLOW"}
	report, err := client.CheckPolicy(ctx, []PolicyCase{item})
	if err != nil || report.OK || report.Results[0].OK {
		t.Error("assertion failure lost")
	}
	for _, cases := range [][]PolicyCase{nil, {item, item}, make([]PolicyCase, 501), {{ID: "x"}}, {{ID: "a", ServerID: "docs", ToolName: "read", Expect: "ALLOW", ObservedHash: "bad"}}} {
		if _, err := client.CheckPolicy(ctx, cases); err == nil {
			t.Error("invalid cases accepted")
		}
	}
	for _, bad := range []any{math.NaN(), strings.Repeat("x", 1<<20)} {
		item.Arguments = Object{"v": bad}
		if _, err := client.CheckPolicy(ctx, []PolicyCase{item}); err == nil {
			t.Error("invalid arguments accepted")
		}
	}
	if count.Load() != 1 {
		t.Error("invalid input reached the server")
	}
}
