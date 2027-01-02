package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PolicyCase is one fictional tool invocation. Nil PinnedMatch defaults to true.
type PolicyCase struct {
	ID             string `json:"id"`
	ServerID       string `json:"server_id"`
	ToolName       string `json:"tool_name"`
	Arguments      Object `json:"arguments,omitempty"`
	SessionTainted bool   `json:"session_tainted,omitempty"`
	PinnedMatch    *bool  `json:"pinned_match,omitempty"`
	ObservedHash   string `json:"observed_hash,omitempty"`
	Expect         string `json:"expect"`
	RuleID         string `json:"rule_id,omitempty"`
}

type PolicyReport struct {
	OK       bool         `json:"ok"`
	Lint     []Finding    `json:"lint"`
	Coverage Coverage     `json:"coverage"`
	Results  []CaseResult `json:"results"`
}

type Finding struct {
	Code    string `json:"code"`
	Tool    string `json:"tool"`
	Message string `json:"message"`
}

type Coverage struct {
	Configured int      `json:"configured"`
	Covered    int      `json:"covered"`
	Missing    []string `json:"missing"`
	Percent    *float64 `json:"percent"`
}

type CaseResult struct {
	ID             string  `json:"id"`
	OK             bool    `json:"ok"`
	Expected       string  `json:"expected"`
	Actual         string  `json:"actual"`
	ExpectedRuleID *string `json:"expected_rule_id"`
	RuleID         string  `json:"rule_id"`
}

var digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func decision(value string) bool {
	return value == "ALLOW" || value == "DENY" || value == "REQUIRE_HITL"
}

func name(value string) bool {
	return value != "" && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// CheckPolicy requests a dry run. A failing assertion returns a report with
// OK=false and a nil error. Errors indicate invalid input or a failed request.
func (c *Client) CheckPolicy(ctx context.Context, cases []PolicyCase) (*PolicyReport, error) {
	if c.token == "" {
		return nil, errors.New("sentinel: policy checks require an operator token")
	}
	if len(cases) < 1 || len(cases) > 500 {
		return nil, errors.New("sentinel: expected 1 to 500 policy cases")
	}
	seen := make(map[string]bool, len(cases))
	for _, item := range cases {
		if !name(item.ID) || seen[item.ID] || !name(item.ServerID) || !name(item.ToolName) ||
			strings.Contains(item.ServerID, "::") || strings.Contains(item.ToolName, "::") ||
			!decision(item.Expect) || (item.RuleID != "" && !name(item.RuleID)) ||
			(item.ObservedHash != "" && !digestPattern.MatchString(item.ObservedHash)) {
			return nil, errors.New("sentinel: invalid policy case")
		}
		seen[item.ID] = true
	}
	body, err := json.Marshal(cases)
	if err != nil || len(body) > 1<<20 {
		return nil, errors.New("sentinel: expected JSON cases up to 1 MiB")
	}
	var report PolicyReport
	if err := c.request(ctx, "/api/policy/check", body, &report); err != nil {
		return nil, err
	}
	if report.Lint == nil || report.Coverage.Missing == nil || len(report.Results) != len(cases) {
		return nil, errInvalid
	}
	ok := len(report.Lint) == 0
	for i, r := range report.Results {
		item := cases[i]
		pass := r.Actual == item.Expect && (item.RuleID == "" || item.RuleID == r.RuleID)
		if r.ID != item.ID || r.Expected != item.Expect || !decision(r.Actual) || !name(r.RuleID) ||
			r.OK != pass || (item.RuleID == "") != (r.ExpectedRuleID == nil) ||
			(r.ExpectedRuleID != nil && *r.ExpectedRuleID != item.RuleID) {
			return nil, errInvalid
		}
		ok = ok && pass
	}
	if report.OK != ok {
		return nil, errInvalid
	}
	return &report, nil
}
