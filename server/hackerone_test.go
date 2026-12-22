package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHackerOneToolNotConfigured(t *testing.T) {
	for _, s := range []*Server{
		{},
		{hackeroneUser: "REPLACE_ME", hackeroneToken: "REPLACE_ME"},
		{hackeroneUser: "alice"},
	} {
		tool := s.toolHackerOne()
		res, err := tool.Call(context.Background(), json.RawMessage(`{"action":"list_programs"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "not configured") {
			t.Fatalf("expected not-configured error, got error=%v text=%q", res.IsError, res.Flatten())
		}
	}
}

func TestHackerOneToolUnknownAction(t *testing.T) {
	s := &Server{hackeroneUser: "alice", hackeroneToken: "token"}
	res, err := s.toolHackerOne().Call(context.Background(), json.RawMessage(`{"action":"submit_report"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "unknown action") {
		t.Fatalf("unknown action result: error=%v text=%q", res.IsError, res.Flatten())
	}
}

func TestHackerOneToolActions(t *testing.T) {
	var calls atomic.Int32
	var badAuth atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != "secret-token" {
			badAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"title":"Unauthorized"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query()
		switch r.URL.Path {
		case "/v1/hackers/programs":
			_, _ = w.Write([]byte(`{"data":[
				{"id":"9","type":"program","attributes":{"handle":"acme","name":"Acme Corp","offers_bounties":true,"state":"public_mode","submission_state":"open"}},
				{"id":"10","type":"program","attributes":{"handle":"globe","name":"Globe","offers_bounties":false}}
			],"links":{"next":"https://api.example/next"}}`))
		case "/v1/hackers/programs/acme":
			_, _ = w.Write([]byte(`{"data":{"id":"9","type":"program","attributes":{"handle":"acme","name":"Acme Corp","submission_state":"open","policy":"Only test *.acme.example"}}}`))
		case "/v1/hackers/programs/acme/structured_scopes":
			if q.Get("filter[id__gt]") != "77" || q.Get("page[number]") != "2" || q.Get("page[size]") != "10" {
				http.Error(w, "bad scope query: "+r.URL.RawQuery, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"78","type":"structured-scope","attributes":{"asset_type":"URL","asset_identifier":"https://api.acme.example","eligible_for_bounty":true,"eligible_for_submission":true,"max_severity":"critical","instruction":"No DoS"}}]}`))
		case "/v1/hackers/programs/acme/scope_exclusions":
			_, _ = w.Write([]byte(`{"data":[{"id":"1","type":"scope-exclusion","attributes":{"category":"Self-XSS","details":"No self XSS"}}]}`))
		case "/v1/hackers/programs/acme/weaknesses":
			_, _ = w.Write([]byte(`{"data":[{"id":"57","type":"weakness","attributes":{"name":"Cross-Site Scripting (XSS)","external_id":"cwe-79"}}]}`))
		case "/v1/hackers/hacktivity":
			if q.Get("queryString") != "team:acme AND severity_rating:critical" || q.Get("sort") != "-disclosed_at" {
				http.Error(w, "bad hacktivity query: "+r.URL.RawQuery, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"500","type":"hacktivity_item","attributes":{"title":"Stored XSS in admin","severity_rating":"critical","substate":"resolved","disclosed_at":"2026-01-02T00:00:00.000Z"},"relationships":{"reporter":{"data":{"type":"user","attributes":{"username":"bob"}}},"team":{"data":{"type":"program","attributes":{"handle":"acme"}}},"weakness":{"data":{"type":"weakness","attributes":{"name":"XSS"}}}}}]}`))
		case "/v1/hackers/me/reports":
			_, _ = w.Write([]byte(`{"data":[{"id":"123","type":"report","attributes":{"title":"Open redirect","state":"open","substate":"new","severity_rating":"low"},"relationships":{"program":{"data":{"type":"program","attributes":{"handle":"acme"}}},"weakness":{"data":{"type":"weakness","attributes":{"name":"Open Redirect"}}},"bounties":{"data":[{"type":"bounty","attributes":{"amount":"100.00","awarded_currency":"USD"}}]}}}]}`))
		case "/v1/hackers/reports/123":
			_, _ = w.Write([]byte(`{"data":{"id":"123","type":"report","attributes":{"title":"Open redirect","state":"open","vulnerability_information":"steps","impact":"phishing"},"relationships":{"severity":{"data":{"type":"severity","attributes":{"rating":"low","score":3.1}}},"program":{"data":{"type":"program","attributes":{"handle":"acme"}}},"structured_scope":{"data":{"type":"structured-scope","attributes":{"asset_identifier":"https://acme.example"}}}}}}`))
		case "/v1/hackers/reports/999":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"title":"Not Found","detail":"report does not exist"}]}`))
		case "/v1/hackers/payments/balance":
			_, _ = w.Write([]byte(`{"data":{"balance":105}}`))
		case "/v1/hackers/payments/earnings":
			_, _ = w.Write([]byte(`{"data":[{"id":"1","type":"earning-bounty-earned","attributes":{"amount":150,"created_at":"2025-02-02T04:05:06.000Z"},"relationships":{"program":{"data":{"type":"program","attributes":{"handle":"acme","currency":"USD"}}}}}]}`))
		case "/v1/hackers/payments/payouts":
			_, _ = w.Write([]byte(`{"data":[{"id":"7","type":"payout","attributes":{"amount":100,"status":"sent","payout_provider":"PayPal"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	s := &Server{hackeroneUser: "alice", hackeroneToken: "secret-token", hackeroneBaseURL: fake.URL + "/v1"}
	tool := s.toolHackerOne()

	call := func(input string) map[string]any {
		t.Helper()
		res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
		if err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		if res.IsError {
			t.Fatalf("%s: tool error: %s", input, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("%s: result is not JSON: %v (%s)", input, err, res.Flatten())
		}
		return out
	}

	// list_programs with pagination.
	out := call(`{"action":"list_programs","page":1,"page_size":2}`)
	if progs, _ := out["programs"].([]any); len(progs) != 2 || out["next_page"] != float64(2) {
		t.Fatalf("list_programs: %v", out)
	}

	// list_programs with local query filter.
	out = call(`{"action":"list_programs","query":"ac"}`)
	progs, _ := out["programs"].([]any)
	if len(progs) != 1 || progs[0].(map[string]any)["handle"] != "acme" || out["truncated"] != false {
		t.Fatalf("list_programs query: %v", out)
	}

	// get_program exposes the policy.
	out = call(`{"action":"get_program","handle":"acme"}`)
	if prog := out["program"].(map[string]any); prog["policy"] != "Only test *.acme.example" {
		t.Fatalf("get_program: %v", out)
	}

	// structured scopes pass filter[id__gt] and page params.
	out = call(`{"action":"get_structured_scopes","handle":"acme","page":2,"page_size":10,"id_gt":77}`)
	scopes, _ := out["scopes"].([]any)
	if len(scopes) != 1 {
		t.Fatalf("get_structured_scopes: %v", out)
	}
	scope := scopes[0].(map[string]any)
	if scope["asset_identifier"] != "https://api.acme.example" || scope["eligible_for_submission"] != true || scope["max_severity"] != "critical" {
		t.Fatalf("scope fields: %v", scope)
	}

	out = call(`{"action":"get_scope_exclusions","handle":"acme"}`)
	if ex, _ := out["exclusions"].([]any); len(ex) != 1 || ex[0].(map[string]any)["category"] != "Self-XSS" {
		t.Fatalf("get_scope_exclusions: %v", out)
	}

	out = call(`{"action":"get_weaknesses","handle":"acme"}`)
	if ws, _ := out["weaknesses"].([]any); len(ws) != 1 || ws[0].(map[string]any)["external_id"] != "cwe-79" {
		t.Fatalf("get_weaknesses: %v", out)
	}

	// hacktivity query and compact mapping.
	out = call(`{"action":"get_hacktivity","query_string":"team:acme AND severity_rating:critical","sort":"-disclosed_at"}`)
	items, _ := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("get_hacktivity: %v", out)
	}
	hit := items[0].(map[string]any)
	if hit["id"] != "500" || hit["title"] != "Stored XSS in admin" || hit["program"] != "acme" || hit["reporter"] != "bob" || hit["url"] != "https://hackerone.com/reports/500" || hit["weakness"] != "XSS" {
		t.Fatalf("hacktivity item: %v", hit)
	}

	out = call(`{"action":"list_my_reports"}`)
	reports, _ := out["reports"].([]any)
	if len(reports) != 1 {
		t.Fatalf("list_my_reports: %v", out)
	}
	rep := reports[0].(map[string]any)
	if rep["program"] != "acme" || rep["weakness"] != "Open Redirect" || rep["state"] != "open" {
		t.Fatalf("report summary: %v", rep)
	}
	if b, _ := rep["bounty"].(map[string]any); b["amount"] != "100.00" {
		t.Fatalf("report bounty: %v", rep)
	}

	out = call(`{"action":"get_report","report_id":123}`)
	full := out["report"].(map[string]any)
	if full["vulnerability_information"] != "steps" || full["impact"] != "phishing" {
		t.Fatalf("get_report: %v", full)
	}
	if sev, _ := full["severity"].(map[string]any); sev["rating"] != "low" || sev["score"] != float64(3.1) {
		t.Fatalf("report severity: %v", full)
	}
	if ss, _ := full["structured_scope"].(map[string]any); ss["asset_identifier"] != "https://acme.example" {
		t.Fatalf("report structured scope: %v", full)
	}

	out = call(`{"action":"get_balance"}`)
	if bal := out["balance"].(map[string]any); bal["balance"] != float64(105) {
		t.Fatalf("get_balance: %v", out)
	}
	out = call(`{"action":"get_earnings"}`)
	if e, _ := out["earnings"].([]any); len(e) != 1 || e[0].(map[string]any)["currency"] != "USD" {
		t.Fatalf("get_earnings: %v", out)
	}
	out = call(`{"action":"get_payouts"}`)
	if p, _ := out["payouts"].([]any); len(p) != 1 || p[0].(map[string]any)["status"] != "sent" {
		t.Fatalf("get_payouts: %v", out)
	}

	// Report id validation.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"action":"get_report"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "report_id") {
		t.Fatalf("get_report without id: err=%v error=%v text=%q", err, res.IsError, res.Flatten())
	}

	// 404 error detail.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"action":"get_report","report_id":999}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "HTTP 404") || !strings.Contains(res.Flatten(), "report does not exist") {
		t.Fatalf("get_report 404: err=%v error=%v text=%q", err, res.IsError, res.Flatten())
	}

	if badAuth.Load() != 0 {
		t.Fatalf("%d requests had wrong basic auth", badAuth.Load())
	}
	if calls.Load() < 12 {
		t.Fatalf("only %d API calls were made", calls.Load())
	}
}

func TestHackerOneToolAuthErrorAndRateLimitRetry(t *testing.T) {
	var hits, balanceHits atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/v1/hackers/me/reports":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"title":"Unauthorized"}]}`))
		case "/v1/hackers/payments/balance":
			if balanceHits.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"balance":7}}`))
		}
	}))
	defer fake.Close()

	s := &Server{hackeroneUser: "alice", hackeroneToken: "bad", hackeroneBaseURL: fake.URL + "/v1"}
	tool := s.toolHackerOne()

	res, _ := tool.Call(context.Background(), json.RawMessage(`{"action":"list_my_reports"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "HTTP 401") || strings.Contains(res.Flatten(), "bad") {
		t.Fatalf("401 handling: %q", res.Flatten())
	}

	res, _ = tool.Call(context.Background(), json.RawMessage(`{"action":"get_balance"}`), nil)
	if res.IsError || !strings.Contains(res.Flatten(), `"balance":7`) {
		t.Fatalf("429 retry: %q", res.Flatten())
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 API hits (1 auth + 1 throttled + 1 retry), got %d", hits.Load())
	}
}

// HackerOne credentials must be read at startup and scrubbed from the
// environment so agent shells cannot inherit them.
func TestHackerOneEnvIsStartupSecret(t *testing.T) {
	for _, k := range []string{"HACKERONE_API_USERNAME", "HACKERONE_API_TOKEN"} {
		if !isSecretName(k) {
			t.Errorf("%s is not in secretEnv", k)
		}
	}
}
