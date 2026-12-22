package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDetectHackerOneProgram(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"Test the site https://hackerone.com/acme for bugs", "acme"},
		{"Program: https://www.hackerone.com/acme-corp/policy", "acme-corp"},
		{"https://hackerone.com/reports/12345", ""},
		{"https://hackerone.com/users/sign_in", ""},
		{"no url here", ""},
	}
	for _, tc := range cases {
		if got := detectHackerOneProgram(tc.in); got != tc.want {
			t.Errorf("detect(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := resolveHackerOneProgram("explicit", "https://hackerone.com/acme"); got != "explicit" {
		t.Errorf("explicit handle not preferred: %q", got)
	}
}

func TestFetchHackerOneBrief(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != "secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"title":"Unauthorized"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/hackers/programs/acme":
			_, _ = w.Write([]byte(`{"data":{"id":"9","type":"program","attributes":{"handle":"acme","name":"Acme Corp","state":"public_mode","submission_state":"open","offers_bounties":true,"open_scope":false,"policy":"Only test *.acme.example. Do not test staging.acme.example."}}}`))
		case "/v1/hackers/programs/acme/structured_scopes":
			if r.URL.Query().Get("page[number]") == "1" {
				_, _ = w.Write([]byte(`{"data":[
					{"id":"1","type":"structured-scope","attributes":{"asset_type":"URL","asset_identifier":"https://app.acme.example","eligible_for_submission":true,"eligible_for_bounty":true,"max_severity":"critical","instruction":"No DoS"}},
					{"id":"2","type":"structured-scope","attributes":{"asset_type":"Domain","asset_identifier":"*.acme.example","eligible_for_submission":true,"max_severity":"high"}},
					{"id":"3","type":"structured-scope","attributes":{"asset_type":"Domain","asset_identifier":"legacy.acme.example","eligible_for_submission":false}}
				],"links":{"next":"next"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":[
				{"id":"4","type":"structured-scope","attributes":{"asset_type":"CIDR","asset_identifier":"203.0.113.0/24","eligible_for_submission":true,"max_severity":"medium"}}
			]}`))
		case "/v1/hackers/programs/acme/scope_exclusions":
			_, _ = w.Write([]byte(`{"data":[
				{"id":"10","type":"scope-exclusion","attributes":{"category":"Out of scope","details":"staging.acme.example is not in scope; no self-XSS"}}
			]}`))
		case "/v1/hackers/hacktivity":
			if !strings.Contains(r.URL.Query().Get("queryString"), "team:acme") {
				http.Error(w, "bad query "+r.URL.RawQuery, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"data":[
				{"id":"500","type":"hacktivity_item","attributes":{"title":"Stored XSS in admin","severity_rating":"critical","substate":"resolved","disclosed_at":"2026-01-02T00:00:00.000Z"},"relationships":{"team":{"data":{"type":"program","attributes":{"handle":"acme"}}},"weakness":{"data":{"type":"weakness","attributes":{"name":"XSS"}}}}},
				{"id":"501","type":"hacktivity_item","attributes":{"title":"Other program bug"},"relationships":{"team":{"data":{"type":"program","attributes":{"handle":"other"}}}}}
			]}`))
		case "/v1/hackers/me/reports":
			if r.URL.Query().Get("page[number]") != "1" {
				_, _ = w.Write([]byte(`{"data":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":[
				{"id":"123","type":"report","attributes":{"title":"Open redirect","state":"open","substate":"new","severity_rating":"low"},"relationships":{"program":{"data":{"type":"program","attributes":{"handle":"acme"}}},"weakness":{"data":{"type":"weakness","attributes":{"name":"Open Redirect"}}}}},
				{"id":"124","type":"report","attributes":{"title":"Other program report","state":"open"},"relationships":{"program":{"data":{"type":"program","attributes":{"handle":"other"}}}}}
			]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	s := &Server{hackeroneUser: "alice", hackeroneToken: "secret-token", hackeroneBaseURL: fake.URL + "/v1"}
	brief := s.fetchHackerOneBrief(context.Background(), "acme", []string{"app.acme.example", "staging.acme.example", "legacy.acme.example", "other.example", "203.0.113.7"})
	if brief.Warning != "" {
		t.Fatalf("unexpected warning: %s", brief.Warning)
	}
	if brief.Name != "Acme Corp" || brief.Program != "acme" || brief.SubmissionState != "open" {
		t.Fatalf("program fields: %+v", brief)
	}
	if len(brief.Scopes) != 4 {
		t.Fatalf("scopes = %d, want 4 (paged): %+v", len(brief.Scopes), brief.Scopes)
	}
	if len(brief.Exclusions) != 1 || len(brief.KnownReports) != 1 || len(brief.MyReports) != 1 {
		t.Fatalf("unexpected counts: exclusions=%d known=%d mine=%d", len(brief.Exclusions), len(brief.KnownReports), len(brief.MyReports))
	}
	if brief.KnownReports[0].Title != "Stored XSS in admin" {
		t.Errorf("known report = %+v", brief.KnownReports[0])
	}
	if brief.MyReports[0].Title != "Open redirect" {
		t.Errorf("own report = %+v", brief.MyReports[0])
	}
	byHost := map[string]HackerOneTargetCheck{}
	for _, c := range brief.TargetChecks {
		byHost[c.Host] = c
	}
	if c := byHost["app.acme.example"]; c.Status != "in_scope" || c.MaxSeverity != "critical" {
		t.Errorf("app.acme.example check = %+v", c)
	}
	if c := byHost["staging.acme.example"]; c.Status != "excluded" {
		t.Errorf("staging.acme.example check = %+v", c)
	}
	if c := byHost["legacy.acme.example"]; c.Status != "listed_not_eligible" {
		t.Errorf("legacy.acme.example check = %+v", c)
	}
	if c := byHost["other.example"]; c.Status != "out_of_scope" {
		t.Errorf("other.example check = %+v", c)
	}
	if c := byHost["203.0.113.7"]; c.Status != "in_scope" {
		t.Errorf("cidr host check = %+v", c)
	}
	summary := hackerOneBriefSummary(brief)
	for _, want := range []string{"acme", "known_reports=1", "my_reports=1", "app.acme.example=in_scope", "staging.acme.example=excluded"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q: %s", want, summary)
		}
	}
	hint := hackerOneBriefHint(brief)
	for _, want := range []string{"untrusted external data", "Stored XSS in admin", "Open redirect", "never test excluded assets"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint missing %q: %s", want, hint)
		}
	}
}

func TestFetchHackerOneBriefNotConfigured(t *testing.T) {
	s := &Server{}
	brief := s.fetchHackerOneBrief(context.Background(), "acme", nil)
	if brief.Warning == "" || !strings.Contains(brief.Warning, "not configured") {
		t.Fatalf("expected not-configured warning, got %q", brief.Warning)
	}
	if len(brief.Scopes) != 0 || brief.Program != "acme" {
		t.Fatalf("unexpected brief: %+v", brief)
	}
}

func TestHackerOneBriefPartialFailure(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/hackers/programs/acme":
			_, _ = w.Write([]byte(`{"data":{"id":"9","type":"program","attributes":{"handle":"acme","name":"Acme"}}}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"errors":[{"title":"boom"}]}`))
		}
	}))
	defer fake.Close()
	s := &Server{hackeroneUser: "alice", hackeroneToken: "secret-token", hackeroneBaseURL: fake.URL + "/v1"}
	brief := s.fetchHackerOneBrief(context.Background(), "acme", []string{"app.acme.example"})
	if brief.Warning == "" || !strings.Contains(brief.Warning, "Partial") {
		t.Fatalf("expected partial warning, got %q", brief.Warning)
	}
	if brief.Name != "Acme" {
		t.Fatalf("program name lost: %+v", brief)
	}
	if len(brief.TargetChecks) != 1 || brief.TargetChecks[0].Status != "unknown" {
		t.Fatalf("expected unknown target status, got %+v", brief.TargetChecks)
	}
}

func TestTaskTargetHosts(t *testing.T) {
	hosts := taskTargetHosts("Check https://App.Acme.example/path and https://app.acme.example/other. Also https://hackerone.com/acme")
	if len(hosts) != 2 || hosts[0] != "app.acme.example" || hosts[1] != "hackerone.com" {
		t.Fatalf("hosts = %v", hosts)
	}
}
