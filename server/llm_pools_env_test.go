package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestParsePoolEntriesFormat(t *testing.T) {
	raw := `
	numes:deepseek/deepseek-v4.1-flash:free:key-1
	tokenharbour:deepseek-v4.1-flash:free:thk_live_key, sandbase:deepseek/deepseek-v4.1-flash:free:sb-1
	numes:deepseek/deepseek-v4.1-flash:free:key-1
	`
	got, err := parsePoolEntries("TEST_POOL", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("entries=%d, want 3 (duplicate dropped): %+v", len(got), got)
	}
	if got[0].Provider != "numes" || got[0].Model != "deepseek/deepseek-v4.1-flash:free" || got[0].Key != "key-1" {
		t.Fatalf("entry 0 = %+v", got[0])
	}
	if got[1].Provider != "tokenharbour" || got[1].Model != "deepseek-v4.1-flash:free" || got[1].Key != "thk_live_key" {
		t.Fatalf("entry 1 = %+v", got[1])
	}
	if got[2].Provider != "sandbase" || got[2].Model != "deepseek/deepseek-v4.1-flash:free" || got[2].Key != "sb-1" {
		t.Fatalf("entry 2 = %+v", got[2])
	}
}

func TestParsePoolEntriesRejectsBadInput(t *testing.T) {
	for _, raw := range []string{
		"just-a-key",
		"numes:openai/gpt-6-air",
		"numes::key",
		"numes:model:",
		"numes:model:REPLACE_ME",
	} {
		if got, err := parsePoolEntries("TEST_POOL", raw); err == nil {
			t.Fatalf("parsePoolEntries(%q)=%+v, want error", raw, got)
		}
	}
}

func TestLoadPoolProvidersPresetsAndJSON(t *testing.T) {
	t.Setenv(llmProvidersEnv, "")
	providers, err := loadPoolProviders()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"numes", "tokenharbour", "tokenharbor", "sandbase"} {
		if p, ok := providers[name]; !ok || p.Format != "openai" || !strings.HasPrefix(p.BaseURL, "https://") {
			t.Fatalf("preset %s = %+v ok=%v", name, p, ok)
		}
	}
	t.Setenv(llmProvidersEnv, `{"gw":{"base_url":"https://gw.example/v1"},"sandbase":{"base_url":"https://sb.example/v1"}}`)
	providers, err = loadPoolProviders()
	if err != nil {
		t.Fatal(err)
	}
	if p := providers["gw"]; p.BaseURL != "https://gw.example/v1" || p.Format != "openai" {
		t.Fatalf("new provider = %+v", p)
	}
	if p := providers["sandbase"]; p.BaseURL != "https://sb.example/v1" {
		t.Fatalf("sandbase override = %+v", p)
	}
	if p := providers["numes"]; p.BaseURL != "https://api.numes.ai/api/v1" {
		t.Fatalf("numes preset changed = %+v", p)
	}
	t.Setenv(llmProvidersEnv, `{not json`)
	if _, err := loadPoolProviders(); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	t.Setenv(llmProvidersEnv, `{"gw":{}}`)
	if _, err := loadPoolProviders(); err == nil {
		t.Fatal("provider without base_url accepted")
	}
}

func TestResolvePoolEntriesRejectsUnknownProvider(t *testing.T) {
	providers := map[string]poolProvider{"numes": {Format: "openai", BaseURL: "https://api.numes.ai/api/v1"}}
	entries := []poolKey{{Provider: "numes", Model: "m", Key: "k"}, {Provider: "other", Model: "m", Key: "k"}}
	if _, err := resolvePoolEntries("TEST_POOL", entries, providers); err == nil {
		t.Fatal("unknown provider accepted")
	}
	ok, err := resolvePoolEntries("TEST_POOL", entries[:1], providers)
	if err != nil || len(ok) != 1 || ok[0].Cfg.BaseURL != "https://api.numes.ai/api/v1" || ok[0].Cfg.APIKey != "k" || ok[0].Cfg.Model != "m" {
		t.Fatalf("resolve ok=%+v err=%v", ok, err)
	}
}

func TestPoolReasoningEffort(t *testing.T) {
	t.Setenv("TEST_PLANNER_EFFORT", "")
	if got := poolReasoningEffort("TEST_PLANNER_EFFORT", defaultPlannerReasoning); got != "high" {
		t.Fatalf("default planner effort=%q, want high", got)
	}
	t.Setenv("TEST_WORKER_EFFORT", "")
	if got := poolReasoningEffort("TEST_WORKER_EFFORT", defaultWorkerReasoning); got != "none" {
		t.Fatalf("default worker effort=%q, want none", got)
	}
	t.Setenv("TEST_WORKER_EFFORT", "off")
	if got := poolReasoningEffort("TEST_WORKER_EFFORT", defaultWorkerReasoning); got != "" {
		t.Fatalf("off effort=%q, want empty", got)
	}
	t.Setenv("TEST_WORKER_EFFORT", "Low")
	if got := poolReasoningEffort("TEST_WORKER_EFFORT", defaultWorkerReasoning); got != "low" {
		t.Fatalf("low effort=%q, want low", got)
	}
}

// Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestSeedLLMPoolsFromEnvConfiguresProfiles(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	profs, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	prev := map[string]*db.LLMProfile{}
	for _, p := range profs {
		for _, prefix := range []string{"planner-", "planner-fallback-", "worker-"} {
			if _, ok := poolProfileIndex(p.Name, prefix); ok {
				prev[p.Name] = p
			}
		}
	}
	prevSettings := map[string]string{}
	for _, key := range []string{settingDefaultTaskLLMProfiles, settingLLMPoolOn, settingLLMPoolBindFallback} {
		v, ok, _ := m.pg.GetSetting(key)
		if ok {
			prevSettings[key] = v
		}
	}
	var prevActive int64
	if ap, _ := m.pg.ActiveProfile(); ap != nil {
		prevActive = ap.ID
	}
	prevAgent := map[string]*int64{}
	for _, key := range []string{"planner", "goals"} {
		if a, _ := m.pg.GetAgentByKey(key); a != nil {
			prevAgent[key] = a.LLMProfileID
		}
	}
	t.Cleanup(func() {
		if list, err := m.pg.ListProfiles(); err == nil {
			for _, p := range list {
				matched := false
				for _, prefix := range []string{"planner-", "planner-fallback-", "worker-"} {
					if _, ok := poolProfileIndex(p.Name, prefix); ok {
						matched = true
					}
				}
				if matched {
					if _, keep := prev[p.Name]; !keep {
						_, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, p.ID)
					}
				}
			}
		}
		for _, p := range prev {
			cp := *p
			_, _ = m.pg.SaveProfile(&cp)
		}
		for key, v := range prevSettings {
			_ = m.pg.SetSetting(key, v)
		}
		for _, key := range []string{settingDefaultTaskLLMProfiles, settingLLMPoolOn, settingLLMPoolBindFallback} {
			if _, ok := prevSettings[key]; !ok {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		}
		if prevActive > 0 {
			_ = m.pg.SetActiveProfile(prevActive)
		}
		for key, id := range prevAgent {
			_ = m.pg.SetAgentLLMProfile(key, id)
		}
	})

	t.Setenv(llmProvidersEnv, "")
	t.Setenv(plannerPoolKeysEnv, "sandbase:anthropic/claude-sonnet-5.6:pk-1,sandbase:anthropic/claude-sonnet-5.6:pk-2,tokenharbour:claude-sonnet-5.6:pk-3,tokenharbour:claude-sonnet-5.6:pk-4")
	t.Setenv(plannerFallbackPoolKeysEnv, "numes:openai/gpt-6-air:fb-1,numes:openai/gpt-6-air:fb-2")
	t.Setenv(workerPoolKeysEnv, "numes:openai/gpt-6-air:wk-1,tokenharbour:claude-sonnet-5.6:wk-2")
	t.Setenv(plannerReasoningEnv, "")
	t.Setenv(plannerFallbackReasoningEnv, "")
	t.Setenv(workerReasoningEnv, "")

	s.seedLLMPoolsFromEnv()

	load := func(name string) *db.LLMProfile {
		t.Helper()
		list, err := m.pg.ListProfiles()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list {
			if p.Name == name {
				return p
			}
		}
		t.Fatalf("profile %s not found", name)
		return nil
	}
	for i, key := range []string{"pk-1", "pk-2", "pk-3", "pk-4"} {
		p := load("planner-" + string(rune('1'+i)))
		wantBase := "https://api.sandbase.ai/v1"
		if i >= 2 {
			wantBase = "https://tokenharbor.ai/v1"
		}
		wantModel := "anthropic/claude-sonnet-5.6"
		if i >= 2 {
			wantModel = "claude-sonnet-5.6"
		}
		if p.BaseURL != wantBase || p.Model != wantModel {
			t.Fatalf("planner-%d route = %s %s", i+1, p.BaseURL, p.Model)
		}
		if p.ReasoningEffort != "high" || p.PoolExclude {
			t.Fatalf("planner-%d reasoning=%q exclude=%v", i+1, p.ReasoningEffort, p.PoolExclude)
		}
		full, err := m.pg.ProfileByID(p.ID)
		if err != nil || full.APIKey != key {
			t.Fatalf("planner-%d key not stored: %v", i+1, err)
		}
	}
	for i, key := range []string{"fb-1", "fb-2"} {
		p := load("planner-fallback-" + string(rune('1'+i)))
		if p.BaseURL != "https://api.numes.ai/api/v1" || p.Model != "openai/gpt-6-air" || p.PoolExclude {
			t.Fatalf("planner-fallback-%d = %+v", i+1, p)
		}
		if p.ReasoningEffort != "high" {
			t.Fatalf("planner-fallback-%d reasoning=%q", i+1, p.ReasoningEffort)
		}
		full, err := m.pg.ProfileByID(p.ID)
		if err != nil || full.APIKey != key {
			t.Fatalf("planner-fallback-%d key not stored: %v", i+1, err)
		}
	}
	if load("planner-4").Priority <= load("planner-fallback-1").Priority {
		t.Fatalf("fallback priority %d must be below planner priority %d", load("planner-fallback-1").Priority, load("planner-4").Priority)
	}
	if ap, _ := m.pg.ActiveProfile(); ap == nil || ap.Name != "planner-1" {
		t.Fatalf("active profile = %+v, want planner-1", ap)
	}
	if a, _ := m.pg.GetAgentByKey("planner"); a == nil || a.LLMProfileID == nil || *a.LLMProfileID != load("planner-1").ID {
		t.Fatalf("planner agent not bound to planner-1: %+v", a)
	}
	if !m.pg.GetBool(settingLLMPoolOn, false) {
		t.Fatal("failover pool not enabled")
	}
	if !m.pg.GetBool(settingLLMPoolBindFallback, false) {
		t.Fatal("bind fallback not enabled")
	}
	for i, tc := range []struct{ key, base, model string }{
		{"wk-1", "https://api.numes.ai/api/v1", "openai/gpt-6-air"},
		{"wk-2", "https://tokenharbor.ai/v1", "claude-sonnet-5.6"},
	} {
		p := load("worker-" + string(rune('1'+i)))
		if !p.PoolExclude || p.BaseURL != tc.base || p.Model != tc.model {
			t.Fatalf("worker-%d = %+v", i+1, p)
		}
		if p.ReasoningEffort != "none" {
			t.Fatalf("worker-%d reasoning=%q, want none", i+1, p.ReasoningEffort)
		}
		full, err := m.pg.ProfileByID(p.ID)
		if err != nil || full.APIKey != tc.key {
			t.Fatalf("worker-%d key not stored: %v", i+1, err)
		}
	}
	chain := m.defaultTaskLLMProfileIDs()
	if len(chain) != 2 || chain[0] != load("worker-1").ID || chain[1] != load("worker-2").ID {
		t.Fatalf("default task chain = %v", chain)
	}
}
