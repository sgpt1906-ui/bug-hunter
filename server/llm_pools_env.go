package server

import (
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Env-driven LLM key pools.
//
// ARTEX_PLANNER_API_KEYS holds 4 API keys. Each key becomes a profile named
// planner-1..planner-4. The profiles are the global failover pool (planner-1 is
// the active profile, then priority order), and the planner and goals agents
// are bound to planner-1 so they use that pool through bind fallback.
//
// ARTEX_WORKER_API_KEYS holds 10 API keys. Each key becomes a profile named
// worker-1..worker-10 with pool_exclude=true, so they stay out of the planner
// pool. Their profile ids are saved as the default task chain: a task created
// without an explicit chain gets these 10 profiles with worker rotation on.
//
// Provider, model and base URL are read from ARTEX_<POOL>_LLM_PROVIDER,
// ARTEX_<POOL>_LLM_MODEL and ARTEX_<POOL>_LLM_BASE_URL (POOL is PLANNER or
// WORKER), and fall back to ARTEX_LLM_PROVIDER, ARTEX_LLM_MODEL and
// ARTEX_LLM_BASE_URL.
const (
	plannerPoolKeysEnv = "ARTEX_PLANNER_API_KEYS"
	workerPoolKeysEnv  = "ARTEX_WORKER_API_KEYS"
	plannerPoolSize    = 4
	workerPoolSize     = 10
	// settingDefaultTaskLLMProfiles stores the ordered worker-pool profile ids
	// used as the task chain when a task is created without one.
	settingDefaultTaskLLMProfiles = "default_task_llm_profile_ids"
)

// poolKeysFromEnv reads a key list. Keys may be separated by commas, spaces or
// newlines. Empty entries and duplicates are dropped, order is kept.
func poolKeysFromEnv(name string) []string {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

// firstEnvValue returns the first non-empty value of the named variables.
func firstEnvValue(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// poolProviderConfig resolves the provider format, model and base URL for one
// pool. ok=false when the provider settings are incomplete (for example
// bedrock-gateway without a base URL or model).
func poolProviderConfig(pool string) (agent.Config, bool) {
	provider := strings.ToLower(firstEnvValue("ARTEX_"+pool+"_LLM_PROVIDER", "ARTEX_LLM_PROVIDER"))
	model := firstEnvValue("ARTEX_"+pool+"_LLM_MODEL", "ARTEX_LLM_MODEL")
	baseURL := firstEnvValue("ARTEX_"+pool+"_LLM_BASE_URL", "ARTEX_LLM_BASE_URL")
	cfg := agent.ConfigFrom(provider, model, baseURL, "key", "")
	if cfg.Format == agent.FormatBedrockGateway && (cfg.BaseURL == "" || cfg.Model == "") {
		return agent.Config{}, false
	}
	return cfg, true
}

// upsertPoolProfile creates or updates one pool profile. It starts from the
// stored row when the name exists, so operator edits to fields the pool does
// not manage (rates, retries, prices, headers) are kept.
func (s *Server) upsertPoolProfile(existing map[string]*db.LLMProfile, name string, cfg agent.Config, key string, priority int, exclude bool) (int64, error) {
	var p db.LLMProfile
	if prev := existing[name]; prev != nil {
		p = *prev
	}
	p.Name = name
	p.Format = string(cfg.Format)
	p.BaseURL = cfg.BaseURL
	p.Model = cfg.Model
	p.APIKey = key
	p.Priority = priority
	p.PoolExclude = exclude
	p.Streaming = true
	return s.m.pg.SaveProfile(&p)
}

// seedLLMPoolsFromEnv applies the planner and worker key pools at startup. When
// neither pool variable is set it changes nothing.
func (s *Server) seedLLMPoolsFromEnv() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	plannerKeys := poolKeysFromEnv(plannerPoolKeysEnv)
	workerKeys := poolKeysFromEnv(workerPoolKeysEnv)
	if len(plannerKeys) == 0 && len(workerKeys) == 0 {
		return
	}
	profs, err := s.m.pg.ListProfiles()
	if err != nil {
		log.Printf("[llm-pool] read profiles failed: %v", err)
		return
	}
	byName := make(map[string]*db.LLMProfile, len(profs))
	for _, p := range profs {
		byName[p.Name] = p
	}
	if len(plannerKeys) > 0 && len(plannerKeys) != plannerPoolSize {
		log.Printf("[llm-pool] %s must hold %d keys; got %d — planner pool not applied", plannerPoolKeysEnv, plannerPoolSize, len(plannerKeys))
		plannerKeys = nil
	}
	if len(workerKeys) > 0 && len(workerKeys) != workerPoolSize {
		log.Printf("[llm-pool] %s must hold %d keys; got %d — worker pool not applied", workerPoolKeysEnv, workerPoolSize, len(workerKeys))
		workerKeys = nil
	}
	if len(plannerKeys) > 0 {
		s.seedPlannerPool(byName, plannerKeys)
	}
	if len(workerKeys) > 0 {
		s.seedWorkerPool(byName, workerKeys)
	}
}

// seedPlannerPool saves planner-1..planner-4, makes planner-1 the active profile,
// turns on failover with bind fallback and binds the planner and goals agents to
// planner-1. The global pool chain then holds the 4 planner profiles only,
// because the worker profiles are pool_exclude.
func (s *Server) seedPlannerPool(byName map[string]*db.LLMProfile, keys []string) {
	cfg, ok := poolProviderConfig("PLANNER")
	if !ok {
		log.Printf("[llm-pool] planner provider settings are incomplete — planner pool not applied")
		return
	}
	ids := make([]int64, 0, len(keys))
	for i, key := range keys {
		name := "planner-" + strconv.Itoa(i+1)
		id, err := s.upsertPoolProfile(byName, name, cfg, key, plannerPoolSize-i, false)
		if err != nil {
			log.Printf("[llm-pool] save %s failed: %v — planner pool not applied", name, err)
			return
		}
		ids = append(ids, id)
	}
	if err := s.m.pg.SetActiveProfile(ids[0]); err != nil {
		log.Printf("[llm-pool] activate planner-1 failed: %v", err)
		return
	}
	if err := s.m.pg.SetBool(settingLLMPoolOn, true); err != nil {
		log.Printf("[llm-pool] enable failover pool failed: %v", err)
	}
	if err := s.m.pg.SetBool(settingLLMPoolBindFallback, true); err != nil {
		log.Printf("[llm-pool] enable bound-profile fallback failed: %v", err)
	}
	for _, key := range []string{"planner", "goals"} {
		if err := s.m.pg.SetAgentLLMProfile(key, &ids[0]); err != nil {
			log.Printf("[llm-pool] bind agent %s to planner-1 failed: %v", key, err)
		}
	}
	log.Printf("[llm-pool] planner pool ready: %d keys (planner-1 is active; failover and bind fallback on)", len(keys))
}

// seedWorkerPool saves worker-1..worker-10 with pool_exclude=true and stores
// their profile ids as the default task chain. New tasks without a chain get
// that chain with worker rotation on.
func (s *Server) seedWorkerPool(byName map[string]*db.LLMProfile, keys []string) {
	cfg, ok := poolProviderConfig("WORKER")
	if !ok {
		log.Printf("[llm-pool] worker provider settings are incomplete — worker pool not applied")
		return
	}
	ids := make([]int64, 0, len(keys))
	for i, key := range keys {
		name := "worker-" + strconv.Itoa(i+1)
		id, err := s.upsertPoolProfile(byName, name, cfg, key, workerPoolSize-i, true)
		if err != nil {
			log.Printf("[llm-pool] save %s failed: %v — worker pool not applied", name, err)
			return
		}
		ids = append(ids, id)
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	if err := s.m.pg.SetSetting(settingDefaultTaskLLMProfiles, strings.Join(parts, ",")); err != nil {
		log.Printf("[llm-pool] save default task chain failed: %v", err)
		return
	}
	log.Printf("[llm-pool] worker pool ready: %d keys (worker-1..worker-%d, default task chain with rotation)", len(keys), len(keys))
}

// defaultTaskLLMProfileIDs returns the worker-pool profile ids for the default
// task chain. Profiles that were deleted or have no key anymore are skipped.
func (m *Manager) defaultTaskLLMProfileIDs() []int64 {
	if m == nil || m.pg == nil {
		return nil
	}
	raw, ok, err := m.pg.GetSetting(settingDefaultTaskLLMProfiles)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	want := map[int64]bool{}
	order := make([]int64, 0, workerPoolSize)
	for _, part := range strings.Split(raw, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil || id <= 0 || want[id] {
			continue
		}
		want[id] = true
		order = append(order, id)
	}
	if len(order) == 0 {
		return nil
	}
	profs, err := m.pg.ListProfiles()
	if err != nil {
		return nil
	}
	usable := map[int64]bool{}
	for _, p := range profs {
		if want[p.ID] && (p.APIKeyHint != "" || p.Format == string(agent.FormatOllama)) {
			usable[p.ID] = true
		}
	}
	out := make([]int64, 0, len(order))
	for _, id := range order {
		if usable[id] {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
