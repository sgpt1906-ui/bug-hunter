package server

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Env-driven LLM key pools.
//
// Each key list holds entries in the form provider:model:key, separated by
// commas, spaces or newlines. The provider ends at the first colon and the key
// starts after the last colon, so the model may contain colons (for example
// deepseek/deepseek-v4.1-flash:free) and slashes. The key must not contain a
// colon. Duplicate entries are dropped, order is kept.
//
// Provider definitions are built in for the three default gateways (all
// OpenAI-compatible Chat Completions):
//
//	numes         https://api.numes.ai/api/v1
//	tokenharbour  https://tokenharbor.ai/v1   (tokenharbor is an alias)
//	sandbase      https://api.sandbase.ai/v1
//
// ARTEX_LLM_PROVIDERS is an optional JSON object that overrides those URLs or
// adds new providers without a code change:
//
//	{"my-gateway":{"base_url":"https://gw.example/v1","format":"openai"}}
//
// "format" is an ARTEX provider format (openai, openai-responses, anthropic);
// an empty format means openai. base_url is required for a new provider.
//
// Pools:
//
//	ARTEX_PLANNER_API_KEYS           planner-1..N: the planner/goals agents and
//	                                 the head of the failover chain (active =
//	                                 planner-1). Default reasoning: high.
//	ARTEX_PLANNER_FALLBACK_API_KEYS  planner-fallback-1..N: added to the same
//	                                 failover chain below every planner-N.
//	ARTEX_WORKER_API_KEYS            worker-1..M with pool_exclude=true (stay out
//	                                 of the planner chain) and saved as the
//	                                 default task chain, with worker rotation on.
//	                                 Default reasoning: none ("off").
//
// Reasoning effort can be changed per role with ARTEX_PLANNER_REASONING_EFFORT,
// ARTEX_PLANNER_FALLBACK_REASONING_EFFORT and ARTEX_WORKER_REASONING_EFFORT.
// A value of off or disabled omits the field; any other value is sent as
// reasoning_effort (high, medium, low, none, ...).
const (
	plannerPoolKeysEnv          = "ARTEX_PLANNER_API_KEYS"
	plannerFallbackPoolKeysEnv  = "ARTEX_PLANNER_FALLBACK_API_KEYS"
	workerPoolKeysEnv           = "ARTEX_WORKER_API_KEYS"
	llmProvidersEnv             = "ARTEX_LLM_PROVIDERS"
	plannerReasoningEnv         = "ARTEX_PLANNER_REASONING_EFFORT"
	plannerFallbackReasoningEnv = "ARTEX_PLANNER_FALLBACK_REASONING_EFFORT"
	workerReasoningEnv          = "ARTEX_WORKER_REASONING_EFFORT"
	defaultPlannerReasoning     = "high"
	defaultWorkerReasoning      = "none"
	// settingDefaultTaskLLMProfiles stores the ordered worker-pool profile ids
	// used as the task chain when a task is created without one.
	settingDefaultTaskLLMProfiles = "default_task_llm_profile_ids"
)

// poolProvider is one gateway definition: the ARTEX provider format and its
// API base URL.
type poolProvider struct {
	Format  string
	BaseURL string
}

// poolProviderPresets maps the built-in provider names to their gateways.
var poolProviderPresets = map[string]poolProvider{
	"numes":        {Format: "openai", BaseURL: "https://api.numes.ai/api/v1"},
	"tokenharbour": {Format: "openai", BaseURL: "https://tokenharbor.ai/v1"},
	"tokenharbor":  {Format: "openai", BaseURL: "https://tokenharbor.ai/v1"},
	"sandbase":     {Format: "openai", BaseURL: "https://api.sandbase.ai/v1"},
}

// poolKey is one key list entry: the provider name, the model ID and the API
// key. The provider name resolves the format and base URL.
type poolKey struct {
	Provider string
	Model    string
	Key      string
}

// poolEntry is one parsed key list entry with its resolved config.
type poolEntry struct {
	Provider string
	Model    string
	Key      string
	Cfg      agent.Config
}

// poolReasoningEffort resolves the reasoning effort for a role. off/disabled
// omits the field; anything else is sent as reasoning_effort.
func poolReasoningEffort(envName, def string) string {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(envName)))
	if v == "" {
		v = def
	}
	switch v {
	case "off", "disabled", "omit":
		return ""
	}
	return v
}

// loadPoolProviders merges the built-in presets with ARTEX_LLM_PROVIDERS.
func loadPoolProviders() (map[string]poolProvider, error) {
	out := make(map[string]poolProvider, len(poolProviderPresets))
	for name, p := range poolProviderPresets {
		out[name] = p
	}
	raw := strings.TrimSpace(os.Getenv(llmProvidersEnv))
	if raw == "" {
		return out, nil
	}
	if strings.HasPrefix(raw, "REPLACE_ME") {
		return nil, fmt.Errorf("%s is still the placeholder value", llmProvidersEnv)
	}
	var extra map[string]struct {
		BaseURL string `json:"base_url"`
		Format  string `json:"format"`
	}
	if err := json.Unmarshal([]byte(raw), &extra); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %v", llmProvidersEnv, err)
	}
	for name, p := range extra {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			return nil, fmt.Errorf("%s has an empty provider name", llmProvidersEnv)
		}
		base := strings.TrimSpace(p.BaseURL)
		format := strings.ToLower(strings.TrimSpace(p.Format))
		if prev, ok := out[key]; ok {
			if base == "" {
				base = prev.BaseURL
			}
			if format == "" {
				format = prev.Format
			}
		}
		if base == "" {
			return nil, fmt.Errorf("provider %q needs base_url in %s", key, llmProvidersEnv)
		}
		if format == "" {
			format = "openai"
		}
		out[key] = poolProvider{Format: format, BaseURL: base}
	}
	return out, nil
}

// parsePoolEntries reads one key list. Each entry must be provider:model:key.
// Empty entries and duplicates are dropped, order is kept.
func parsePoolEntries(envName, raw string) ([]poolKey, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	if len(fields) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	out := make([]poolKey, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		first := strings.Index(f, ":")
		last := strings.LastIndex(f, ":")
		if first <= 0 || last <= first {
			return nil, fmt.Errorf("%s: entry must be provider:model:key", envName)
		}
		provider := strings.ToLower(strings.TrimSpace(f[:first]))
		model := strings.TrimSpace(f[first+1 : last])
		key := strings.TrimSpace(f[last+1:])
		if provider == "" || model == "" || key == "" {
			return nil, fmt.Errorf("%s: entry must be provider:model:key", envName)
		}
		if strings.HasPrefix(provider, "REPLACE_ME") || strings.HasPrefix(model, "REPLACE_ME") || strings.HasPrefix(key, "REPLACE_ME") {
			return nil, fmt.Errorf("%s still has the REPLACE_ME placeholder", envName)
		}
		id := provider + ":" + model + ":" + key
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, poolKey{Provider: provider, Model: model, Key: key})
	}
	return out, nil
}

// resolvePoolEntries turns parsed entries into provider configs. Every entry
// must name a known provider and produce a usable config.
func resolvePoolEntries(envName string, entries []poolKey, providers map[string]poolProvider) ([]poolEntry, error) {
	out := make([]poolEntry, 0, len(entries))
	for i, e := range entries {
		p, ok := providers[e.Provider]
		if !ok {
			return nil, fmt.Errorf("%s: entry %d uses unknown provider %q; add it to %s", envName, i+1, e.Provider, llmProvidersEnv)
		}
		cfg := agent.ConfigFrom(p.Format, e.Model, p.BaseURL, e.Key, "")
		if cfg.Format == agent.FormatBedrockGateway && (cfg.BaseURL == "" || cfg.Model == "") {
			return nil, fmt.Errorf("%s: entry %d (%s) has incomplete provider settings", envName, i+1, e.Provider)
		}
		out = append(out, poolEntry{Provider: e.Provider, Model: e.Model, Key: e.Key, Cfg: cfg})
	}
	return out, nil
}

// providerBreakdown prints the provider counts for one pool, e.g. "numes=8, tokenharbour=2".
func providerBreakdown(entries []poolEntry) string {
	counts := map[string]int{}
	order := make([]string, 0, 3)
	for _, e := range entries {
		if counts[e.Provider] == 0 {
			order = append(order, e.Provider)
		}
		counts[e.Provider]++
	}
	parts := make([]string, 0, len(order))
	for _, name := range order {
		parts = append(parts, fmt.Sprintf("%s=%d", name, counts[name]))
	}
	return strings.Join(parts, ", ")
}

// upsertPoolProfile creates or updates one pool profile. It starts from the
// stored row when the name exists, so operator edits to fields the pool does
// not manage (rates, retries, prices, headers) are kept.
func (s *Server) upsertPoolProfile(existing map[string]*db.LLMProfile, name string, cfg agent.Config, key string, priority int, exclude bool, reasoning string) (int64, error) {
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
	p.ReasoningEffort = reasoning
	p.ThinkingType = ""
	return s.m.pg.SaveProfile(&p)
}

// poolProfileIndex reports whether name is a generated pool profile name:
// prefix followed by digits only.
func poolProfileIndex(name, prefix string) (int, bool) {
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(name, prefix)
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// excludeStalePoolProfiles sets pool_exclude on generated profiles of one
// family that are no longer in the env list, so a removed key leaves the
// active pool. Task chains of old tasks keep pointing at them.
func (s *Server) excludeStalePoolProfiles(byName map[string]*db.LLMProfile, prefixes []string, keep map[string]bool) {
	for name, p := range byName {
		if keep[name] {
			continue
		}
		matched := false
		for _, prefix := range prefixes {
			if _, ok := poolProfileIndex(name, prefix); ok {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		stale := *p
		stale.PoolExclude = true
		stale.Priority = 0
		if _, err := s.m.pg.SaveProfile(&stale); err != nil {
			log.Printf("[llm-pool] exclude stale profile %s failed: %v", name, err)
		}
	}
}

// seedLLMPoolsFromEnv applies the planner, planner fallback and worker key
// pools at startup. When no pool variable is set it changes nothing.
func (s *Server) seedLLMPoolsFromEnv() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	rawPlanner := strings.TrimSpace(os.Getenv(plannerPoolKeysEnv))
	rawFallback := strings.TrimSpace(os.Getenv(plannerFallbackPoolKeysEnv))
	if strings.HasPrefix(rawFallback, "REPLACE_ME") {
		rawFallback = ""
	}
	rawWorker := strings.TrimSpace(os.Getenv(workerPoolKeysEnv))
	if rawPlanner == "" && rawFallback == "" && rawWorker == "" {
		return
	}
	providers, err := loadPoolProviders()
	if err != nil {
		log.Printf("[llm-pool] %v — key pools not applied", err)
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
	var planners, fallback, workers []poolEntry
	if rawPlanner != "" {
		keys, err := parsePoolEntries(plannerPoolKeysEnv, rawPlanner)
		if err != nil {
			log.Printf("[llm-pool] %v — planner pool not applied", err)
		} else if planners, err = resolvePoolEntries(plannerPoolKeysEnv, keys, providers); err != nil {
			log.Printf("[llm-pool] %v — planner pool not applied", err)
		}
	}
	if rawFallback != "" {
		keys, err := parsePoolEntries(plannerFallbackPoolKeysEnv, rawFallback)
		if err != nil {
			log.Printf("[llm-pool] %v — planner fallback pool not applied", err)
		} else if fallback, err = resolvePoolEntries(plannerFallbackPoolKeysEnv, keys, providers); err != nil {
			log.Printf("[llm-pool] %v — planner fallback pool not applied", err)
		}
	}
	if rawWorker != "" {
		keys, err := parsePoolEntries(workerPoolKeysEnv, rawWorker)
		if err != nil {
			log.Printf("[llm-pool] %v — worker pool not applied", err)
		} else if workers, err = resolvePoolEntries(workerPoolKeysEnv, keys, providers); err != nil {
			log.Printf("[llm-pool] %v — worker pool not applied", err)
		}
	}
	if len(planners) > 0 || len(fallback) > 0 {
		s.seedPlannerPool(byName, planners, fallback)
	}
	if len(workers) > 0 {
		s.seedWorkerPool(byName, workers)
	}
}

// seedPlannerPool saves planner-1..N and planner-fallback-1..N, makes the first
// planner profile active, turns on failover with bind fallback and binds the
// planner and goals agents to that first profile. The global pool chain then
// holds the planner and fallback profiles only (worker profiles are
// pool_exclude), ordered by priority: all planner-N first, then fallbacks.
func (s *Server) seedPlannerPool(byName map[string]*db.LLMProfile, primary, fallback []poolEntry) {
	reasoning := poolReasoningEffort(plannerReasoningEnv, defaultPlannerReasoning)
	fbReasoning := reasoning
	if v := strings.TrimSpace(os.Getenv(plannerFallbackReasoningEnv)); v != "" {
		fbReasoning = poolReasoningEffort(plannerFallbackReasoningEnv, reasoning)
	}
	type plan struct {
		name      string
		entry     poolEntry
		priority  int
		reasoning string
	}
	plans := make([]plan, 0, len(primary)+len(fallback))
	for i, e := range primary {
		plans = append(plans, plan{name: "planner-" + strconv.Itoa(i+1), entry: e, priority: 1000 - i, reasoning: reasoning})
	}
	for i, e := range fallback {
		plans = append(plans, plan{name: "planner-fallback-" + strconv.Itoa(i+1), entry: e, priority: 500 - i, reasoning: fbReasoning})
	}
	keep := map[string]bool{}
	ids := make([]int64, 0, len(plans))
	for _, pl := range plans {
		id, err := s.upsertPoolProfile(byName, pl.name, pl.entry.Cfg, pl.entry.Key, pl.priority, false, pl.reasoning)
		if err != nil {
			log.Printf("[llm-pool] save %s failed: %v — planner pool not applied", pl.name, err)
			return
		}
		keep[pl.name] = true
		ids = append(ids, id)
	}
	if err := s.m.pg.SetActiveProfile(ids[0]); err != nil {
		log.Printf("[llm-pool] activate %s failed: %v", plans[0].name, err)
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
			log.Printf("[llm-pool] bind agent %s to %s failed: %v", key, plans[0].name, err)
		}
	}
	s.excludeStalePoolProfiles(byName, []string{"planner-", "planner-fallback-"}, keep)
	msg := fmt.Sprintf("[llm-pool] planner pool ready: %d keys (%s; %s is active; failover and bind fallback on)", len(plans), providerBreakdown(append(append([]poolEntry{}, primary...), fallback...)), plans[0].name)
	if len(fallback) > 0 {
		msg += fmt.Sprintf("; %d fallback keys below the planner pool", len(fallback))
	}
	log.Printf("%s", msg)
}

// seedWorkerPool saves worker-1..M with pool_exclude=true and stores their
// profile ids as the default task chain. New tasks without a chain get that
// chain with worker rotation on, so worker intents spread over every key.
func (s *Server) seedWorkerPool(byName map[string]*db.LLMProfile, entries []poolEntry) {
	reasoning := poolReasoningEffort(workerReasoningEnv, defaultWorkerReasoning)
	keep := map[string]bool{}
	ids := make([]int64, 0, len(entries))
	for i, e := range entries {
		name := "worker-" + strconv.Itoa(i+1)
		id, err := s.upsertPoolProfile(byName, name, e.Cfg, e.Key, 500-i, true, reasoning)
		if err != nil {
			log.Printf("[llm-pool] save %s failed: %v — worker pool not applied", name, err)
			return
		}
		keep[name] = true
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
	s.excludeStalePoolProfiles(byName, []string{"worker-"}, keep)
	log.Printf("[llm-pool] worker pool ready: %d keys (%s; worker-1..worker-%d, default task chain with rotation)", len(entries), providerBreakdown(entries), len(entries))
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
	order := make([]int64, 0, 16)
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
