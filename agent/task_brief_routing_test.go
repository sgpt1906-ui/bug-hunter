package agent

import (
	"strings"
	"testing"
)

func TestRenderWorkerTaskBriefHackerOneAndTechRoute(t *testing.T) {
	brief := TaskBrief{
		HackerOne: map[string]any{
			"program": "acme",
			"scopes":  []any{map[string]any{"asset_identifier": "*.acme.example"}},
		},
		TechRoute: map[string]any{
			"techs":  []any{"wordpress"},
			"skills": []any{"api-security"},
		},
	}
	rendered := renderWorkerTaskBrief(brief, newDataEnvelope())
	for _, want := range []string{
		"hackerone_brief", "acme", "tech_route", "wordpress",
		"[hackerone_rules]", "untrusted external data", "never test excluded assets", "skip topics that duplicate",
		"[tech_routing]",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered brief missing %q:\n%s", want, rendered)
		}
	}
	plain := renderWorkerTaskBrief(TaskBrief{}, newDataEnvelope())
	if strings.Contains(plain, "[hackerone_rules]") || strings.Contains(plain, "[tech_routing]") {
		t.Errorf("rules rendered without data:\n%s", plain)
	}
}
