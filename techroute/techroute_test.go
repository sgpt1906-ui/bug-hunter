package techroute

import (
	"strings"
	"testing"
)

func TestDetectAndRouteWordPress(t *testing.T) {
	techs := Detect(Signals{
		Server:  "nginx",
		Headers: map[string]string{"x-powered-by": "PHP/8.2"},
		Cookies: []string{"wordpress_logged_in_abc=1; path=/"},
		Title:   "My WordPress Site",
		Links:   []string{"/wp-content/themes/x/style.css", "/wp-includes/js/jquery/jquery.js"},
		Body:    `<meta name="generator" content="WordPress 6.4">`,
	})
	joined := strings.Join(techs, ",")
	for _, want := range []string{"wordpress", "php", "nginx", "jquery"} {
		if !contains(techs, want) {
			t.Errorf("missing tech %q in %v", want, techs)
		}
	}
	if !strings.Contains(joined, "wordpress") {
		t.Fatalf("unexpected detect result: %v", techs)
	}
	plan := Route(techs)
	if !hasAll(plan.Skills, "api-security") {
		t.Errorf("skills = %v", plan.Skills)
	}
	if !hasAll(plan.Tools, "nuclei", "httpx", "ffuf") {
		t.Errorf("tools = %v", plan.Tools)
	}
	if !hasAll(plan.NucleiTags, "wordpress", "wp-plugin") {
		t.Errorf("tags = %v", plan.NucleiTags)
	}
	if !hasAll(plan.Install, "wpscan") {
		t.Errorf("install = %v", plan.Install)
	}
	if Summary(plan) == "" || !strings.Contains(Summary(plan), "tech=") {
		t.Errorf("summary = %q", Summary(plan))
	}
}

func TestDetectNextJSGraphQLSwagger(t *testing.T) {
	techs := Detect(Signals{
		Headers: map[string]string{"x-powered-by": "Next.js"},
		Body:    `{"__NEXT_DATA__":{}} <div id="__next"></div> swagger-ui graphql`,
		Links:   []string{"/_next/static/chunks/main.js", "/graphql", "/swagger.json"},
	})
	for _, want := range []string{"nextjs", "graphql", "swagger"} {
		if !contains(techs, want) {
			t.Errorf("missing tech %q in %v", want, techs)
		}
	}
	plan := Route(techs)
	if !hasAll(plan.Skills, "api-recon", "api-security") {
		t.Errorf("skills = %v", plan.Skills)
	}
	if !hasAll(plan.Tools, "katana", "httpx", "nuclei") {
		t.Errorf("tools = %v", plan.Tools)
	}
	if !hasAll(plan.NucleiTags, "graphql", "swagger") {
		t.Errorf("tags = %v", plan.NucleiTags)
	}
}

func TestDetectNoMatchAndDedupe(t *testing.T) {
	if got := Detect(Signals{Server: "unknown/1.0", Body: "hello world"}); len(got) != 0 {
		t.Fatalf("expected no techs, got %v", got)
	}
	plan := Route([]string{"WordPress", "wordpress", "php"})
	counts := map[string]int{}
	for _, v := range append(append([]string{}, plan.Skills...), append(plan.Tools, plan.NucleiTags...)...) {
		counts[v]++
	}
	for k, n := range counts {
		if n > 1 {
			t.Errorf("duplicate %q in plan %+v", k, plan)
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func hasAll(list []string, want ...string) bool {
	for _, w := range want {
		if !contains(list, w) {
			return false
		}
	}
	return true
}
