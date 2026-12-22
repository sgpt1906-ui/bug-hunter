// Package techroute maps a target's observed technology fingerprint to the
// ARTEX skills, bundled tools, nuclei template tags and wordlists that fit it.
// It is pure data and string matching: no network, no database.
package techroute

import (
	"sort"
	"strings"
)

// Signals is the read-only input from the initial target fingerprint.
type Signals struct {
	Server      string
	PoweredBy   string
	ContentType string
	Title       string
	Headers     map[string]string
	Cookies     []string
	Body        string
	Links       []string
}

// Plan is the routing result for a detected technology set.
type Plan struct {
	Techs      []string `json:"techs"`
	Skills     []string `json:"skills,omitempty"`
	Tools      []string `json:"tools,omitempty"`
	NucleiTags []string `json:"nuclei_tags,omitempty"`
	Wordlists  []string `json:"wordlists,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	Install    []string `json:"install,omitempty"`
}

type rule struct {
	skills    []string
	tools     []string
	optional  []string // useful, not baked in the images; install_tool can add them
	tags      []string
	wordlists []string
	notes     []string
}

// bakedTools are the commands shipped by the ARTEX images. Optional tools in a
// rule that are not here are reported in Plan.Install.
var bakedTools = map[string]bool{
	"nuclei": true, "httpx": true, "subfinder": true, "katana": true, "ffuf": true,
	"dalfox": true, "sqlmap": true, "bbot": true, "nmap": true, "hydra": true,
	"ncrack": true, "john": true, "hashcat": true, "sshpass": true, "ssh-audit": true,
	"whois": true, "dig": true, "arp-scan": true, "netdiscover": true, "fping": true,
	"python3": true, "curl": true, "jq": true, "git": true,
}

// rules is keyed by the lower-case tech name Detect returns.
var rules = map[string]rule{
	"wordpress": {
		skills:    []string{"api-security"},
		tools:     []string{"nuclei", "httpx", "ffuf", "bbot"},
		optional:  []string{"wpscan"},
		tags:      []string{"wordpress", "wp-plugin", "wp-theme"},
		wordlists: []string{"common.txt", "api.txt"},
		notes:     []string{"Enumerate /wp-json/wp/v2/users, plugin and theme versions, then run the nuclei WordPress tags."},
	},
	"drupal": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"drupal"},
		notes: []string{"Check /CHANGELOG.txt, user/login and Drupalgeddon-style nuclei templates."},
	},
	"joomla": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"joomla"},
		notes: []string{"Check /administrator, configuration.php exposure and component versions."},
	},
	"magento": {
		skills: []string{"api-security"},
		tools:  []string{"nuclei", "httpx", "ffuf"},
		tags:   []string{"magento"},
		notes:  []string{"Check /rest/V1, /admin, downloadable product and GraphQL endpoints."},
	},
	"laravel": {
		skills: []string{"api-security"},
		tools:  []string{"nuclei", "ffuf", "sqlmap", "dalfox", "httpx"},
		tags:   []string{"laravel", "php", "exposure"},
		notes:  []string{"Check /.env, /_ignition/execute-solution (debug mode), XSRF-TOKEN cookies and signed routes."},
	},
	"php": {
		skills: []string{"api-security"},
		tools:  []string{"nuclei", "ffuf", "sqlmap", "dalfox"},
		tags:   []string{"php", "exposure"},
		notes:  []string{"Probe PHP errors, source disclosure, LFI and parameter injection on query and form inputs."},
	},
	"django": {
		skills:    []string{"api-security"},
		tools:     []string{"nuclei", "httpx", "ffuf", "sqlmap"},
		tags:      []string{"django", "python"},
		wordlists: []string{"api.txt"},
		notes:     []string{"Check /admin, DEBUG error pages, csrftoken cookie and DRF endpoints."},
	},
	"flask": {
		skills: []string{"api-security"},
		tools:  []string{"nuclei", "httpx", "ffuf", "sqlmap"},
		tags:   []string{"python", "flask"},
		notes:  []string{"Check the Werkzeug debug console (PIN), /console and /static paths."},
	},
	"rails": {
		skills: []string{"api-security"},
		tools:  []string{"nuclei", "httpx", "ffuf", "sqlmap"},
		tags:   []string{"rails", "ruby"},
		notes:  []string{"Check /rails/info/routes, exception pages and strong-parameter mass assignment."},
	},
	"spring": {
		skills: []string{"api-security"},
		tools:  []string{"nuclei", "httpx", "ffuf"},
		tags:   []string{"spring", "springboot", "tomcat", "java"},
		notes:  []string{"Check /actuator, /env, /heapdump, /jolokia and Spring4Shell-style nuclei templates."},
	},
	"tomcat": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"tomcat", "java"},
		notes: []string{"Check /manager/html, /host-manager and AJP exposure."},
	},
	"iis": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"iis", "microsoft", "aspnet"},
		notes: []string{"Check trace.axd, elmah, web.config, short file names and ViewState."},
	},
	"aspnet": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"aspnet", "microsoft"},
		notes: []string{"Check ASP.NET_SessionId, ViewState MAC, trace.axd and .aspx path handling."},
	},
	"nextjs": {
		skills:    []string{"api-recon", "api-security"},
		tools:     []string{"katana", "httpx", "ffuf", "nuclei"},
		tags:      []string{"nextjs", "react"},
		wordlists: []string{"api.txt"},
		notes:     []string{"Pull /_next/static JS chunks and __NEXT_DATA__ pages, extract API routes and hidden parameters."},
	},
	"react": {
		skills: []string{"api-recon", "api-security"},
		tools:  []string{"katana", "httpx", "ffuf"},
		notes:  []string{"Parse the JS bundle for API base URLs, routes and feature flags."},
	},
	"vue": {
		skills: []string{"api-recon", "api-security"},
		tools:  []string{"katana", "httpx", "ffuf"},
		notes:  []string{"Parse the JS bundle for API routes and Vue devtools hints."},
	},
	"angular": {
		skills: []string{"api-recon", "api-security"},
		tools:  []string{"katana", "httpx", "ffuf"},
		notes:  []string{"Parse main*.js for API paths and test client-side route guards."},
	},
	"jquery": {
		tools: []string{"katana", "httpx"},
		notes: []string{"Look for DOM XSS sinks in inline scripts and older jQuery versions."},
	},
	"graphql": {
		skills: []string{"api-security"},
		tools:  []string{"httpx", "katana"},
		tags:   []string{"graphql"},
		notes:  []string{"Test introspection, field-level authorization, batching and query depth limits."},
	},
	"swagger": {
		skills:    []string{"api-recon", "api-security"},
		tools:     []string{"httpx", "ffuf", "katana"},
		tags:      []string{"swagger", "openapi"},
		wordlists: []string{"api.txt"},
		notes:     []string{"Fetch the OpenAPI/Swagger spec and add every declared path, method and parameter to the task scope and coverage."},
	},
	"nodejs": {
		tools: []string{"nuclei", "ffuf", "dalfox", "sqlmap"},
		tags:  []string{"nodejs", "express"},
		notes: []string{"Check prototype pollution, Express route regex DoS and path traversal in static handlers."},
	},
	"nginx": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"nginx"},
		notes: []string{"Check alias traversal, merge slashes, path normalization and status endpoint exposure."},
	},
	"apache": {
		tools: []string{"nuclei", "httpx", "ffuf"},
		tags:  []string{"apache"},
		notes: []string{"Check /server-status, .htaccess files, path traversal and apache nuclei templates."},
	},
	"cloudflare": {
		notes: []string{"A CDN/WAF sits in front: look for the origin host in scope (DNS history, subdomains, certificates) before testing the direct host."},
	},
	"openapi": {
		skills:    []string{"api-recon", "api-security"},
		tools:     []string{"httpx", "ffuf"},
		tags:      []string{"swagger", "openapi"},
		wordlists: []string{"api.txt"},
		notes:     []string{"Fetch the OpenAPI spec and add every declared path, method and parameter to the task scope and coverage."},
	},
}

var techOrder = []string{
	"wordpress", "drupal", "joomla", "magento", "laravel", "php", "django", "flask",
	"rails", "spring", "tomcat", "iis", "aspnet", "nextjs", "react", "vue", "angular",
	"jquery", "graphql", "swagger", "openapi", "nodejs", "nginx", "apache", "cloudflare",
}

// Detect returns the sorted list of technologies that match the signals.
func Detect(sig Signals) []string {
	low := func(s string) string { return strings.ToLower(s) }
	has := func(s, sub string) bool { return strings.Contains(low(s), sub) }
	hdr := func(name string) string { return low(sig.Headers[strings.ToLower(name)]) }
	server := low(sig.Server)
	cookies := low(strings.Join(sig.Cookies, "; "))
	body := low(sig.Body)
	title := low(sig.Title)
	links := low(strings.Join(sig.Links, " "))
	all := server + "\n" + low(sig.PoweredBy) + "\n" + hdr("x-powered-by") + "\n" + cookies + "\n" + body + "\n" + title + "\n" + links

	found := map[string]bool{}
	add := func(tech string, ok bool) {
		if ok {
			found[tech] = true
		}
	}
	add("nginx", strings.Contains(server, "nginx"))
	add("apache", strings.Contains(server, "apache"))
	add("iis", strings.Contains(server, "microsoft-iis") || has(hdr("x-aspnet-version"), "asp.net") || strings.Contains(hdr("x-powered-by"), "asp.net"))
	add("aspnet", strings.Contains(hdr("x-powered-by"), "asp.net") || strings.Contains(cookies, "asp.net_sessionid") || has(hdr("x-aspnet-version"), "asp.net") || strings.Contains(links, ".aspx"))
	add("tomcat", strings.Contains(server, "tomcat") || strings.Contains(server, "jetty"))
	add("cloudflare", strings.Contains(server, "cloudflare") || strings.Contains(all, "cf-ray"))
	add("php", strings.Contains(hdr("x-powered-by"), "php") || strings.Contains(cookies, "phpsessid"))
	add("laravel", strings.Contains(cookies, "laravel_session") || strings.Contains(cookies, "xsrf-token") || strings.Contains(body, "/vendor/laravel") || has(title, "laravel"))
	add("django", strings.Contains(cookies, "csrftoken") && (strings.Contains(all, "django") || strings.Contains(body, "csrfmiddlewaretoken")) || has(hdr("x-frame-options"), "deny") && strings.Contains(body, "csrfmiddlewaretoken") || strings.Contains(body, "django"))
	add("flask", strings.Contains(server, "werkzeug") || strings.Contains(server, "gunicorn") && strings.Contains(body, "flask") || has(body, "werkzeug debugger"))
	add("rails", strings.Contains(cookies, "_rails_session") || strings.Contains(hdr("x-powered-by"), "phusion passenger") || has(hdr("x-request-id"), "rails") || strings.Contains(body, "csrf-param"))
	add("spring", strings.Contains(hdr("x-application-context"), "application") || strings.Contains(body, "whitelabel error page") || strings.Contains(cookies, "jsessionid") && strings.Contains(body, "spring") || strings.Contains(body, "/actuator"))
	add("nodejs", strings.Contains(hdr("x-powered-by"), "express") || strings.Contains(hdr("x-powered-by"), "node"))
	add("nextjs", strings.Contains(body, "__next_data__") || strings.Contains(links, "/_next/") || strings.Contains(hdr("x-powered-by"), "next.js"))
	add("react", strings.Contains(links, "react") || strings.Contains(body, "data-reactroot") || strings.Contains(body, "reactdom") || has(hdr("x-powered-by"), "react"))
	add("vue", strings.Contains(links, "vue") || strings.Contains(body, "data-v-") || strings.Contains(body, "__vue__") || has(hdr("x-powered-by"), "vue"))
	add("angular", strings.Contains(links, "angular") || strings.Contains(body, "ng-app") || strings.Contains(body, "ng-version"))
	add("jquery", strings.Contains(links, "jquery") || strings.Contains(body, "jquery"))
	add("graphql", strings.Contains(links, "/graphql") || strings.Contains(body, "graphql") || has(title, "graphql"))
	add("swagger", strings.Contains(links, "swagger") || strings.Contains(body, "swagger-ui") || strings.Contains(body, "/swagger.json"))
	add("openapi", strings.Contains(links, "openapi") || strings.Contains(body, "openapi") || strings.Contains(links, "api-docs"))
	add("wordpress", strings.Contains(links, "wp-content/") || strings.Contains(links, "wp-includes/") || strings.Contains(body, "wp-json") || strings.Contains(cookies, "wordpress_") || has(title, "wordpress"))
	add("drupal", strings.Contains(body, "drupal.settings") || strings.Contains(links, "/sites/default/files/") || strings.Contains(hdr("x-generator"), "drupal") || has(body, "drupal"))
	add("joomla", strings.Contains(links, "/media/jui/") || strings.Contains(body, "joomla") || strings.Contains(links, "/components/com_"))
	add("magento", strings.Contains(cookies, "mage-cache") || strings.Contains(body, "magento") || strings.Contains(links, "/static/version") || strings.Contains(links, "skin/frontend"))

	out := make([]string, 0, len(found))
	for _, name := range techOrder {
		if found[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Route returns the deduplicated tool/skill plan for a set of techs.
func Route(techs []string) Plan {
	plan := Plan{}
	seenTech := map[string]bool{}
	seenSkill, seenTool, seenTag, seenWord, seenNote, seenInstall := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	add := func(dst *[]string, seen map[string]bool, v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		*dst = append(*dst, v)
	}
	for _, raw := range techs {
		tech := strings.ToLower(strings.TrimSpace(raw))
		if tech == "" || seenTech[tech] {
			continue
		}
		seenTech[tech] = true
		plan.Techs = append(plan.Techs, tech)
		r, ok := rules[tech]
		if !ok {
			continue
		}
		for _, s := range r.skills {
			add(&plan.Skills, seenSkill, s)
		}
		for _, t := range r.tools {
			add(&plan.Tools, seenTool, t)
		}
		for _, t := range r.optional {
			if !bakedTools[t] {
				add(&plan.Install, seenInstall, t)
			} else {
				add(&plan.Tools, seenTool, t)
			}
		}
		for _, t := range r.tags {
			add(&plan.NucleiTags, seenTag, t)
		}
		for _, w := range r.wordlists {
			add(&plan.Wordlists, seenWord, w)
		}
		for _, n := range r.notes {
			add(&plan.Notes, seenNote, n)
		}
	}
	return plan
}

// Summary is a one-line form for fact summaries and logs.
func Summary(p Plan) string {
	if len(p.Techs) == 0 {
		return ""
	}
	parts := []string{"tech=" + strings.Join(p.Techs, ",")}
	if len(p.Skills) > 0 {
		parts = append(parts, "skills="+strings.Join(p.Skills, ","))
	}
	if len(p.Tools) > 0 {
		parts = append(parts, "tools="+strings.Join(p.Tools, ","))
	}
	if len(p.NucleiTags) > 0 {
		parts = append(parts, "nuclei_tags="+strings.Join(p.NucleiTags, ","))
	}
	return strings.Join(parts, "; ")
}
