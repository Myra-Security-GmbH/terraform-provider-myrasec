package myrasec

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	wafRuleSubdomain = "www.example.com"

	// The API takes the subdomain of a route with or without the trailing dot. The tests name
	// the routes of a write without it and take a request in either notation for the same,
	// see wafRuleClient.
	wafRuleCreate = "POST /domain/1/www.example.com/waf-rules"
	wafRuleList   = "GET /domain/1/waf-rules"
	wafRuleWrite  = "PUT /domain/1/www.example.com/waf-rules/7"
	wafRuleDelete = "DELETE /domain/waf-rules/7"
)

// wafRuleRoute matches the route of a write to the rules of a subdomain, with or without the
// trailing dot of the subdomain.
var wafRuleRoute = regexp.MustCompile(`^((?:POST|PUT) /domain/\d+/[^/]+?)\.?(/waf-rules(?:/\d+)?)$`)

// wafRuleClient is lifecycleClient with each answer to a write registered for both notations
// of the subdomain in its route.
func wafRuleClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	for route, answer := range maps.Clone(answers) {
		answers[wafRuleRoute.ReplaceAllString(route, "$1.$2")] = answer
	}
	return lifecycleClient(t, answers)
}

// wafRuleRoutes returns the routes of the recorded requests, the routes of a write without
// the trailing dot of the subdomain.
func wafRuleRoutes(api *lifecycleAPI) []string {
	routes := api.routes()
	for i, route := range routes {
		routes[i] = wafRuleRoute.ReplaceAllString(route, "$1$2")
	}
	return routes
}

// wafRuleSent returns the last recorded request to the route of a write in either notation
// of the subdomain.
func wafRuleSent(t *testing.T, api *lifecycleAPI, route string) lifecycleRequest {
	t.Helper()
	for _, sent := range slices.Backward(api.routes()) {
		if wafRuleRoute.ReplaceAllString(sent, "$1$2") == route {
			return api.last(sent)
		}
	}
	t.Fatalf("no request to %s, got %v", route, api.routes())
	return lifecycleRequest{}
}

// wafRuleJSON is the rule 7 of the subdomain the way the API answers it, in the list of the
// rules and after a write: with the names and phases of its actions and with the ID, the
// alias and the category of each condition. A key or a value that is not set is missing.
// The API writes the offset of a date without the colon.
func wafRuleJSON(overrides map[string]any) map[string]any {
	rule := map[string]any{
		"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "domain", "template": false,
		"subDomainName": wafRuleSubdomain + ".", "vhostId": 42,
		"name": "block admin", "description": "keeps the admin area closed", "logIdentifier": "admin",
		"direction": "in", "sort": 3, "sync": true, "processNext": false, "enabled": true,
		"expireDate": "2027-01-01T12:00:00+0100",
		"created":    "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
		"conditions": []any{
			map[string]any{"id": 71, "name": "url", "matchingType": "PREFIX", "value": "/admin", "alias": "Url", "category": "URL", "availablePhases": 1},
			map[string]any{"id": 72, "name": "custom_header", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder", "alias": "Custom header", "category": "HEADER", "availablePhases": 3},
		},
		"actions": []any{
			map[string]any{"name": "Add header", "type": "add_header", "availablePhases": 3, "customKey": "X-Checked", "value": "yes"},
			map[string]any{"name": "Block", "type": "block", "availablePhases": 1},
		},
	}
	maps.Copy(rule, overrides)
	return rule
}

// wafRuleState is the state of the rule 7 after a read of wafRuleJSON: the dates in RFC3339
// and the ID of the domain. Without actions it holds the two of wafRuleJSON. The conditions
// of the state are not asserted.
func wafRuleState(overrides map[string]string, actions ...map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "rule_id": "7", "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "rule_type": "domain",
		"subdomain_name": wafRuleSubdomain + ".", "domain_id": "1",
		"name": "block admin", "description": "keeps the admin area closed", "log_identifier": "admin",
		"direction": "in", "sort": "3", "sync": "true", "process_next": "false", "enabled": "true",
		"expire_date": "2027-01-01T12:00:00+01:00",
		"created":     "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
		"conditions.#":               "2",
		"conditions.0.name":          "url",
		"conditions.0.matching_type": "PREFIX",
		"conditions.0.value":         "/admin",
		"conditions.1.name":          "custom_header",
		"conditions.1.matching_type": "EXACT",
		"conditions.1.key":           "X-Token",
		"conditions.1.value":         "placeholder",
	}
	maps.Copy(attributes, overrides)

	if actions == nil {
		actions = []map[string]string{
			{"available_phases": "3", "name": "Add header", "type": "add_header", "custom_key": "X-Checked", "value": "yes"},
			{"available_phases": "1", "name": "Block", "type": "block", "custom_key": "", "value": ""},
		}
	}
	attributes["actions.#"] = strconv.Itoa(len(actions))
	for i, action := range actions {
		for name, value := range action {
			attributes[fmt.Sprintf("actions.%d.%s", i, name)] = value
		}
	}

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// wafRuleAttributes returns the attributes of a state the tests compare. The conditions of
// the state are not asserted.
func wafRuleAttributes(state *terraform.InstanceState) map[string]string {
	attributes := maps.Clone(state.Attributes)
	maps.DeleteFunc(attributes, func(name, _ string) bool { return strings.HasPrefix(name, "conditions.") })
	return attributes
}

func wafRuleConfig(overrides map[string]any) map[string]any {
	config := map[string]any{
		"subdomain_name": wafRuleSubdomain, "name": "block admin", "description": "keeps the admin area closed",
		"log_identifier": "admin", "direction": "in", "sort": 3, "sync": true, "expire_date": "2027-01-01T12:00:00+01:00",
		"conditions": []any{
			map[string]any{"name": "url", "matching_type": "PREFIX", "value": "/admin"},
			map[string]any{"name": "custom_header", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder"},
		},
		"actions": []any{
			map[string]any{"type": "add_header", "custom_key": "X-Checked", "value": "yes"},
			map[string]any{"type": "block"},
		},
	}
	maps.Copy(config, overrides)
	return config
}

// wafRuleDomainLookup adds the answers to the lookup of the domain 1 of the subdomain.
func wafRuleDomainLookup(answers map[string]lifecycleAnswer) map[string]lifecycleAnswer {
	vhost := map[string]any{"id": 42, "label": wafRuleSubdomain, "value": wafRuleSubdomain + ".", "domainName": "example.com"}
	answers["GET /subdomains"] = lifecycleData(vhost)
	answers["GET /domains"] = lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"})
	answers["GET /domain/1/subdomains"] = lifecycleData(vhost)
	return answers
}

// wafRuleBody renders what the API reads from the body of a write: the named values of the
// rule, of each action the type, the key and the value and of each condition the name, the
// matching type, the key and the value. It builds the actions and the conditions of the
// rule anew from them in the order of the body. The expire date is compared as an instant.
func wafRuleBody(t *testing.T, body map[string]any, names ...string) string {
	t.Helper()
	read := map[string]any{}
	for _, name := range append([]string{"name", "description", "logIdentifier", "sort", "sync", "processNext", "enabled"}, names...) {
		read[name] = body[name]
	}
	if date, ok := body["expireDate"].(string); ok {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700"} {
			if instant, err := time.Parse(layout, date); err == nil {
				read["expireDate"] = instant.UTC().Format(time.RFC3339)
			}
		}
		if read["expireDate"] == nil {
			t.Errorf("expire date %q of the body is not readable", date)
		}
	}

	for block, fields := range map[string][]string{"actions": {"type", "customKey", "value"}, "conditions": {"name", "matchingType", "key", "value"}} {
		entries, ok := body[block].([]any)
		if !ok {
			t.Errorf("body holds no list of %s: %v", block, body[block])
		}
		rendered := []string{}
		for _, entry := range entries {
			values := make([]string, len(fields))
			for i, field := range fields {
				// An empty key or value is the same as none.
				if value := entry.(map[string]any)[field]; value != nil {
					values[i] = fmt.Sprint(value)
				}
			}
			rendered = append(rendered, strings.Join(values, "|"))
		}
		read[block] = rendered
	}

	return lifecycleText(t, read)
}

// TestWAFRuleCreate pins the create: the rule is sent to the route of the subdomain with its
// conditions and actions and the state takes the rule from the list of the rules. The
// conditions of the state are not asserted.
func TestWAFRuleCreate(t *testing.T) {
	t.Parallel()

	other := wafRuleJSON(map[string]any{"id": 6, "name": "other", "sort": 2})

	for _, tc := range []struct {
		name   string
		config map[string]any
		// body is what the API reads from the body of the create
		body map[string]any
		// answer is the rule the API answers and lists, state the state of it
		answer map[string]any
		state  *terraform.InstanceState
	}{
		{
			name:   "sends every configured attribute",
			config: wafRuleConfig(nil),
			body: map[string]any{
				"name": "block admin", "description": "keeps the admin area closed", "logIdentifier": "admin", "direction": "in",
				"sort": 3, "sync": true, "processNext": false, "enabled": true, "expireDate": "2027-01-01T12:00:00+0100",
				"conditions": []any{
					map[string]any{"name": "url", "matchingType": "PREFIX", "value": "/admin"},
					map[string]any{"name": "custom_header", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder"},
				},
				"actions": []any{
					map[string]any{"type": "add_header", "customKey": "X-Checked", "value": "yes"},
					map[string]any{"type": "block"},
				},
			},
			answer: wafRuleJSON(nil),
			state:  wafRuleState(nil),
		},
		{
			name:   "sends the defaults for the attributes the configuration leaves out",
			config: map[string]any{"subdomain_name": wafRuleSubdomain, "name": "log all", "direction": "in", "actions": []any{map[string]any{"type": "log"}}},
			body: map[string]any{
				"name": "log all", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"conditions": []any{}, "actions": []any{map[string]any{"type": "log"}},
			},
			answer: map[string]any{
				"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "domain", "template": false,
				"subDomainName": wafRuleSubdomain + ".", "vhostId": 42,
				"name": "log all", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
				"conditions": []any{}, "actions": []any{map[string]any{"name": "Log", "type": "log", "availablePhases": 1}},
			},
			state: wafRuleState(map[string]string{
				"name": "log all", "description": "", "log_identifier": "", "sort": "1", "sync": "false", "expire_date": "",
			}, map[string]string{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""}),
		},
		{
			// A rule for responses has the direction "out". The API takes only conditions and
			// actions for it that are available after the origin.
			name: "creates a rule for responses",
			config: wafRuleConfig(map[string]any{
				"name": "mark pages", "description": "marks the pages of the shop", "log_identifier": "pages", "direction": "out",
				"conditions": []any{
					map[string]any{"name": "content_type", "matching_type": "PREFIX", "value": "text/html"},
					map[string]any{"name": "custom_header", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder"},
				},
				"actions": []any{
					map[string]any{"type": "add_header", "custom_key": "X-Checked", "value": "yes"},
					map[string]any{"type": "remove_header", "value": "Server"},
				},
			}),
			body: map[string]any{
				"name": "mark pages", "description": "marks the pages of the shop", "logIdentifier": "pages", "direction": "out",
				"sort": 3, "sync": true, "processNext": false, "enabled": true, "expireDate": "2027-01-01T12:00:00+0100",
				"conditions": []any{
					map[string]any{"name": "content_type", "matchingType": "PREFIX", "value": "text/html"},
					map[string]any{"name": "custom_header", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder"},
				},
				"actions": []any{
					map[string]any{"type": "add_header", "customKey": "X-Checked", "value": "yes"},
					map[string]any{"type": "remove_header", "value": "Server"},
				},
			},
			answer: wafRuleJSON(map[string]any{
				"name": "mark pages", "description": "marks the pages of the shop", "logIdentifier": "pages", "direction": "out",
				"conditions": []any{
					map[string]any{"id": 71, "name": "content_type", "matchingType": "PREFIX", "value": "text/html", "alias": "Content-Type", "category": "HEADER", "availablePhases": 2},
					map[string]any{"id": 72, "name": "custom_header", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder", "alias": "Custom header", "category": "HEADER", "availablePhases": 3},
				},
				"actions": []any{
					map[string]any{"name": "Add header", "type": "add_header", "availablePhases": 3, "customKey": "X-Checked", "value": "yes"},
					map[string]any{"name": "Remove header", "type": "remove_header", "availablePhases": 3, "value": "Server"},
				},
			}),
			state: wafRuleState(map[string]string{
				"name": "mark pages", "description": "marks the pages of the shop", "log_identifier": "pages", "direction": "out",
			},
				map[string]string{"available_phases": "3", "name": "Add header", "type": "add_header", "custom_key": "X-Checked", "value": "yes"},
				map[string]string{"available_phases": "3", "name": "Remove header", "type": "remove_header", "custom_key": "", "value": "Server"},
			),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, wafRuleDomainLookup(map[string]lifecycleAnswer{
				wafRuleCreate: lifecycleData(tc.answer),
				wafRuleList:   lifecycleData(other, tc.answer),
			}))

			state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, nil, tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			body := wafRuleSent(t, api, wafRuleCreate).body
			if got, want := wafRuleBody(t, body, "direction"), wafRuleBody(t, tc.body, "direction"); got != want {
				t.Errorf("create body = %s, want %s", got, want)
			}
			// The API takes a rule with a subdomain that is no template for the rule of a domain.
			if name, _ := body["subDomainName"].(string); name == "" || body["template"] == true {
				t.Errorf("create body = %v, want the rule of a domain", body)
			}
			if want := wafRuleAttributes(tc.state); state == nil || !maps.Equal(wafRuleAttributes(state), want) {
				t.Fatalf("state = %v, want %v", state, want)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", replanned)
			}
		})
	}

	// A general domain name stands for all subdomains of the domain whose ID it holds, so no
	// domain has to be looked up.
	t.Run("creates the rule of a general domain name", func(t *testing.T) {
		t.Parallel()
		const create = "POST /domain/1/ALL-1/waf-rules"
		answer := wafRuleJSON(map[string]any{"subDomainName": "ALL-1."})
		api, client := wafRuleClient(t, map[string]lifecycleAnswer{create: lifecycleData(answer), wafRuleList: lifecycleData(answer)})

		state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}))
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := wafRuleRoutes(api), []string{create, wafRuleList}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
		if want := wafRuleAttributes(wafRuleState(map[string]string{"subdomain_name": "ALL-1."})); state == nil || !maps.Equal(wafRuleAttributes(state), want) {
			t.Errorf("state = %v, want %v", state, want)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value should not be blank."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := wafRuleClient(t, wafRuleDomainLookup(map[string]lifecycleAnswer{wafRuleCreate: lifecycleRefusal(tc.status, tc.message)}))

			state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(nil))
			lifecycleWantError(t, diags, "Error creating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
		})
	}

	t.Run("the lookup of the domain is refused", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

		state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(nil))
		lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
	})

	// The rule exists once the create is answered, so the state keeps its ID when the list
	// of the rules cannot be read.
	t.Run("the new rule is not readable", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{
			"POST /domain/1/ALL-1/waf-rules": lifecycleData(wafRuleJSON(map[string]any{"subDomainName": "ALL-1."})),
			wafRuleList:                      lifecycleRefusal(http.StatusInternalServerError, "server error"),
		})

		state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}))
		lifecycleWantError(t, diags, "Error loading WAF rules", "server error")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
	})
}

// TestWAFRuleUpdate pins the update: it goes to the route of the rule with the ID and the
// modified date of the state, which the API takes for the version the update is based on.
// The state takes the rule of the answer.
func TestWAFRuleUpdate(t *testing.T) {
	t.Parallel()

	// stored are the answers of an API that holds the rule 7. Like the API it refuses an
	// update that is not based on its version of the rule. It answers one it accepts with
	// the passed rule.
	stored := func(modified string, answer map[string]any) map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{
			wafRuleWrite: func(w http.ResponseWriter, r lifecycleRequest) {
				if r.body["modified"] != modified {
					accessError(w, http.StatusBadRequest, staleMessage)
					return
				}
				lifecycleData(answer)(w, r)
			},
		}
	}

	for _, tc := range []struct {
		name string
		// prior overwrites attributes of the state before the update
		prior  map[string]string
		config map[string]any
		// body is what the API reads from the body of the update
		body map[string]any
		// answer is the rule the API answers and state the state of it
		answer map[string]any
		state  *terraform.InstanceState
	}{
		{
			name: "sends every changed attribute",
			config: wafRuleConfig(map[string]any{
				"name": "watch admin", "description": "watches the admin area", "log_identifier": "admin-log",
				"sort": 4, "sync": false, "process_next": true, "enabled": false, "expire_date": "2027-06-01T00:00:00+02:00",
				"conditions": []any{map[string]any{"name": "url", "matching_type": "EXACT", "value": "/admin/login"}},
				"actions":    []any{map[string]any{"type": "log"}, map[string]any{"type": "remove_header", "value": "X-Checked"}},
			}),
			body: map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200",
				"name": "watch admin", "description": "watches the admin area", "logIdentifier": "admin-log",
				"sort": 4, "sync": false, "processNext": true, "enabled": false, "expireDate": "2027-06-01T00:00:00+0200",
				"conditions": []any{map[string]any{"name": "url", "matchingType": "EXACT", "value": "/admin/login"}},
				"actions":    []any{map[string]any{"type": "log"}, map[string]any{"type": "remove_header", "value": "X-Checked"}},
			},
			answer: wafRuleJSON(map[string]any{
				"name": "watch admin", "description": "watches the admin area", "logIdentifier": "admin-log",
				"sort": 4, "sync": false, "processNext": true, "enabled": false, "expireDate": "2027-06-01T00:00:00+0200",
				"modified":   "2026-10-03T09:00:00+0200",
				"conditions": []any{map[string]any{"id": 73, "name": "url", "matchingType": "EXACT", "value": "/admin/login", "alias": "Url", "category": "URL", "availablePhases": 1}},
				"actions": []any{
					map[string]any{"name": "Log", "type": "log", "availablePhases": 1},
					map[string]any{"name": "Remove header", "type": "remove_header", "availablePhases": 3, "value": "X-Checked"},
				},
			}),
			state: wafRuleState(map[string]string{
				"name": "watch admin", "description": "watches the admin area", "log_identifier": "admin-log",
				"sort": "4", "sync": "false", "process_next": "true", "enabled": "false", "expire_date": "2027-06-01T00:00:00+02:00",
				"modified": "2026-10-03T09:00:00+02:00",
			},
				map[string]string{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""},
				map[string]string{"available_phases": "3", "name": "Remove header", "type": "remove_header", "custom_key": "", "value": "X-Checked"},
			),
		},
		{
			name:   "sends the defaults for the attributes the configuration leaves out",
			prior:  map[string]string{"expire_date": "", "process_next": "true", "enabled": "false"},
			config: map[string]any{"subdomain_name": wafRuleSubdomain, "name": "block admin", "direction": "in", "actions": []any{map[string]any{"type": "block"}}},
			body: map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200",
				"name": "block admin", "description": "", "logIdentifier": "",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"conditions": []any{}, "actions": []any{map[string]any{"type": "block"}},
			},
			answer: map[string]any{
				"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "domain", "template": false,
				"subDomainName": wafRuleSubdomain + ".", "vhostId": 42,
				"name": "block admin", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-03T09:00:00+0200",
				"conditions": []any{}, "actions": []any{map[string]any{"name": "Block", "type": "block", "availablePhases": 1}},
			},
			state: wafRuleState(map[string]string{
				"description": "", "log_identifier": "", "sort": "1", "sync": "false", "expire_date": "",
				"modified": "2026-10-03T09:00:00+02:00",
			}, map[string]string{"available_phases": "1", "name": "Block", "type": "block", "custom_key": "", "value": ""}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, stored("2026-10-02T11:30:00+0200", tc.answer))

			state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(tc.prior), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := wafRuleRoutes(api), []string{wafRuleWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := wafRuleBody(t, wafRuleSent(t, api, wafRuleWrite).body, "id", "modified"), wafRuleBody(t, tc.body, "id", "modified"); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}
			if want := wafRuleAttributes(tc.state); state == nil || !maps.Equal(wafRuleAttributes(state), want) {
				t.Fatalf("state = %v, want %v", state, want)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	renamed := wafRuleConfig(map[string]any{"name": "renamed"})

	// The rule was changed after the last refresh, so the API holds a newer version than the
	// state and refuses the update.
	t.Run("the rule was changed in the meantime", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, stored("2026-10-02T12:00:00+0200", wafRuleJSON(nil)))

		state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(nil), renamed)
		lifecycleWantError(t, diags, "Error updating WAF rule", staleMessage)
		if modified := wafRuleSent(t, api, wafRuleWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
			t.Errorf("update body: modified = %v, want the one of the state", modified)
		}
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v after a refused update, want the rule 7", state)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value is not valid."},
		{name: "forbidden", status: http.StatusForbidden, message: "update denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the update/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := wafRuleClient(t, map[string]lifecycleAnswer{wafRuleWrite: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(nil), renamed)
			lifecycleWantError(t, diags, "Error updating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the rule 7", state)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(map[string]string{"modified": "yesterday"}), renamed)
		lifecycleWantError(t, diags, "Error building WAF rule", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(map[string]string{"id": "seven"}), renamed)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	// Without the ID of the domain in the state the domain of the subdomain is looked up.
	t.Run("the lookup of the domain is refused", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

		prior := wafRuleState(nil)
		delete(prior.Attributes, "domain_id")
		state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, prior, renamed)
		lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
	})
}

// TestWAFRuleReplace pins that a rule does not move to another subdomain: the plan replaces
// it.
func TestWAFRuleReplace(t *testing.T) {
	t.Parallel()

	changed, replacing := lifecyclePlan(t, resourceMyrasecWAFRule(), wafRuleState(nil), wafRuleConfig(map[string]any{"subdomain_name": "shop.example.com"}))
	if !slices.Contains(changed, "subdomain_name") || !slices.Equal(replacing, []string{"subdomain_name"}) {
		t.Errorf("plan changes %v and replaces because of %v, want a new rule because of the subdomain", changed, replacing)
	}
}

// TestWAFRuleDelete pins the destroy: the delete goes to the route of the rule, which names
// nothing but its ID. A refused delete keeps the rule in the state.
func TestWAFRuleDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// without is an attribute the state does not hold
		without string
	}{
		{name: "deletes the rule by its route"},
		{name: "takes the ID of the resource for a state without rule_id", without: "rule_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, map[string]lifecycleAnswer{wafRuleDelete: lifecycleData()})

			prior := wafRuleState(nil)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{wafRuleDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the delete/"+tc.name, func(t *testing.T) {
			t.Parallel()
			// The rule still exists: a lookup after the refusal finds it.
			api, client := wafRuleClient(t, map[string]lifecycleAnswer{
				wafRuleDelete: lifecycleRefusal(tc.status, tc.message),
				wafRuleList:   lifecycleData(wafRuleJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the rule 7", state)
			}
			if got := api.routes(); !slices.Contains(got, wafRuleDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecWAFRule(), client, wafRuleState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestWAFRuleImport pins the import. The ID names the subdomain and the ID of the rule. The
// domain of the subdomain is looked up and the rule is taken from the list of the rules.
func TestWAFRuleImport(t *testing.T) {
	t.Parallel()

	other := wafRuleJSON(map[string]any{"id": 6, "name": "other", "sort": 2})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := wafRuleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecWAFRule(), client, id)
		return api, states, err
	}

	t.Run("takes the listed rule with the ID", func(t *testing.T) {
		t.Parallel()
		api, states, err := run(t, wafRuleSubdomain+":7", wafRuleDomainLookup(map[string]lifecycleAnswer{wafRuleList: lifecycleData(other, wafRuleJSON(nil))}))
		if err != nil {
			t.Fatal(err)
		}
		if want := wafRuleAttributes(wafRuleState(nil)); len(states) != 1 || !maps.Equal(wafRuleAttributes(states[0]), want) {
			t.Errorf("imported = %v, want %v", states, want)
		}
		// The API takes the subdomain of the filter with or without the trailing dot.
		if filter := api.last(wafRuleList).query.Get("subDomain"); strings.TrimSuffix(filter, ".") != wafRuleSubdomain {
			t.Errorf("list of the rules is filtered by the subdomain %q, want %q", filter, wafRuleSubdomain)
		}
	})

	t.Run("finds the rule on the second page of the list", func(t *testing.T) {
		t.Parallel()
		rows := make([]map[string]any, listPageSize, listPageSize+1)
		for i := range rows {
			rows[i] = map[string]any{
				"id": 100 + i, "name": "other", "direction": "in", "ruleType": "domain", "subDomainName": wafRuleSubdomain + ".",
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200", "conditions": []any{}, "actions": []any{},
			}
		}
		_, states, err := run(t, wafRuleSubdomain+":7", wafRuleDomainLookup(map[string]lifecycleAnswer{wafRuleList: lifecyclePages(append(rows, wafRuleJSON(nil)))}))
		if err != nil {
			t.Fatal(err)
		}
		if len(states) != 1 || states[0].Attributes["name"] != "block admin" {
			t.Errorf("imported = %v, want the rule 7", states)
		}
	})

	// A general domain name stands for all subdomains of the domain whose ID it holds.
	t.Run("takes the rule of a general domain name", func(t *testing.T) {
		t.Parallel()
		api, states, err := run(t, "ALL-1:7", map[string]lifecycleAnswer{
			"GET /domains/1": lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"}),
			wafRuleList:      lifecycleData(wafRuleJSON(map[string]any{"subDomainName": "ALL-1."})),
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := wafRuleAttributes(wafRuleState(map[string]string{"subdomain_name": "ALL-1."})); len(states) != 1 || !maps.Equal(wafRuleAttributes(states[0]), want) {
			t.Errorf("imported = %v, want %v", states, want)
		}
		if filter := api.last(wafRuleList).query.Get("subDomain"); strings.TrimSuffix(filter, ".") != "ALL-1" {
			t.Errorf("list of the rules is filtered by the subdomain %q, want %q", filter, "ALL-1")
		}
	})

	for _, id := range []string{"", "7", wafRuleSubdomain, ":7", wafRuleSubdomain + ":", wafRuleSubdomain + ":seven", wafRuleSubdomain + ":7:8"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing WAF rule ID") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		answers map[string]lifecycleAnswer
		want    string
	}{
		{
			name:    "no subdomain with the name",
			answers: map[string]lifecycleAnswer{"GET /subdomains": lifecycleData()},
			want:    "Error fetching domain for given subdomain name",
		},
		{
			name:    "the lookup of the domain is refused",
			answers: map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
		{
			name:    "no rule with the ID",
			answers: wafRuleDomainLookup(map[string]lifecycleAnswer{wafRuleList: lifecycleData(other)}),
			want:    "unable to find WAF rule for subdomain [www.example.com] with ID = [7]",
		},
		{
			name:    "the list of the rules is refused",
			answers: wafRuleDomainLookup(map[string]lifecycleAnswer{wafRuleList: lifecycleRefusal(http.StatusForbidden, "read denied")}),
			want:    "read denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, wafRuleSubdomain+":7", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// TestWAFRulePlanValidation pins what the plan refuses before anything is sent: an action
// that is not allowed in the direction of the rule or next to process_next, an action or a
// condition without the key or the value it needs and a key or a value outside of what the
// action takes.
func TestWAFRulePlanValidation(t *testing.T) {
	t.Parallel()

	action := func(kind, key, value string) []any {
		return []any{map[string]any{"type": kind, "custom_key": key, "value": value}}
	}
	condition := func(name, key, value string) []any {
		return []any{map[string]any{"name": name, "matching_type": "EXACT", "key": key, "value": value}}
	}

	type validation struct {
		name string
		// config overwrites attributes of a rule for requests that logs them
		config map[string]any
		// want is the error of the plan, empty for a plan without one
		want string
	}
	cases := []validation{
		{name: "an action for requests and responses on a response", config: map[string]any{"direction": "out", "actions": action("add_header", "X-Checked", "yes")}},
		{name: "log next to process_next", config: map[string]any{"process_next": true}},

		{name: "score without key", config: map[string]any{"actions": action("score", "", "5")}, want: "custom_key and value are required for action score"},
		{name: "score without value", config: map[string]any{"actions": action("score", "+", "")}, want: "custom_key and value are required for action score"},
		{name: "score with an unknown key", config: map[string]any{"actions": action("score", "/", "5")}, want: "score key has to one of '+', '-', '*'"},
		{name: "score with a value that is no number", config: map[string]any{"actions": action("score", "+", "many")}, want: "score values has to be a number"},

		{name: "origin_rate_limit without key", config: map[string]any{"actions": action("origin_rate_limit", "", "100")}, want: "custom_key and value are required for action origin_rate_limit"},
		{name: "origin_rate_limit without value", config: map[string]any{"actions": action("origin_rate_limit", "60", "")}, want: "custom_key and value are required for action origin_rate_limit"},
		{name: "origin_rate_limit with a key that is no number", config: map[string]any{"actions": action("origin_rate_limit", "fast", "100")}, want: "origin_rate_limit custom_key must be a number"},
		{name: "origin_rate_limit with an unknown time span", config: map[string]any{"actions": action("origin_rate_limit", "7", "100")}, want: "origin_rate_limit customKey must be one of"},
		{name: "origin_rate_limit with a value that is no number", config: map[string]any{"actions": action("origin_rate_limit", "60", "many")}, want: "origin_rate_limit value must be a number"},

		{name: "set_http_status without key", config: map[string]any{"actions": action("set_http_status", "", "https://www.example.com/")}, want: "custom_key and value are required for action set_http_status"},
		{name: "set_http_status 301 without the target", config: map[string]any{"actions": action("set_http_status", "301", "")}, want: "custom_key and value are required for action set_http_status"},
		{name: "set_http_status with a key that is no number", config: map[string]any{"actions": action("set_http_status", "moved", "https://www.example.com/")}, want: "set_http_status custom_key must be a number"},
		{name: "set_http_status with an unknown status", config: map[string]any{"actions": action("set_http_status", "500", "https://www.example.com/")}, want: "set_http_status customKey must be one of"},

		{name: "score condition without value", config: map[string]any{"conditions": condition("score", "", "")}, want: "value is required for condition score"},
		{name: "score condition with a value that is no number", config: map[string]any{"conditions": condition("score", "", "high")}, want: "score value has to be a number"},
		{name: "score condition", config: map[string]any{"conditions": condition("score", "", "10")}},
		{name: "condition that needs no key", config: map[string]any{"conditions": condition("url", "", "/admin")}},
	}
	for _, key := range []string{"+", "-", "*"} {
		cases = append(cases, validation{name: "score with the key " + key, config: map[string]any{"actions": action("score", key, "5")}})
	}
	for _, seconds := range []int{1, 2, 5, 10, 15, 30, 45, 60, 120, 180, 300, 600, 1200, 3600, 10800, 21600, 43200, 64800, 86400} {
		cases = append(cases, validation{name: "origin_rate_limit per " + strconv.Itoa(seconds) + " seconds", config: map[string]any{"actions": action("origin_rate_limit", strconv.Itoa(seconds), "100")}})
	}
	for _, status := range []string{"301", "302", "404"} {
		cases = append(cases, validation{name: "set_http_status " + status + " with a value", config: map[string]any{"actions": action("set_http_status", status, "https://www.example.com/")}})
	}
	for _, kind := range []string{"block", "allow", "log", "verify_human", "del_qs_param"} {
		cases = append(cases,
			validation{name: kind + " on a response", config: map[string]any{"direction": "out", "actions": action(kind, "", "X-Checked")}, want: "action type `" + kind + "` is not allowed on direction `out`"},
			validation{name: kind + " on a request", config: map[string]any{"actions": action(kind, "", "X-Checked")}},
		)
	}
	for _, kind := range []string{"block", "allow"} {
		cases = append(cases, validation{name: kind + " next to process_next", config: map[string]any{"process_next": true, "actions": action(kind, "", "")}, want: "action type `" + kind + "` is not allowed when process_next is true"})
	}
	for _, kind := range []string{"remove_header", "change_upstream", "del_qs_param"} {
		cases = append(cases,
			validation{name: kind + " without value", config: map[string]any{"actions": action(kind, "", "")}, want: "value is required for action " + kind},
			validation{name: kind + " with a value", config: map[string]any{"actions": action(kind, "", "X-Checked")}},
		)
	}
	for _, kind := range []string{"modify_header", "add_header", "uri_subst", "remove_header_value_regex"} {
		cases = append(cases,
			validation{name: kind + " without key", config: map[string]any{"actions": action(kind, "", "yes")}, want: "custom_key and value are required for action " + kind},
			validation{name: kind + " without value", config: map[string]any{"actions": action(kind, "X-Checked", "")}, want: "custom_key and value are required for action " + kind},
			validation{name: kind + " with key and value", config: map[string]any{"actions": action(kind, "X-Checked", "yes")}},
		)
	}
	for _, name := range []string{"custom_header", "header", "header_custom", "cookie", "arg", "postarg"} {
		cases = append(cases,
			validation{name: name + " condition without key", config: map[string]any{"conditions": condition(name, "", "yes")}, want: "key is required for condition " + name},
			validation{name: name + " condition with a key", config: map[string]any{"conditions": condition(name, "X-Token", "yes")}},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := map[string]any{"subdomain_name": wafRuleSubdomain, "name": "rule", "direction": "in", "actions": []any{map[string]any{"type": "log"}}}
			maps.Copy(config, tc.config)

			_, err := resourceMyrasecWAFRule().Diff(context.Background(), nil, terraform.NewResourceConfigRaw(config), nil)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("plan failed: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("plan error = %v, want one that holds %q", err, tc.want)
			}
		})
	}
}
