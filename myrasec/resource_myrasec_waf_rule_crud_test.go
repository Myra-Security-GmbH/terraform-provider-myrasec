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
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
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

// wafRuleBlocks writes the conditions and the actions of a state into its attributes the way
// a read writes them. Without blocks they are the ones of wafRuleJSON.
func wafRuleBlocks(attributes map[string]string, blocks map[string][]map[string]string) {
	if blocks == nil {
		blocks = map[string][]map[string]string{
			"conditions": {
				{"condition_id": "71", "name": "url", "matching_type": "PREFIX", "key": "", "value": "/admin", "alias": "Url", "category": "URL", "available_phases": "1"},
				{"condition_id": "72", "name": "custom_header", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder", "alias": "Custom header", "category": "HEADER", "available_phases": "3"},
			},
			"actions": {
				{"available_phases": "3", "name": "Add header", "type": "add_header", "custom_key": "X-Checked", "value": "yes"},
				{"available_phases": "1", "name": "Block", "type": "block", "custom_key": "", "value": ""},
			},
		}
	}
	for _, block := range []string{"conditions", "actions"} {
		attributes[block+".#"] = strconv.Itoa(len(blocks[block]))
		for i, entry := range blocks[block] {
			for name, value := range entry {
				attributes[fmt.Sprintf("%s.%d.%s", block, i, name)] = value
			}
		}
	}
}

// wafRuleState is the state a read of wafRuleJSON writes: the dates in RFC3339, the ID of the
// domain, the conditions and the actions. Without blocks it holds the ones of wafRuleJSON.
func wafRuleState(overrides map[string]string, blocks map[string][]map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "rule_id": "7", "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "rule_type": "domain",
		"subdomain_name": wafRuleSubdomain + ".", "domain_id": "1",
		"name": "block admin", "description": "keeps the admin area closed", "log_identifier": "admin",
		"direction": "in", "sort": "3", "sync": "true", "process_next": "false", "enabled": "true",
		"expire_date": "2027-01-01T12:00:00+01:00",
		"created":     "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)
	wafRuleBlocks(attributes, blocks)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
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

// wafRuleProtocolValue builds a value of the protocol from a configuration the way the tests
// write it. An attribute the configuration leaves out is null, a block it leaves out is
// empty. tftypes.UnknownValue stands for a value that is only known after the plan.
func wafRuleProtocolValue(typ tftypes.Type, value any) tftypes.Value {
	if value == tftypes.UnknownValue {
		return tftypes.NewValue(typ, tftypes.UnknownValue)
	}
	switch typ := typ.(type) {
	case tftypes.Object:
		given, ok := value.(map[string]any)
		if !ok {
			return tftypes.NewValue(typ, nil)
		}
		attributes := make(map[string]tftypes.Value, len(typ.AttributeTypes))
		for name, attributeType := range typ.AttributeTypes {
			attributes[name] = wafRuleProtocolValue(attributeType, given[name])
		}
		return tftypes.NewValue(typ, attributes)
	case tftypes.List:
		entries, _ := value.([]any)
		values := make([]tftypes.Value, len(entries))
		for i, entry := range entries {
			values[i] = wafRuleProtocolValue(typ.ElementType, entry)
		}
		return tftypes.NewValue(typ, values)
	}
	return tftypes.NewValue(typ, value)
}

// wafRuleProtocolConditions renders the conditions of a value of the protocol, each with its
// name, matching type, key and value. known is false for conditions that are only known
// after the apply.
func wafRuleProtocolConditions(t *testing.T, p *protocolResource, value tftypes.Value) (conditions []string, known bool) {
	t.Helper()
	list := p.attributes(value)["conditions"]
	if !list.IsKnown() {
		return nil, false
	}
	var entries []tftypes.Value
	if err := list.As(&entries); err != nil {
		t.Fatal(err)
	}

	conditions = []string{}
	for _, entry := range entries {
		var fields map[string]tftypes.Value
		if err := entry.As(&fields); err != nil {
			t.Fatal(err)
		}
		parts := make([]string, 4)
		for i, name := range []string{"name", "matching_type", "key", "value"} {
			// A key that is not set is the same as an empty one.
			if fields[name].IsNull() {
				continue
			}
			if err := fields[name].As(&parts[i]); err != nil {
				t.Fatal(err)
			}
		}
		conditions = append(conditions, strings.Join(parts, "|"))
	}
	return conditions, true
}

// wafRuleSentConditions renders the conditions of the body of a write the way
// wafRuleProtocolConditions renders the ones of a state.
func wafRuleSentConditions(body map[string]any) []string {
	conditions := []string{}
	entries, _ := body["conditions"].([]any)
	for _, entry := range entries {
		parts := make([]string, 4)
		for i, name := range []string{"name", "matchingType", "key", "value"} {
			if value := entry.(map[string]any)[name]; value != nil {
				parts[i] = fmt.Sprint(value)
			}
		}
		conditions = append(conditions, strings.Join(parts, "|"))
	}
	return conditions
}

// wafRuleReplace replaces a rule the way Terraform does it: the plan names the attribute that
// forces the replacement, the old rule is destroyed and the new one is planned and created
// without a prior state. It returns the state of the new rule.
func wafRuleReplace(t *testing.T, p *protocolResource, state, config tftypes.Value, attribute string) tftypes.Value {
	t.Helper()
	none := tftypes.NewValue(p.schema.ValueType(), nil)

	plan, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
		TypeName: p.name, PriorState: p.encode(state), ProposedNewState: p.encode(p.proposed(state, config)), Config: p.encode(config),
	})
	if err != nil || len(plan.Diagnostics) != 0 {
		t.Fatalf("plan: %v, diagnostics = %v", err, plan.Diagnostics)
	}
	forcing := tftypes.NewAttributePath().WithAttributeName(attribute)
	if !slices.ContainsFunc(plan.RequiresReplace, func(path *tftypes.AttributePath) bool { return path.Equal(forcing) }) {
		t.Fatalf("plan replaces because of %v, want %s in it", plan.RequiresReplace, attribute)
	}

	destroy, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(none), Config: p.encode(none),
	})
	if err != nil || len(destroy.Diagnostics) != 0 {
		t.Fatalf("destroy: %v, diagnostics = %v", err, destroy.Diagnostics)
	}

	return p.apply(none, p.plan(none, config), config)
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
// conditions and actions and the state takes the rule from the list of the rules, with the
// values the API sets. A refresh of the new rule leaves nothing to plan.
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
			state:  wafRuleState(nil, nil),
		},
		{
			// The API looks the name of a condition up without regard to case and to trailing
			// blanks and answers the stored name.
			name: "takes the stored name of a condition for the configured one",
			config: wafRuleConfig(map[string]any{"conditions": []any{
				map[string]any{"name": "URL", "matching_type": "PREFIX", "value": "/admin"},
				map[string]any{"name": "Custom_Header ", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder"},
			}}),
			body: map[string]any{
				"name": "block admin", "description": "keeps the admin area closed", "logIdentifier": "admin", "direction": "in",
				"sort": 3, "sync": true, "processNext": false, "enabled": true, "expireDate": "2027-01-01T12:00:00+0100",
				"conditions": []any{
					map[string]any{"name": "URL", "matchingType": "PREFIX", "value": "/admin"},
					map[string]any{"name": "Custom_Header ", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder"},
				},
				"actions": []any{
					map[string]any{"type": "add_header", "customKey": "X-Checked", "value": "yes"},
					map[string]any{"type": "block"},
				},
			},
			answer: wafRuleJSON(nil),
			state:  wafRuleState(nil, nil),
		},
		{
			// The sort has no default, a rule without one is placed behind the others.
			name:   "sends the defaults for the attributes the configuration leaves out",
			config: map[string]any{"subdomain_name": wafRuleSubdomain, "name": "log all", "direction": "in", "sort": 1, "actions": []any{map[string]any{"type": "log"}}},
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
			}, map[string][]map[string]string{"actions": {{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""}}}),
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
			}, map[string][]map[string]string{
				"conditions": {
					{"condition_id": "71", "name": "content_type", "matching_type": "PREFIX", "key": "", "value": "text/html", "alias": "Content-Type", "category": "HEADER", "available_phases": "2"},
					{"condition_id": "72", "name": "custom_header", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder", "alias": "Custom header", "category": "HEADER", "available_phases": "3"},
				},
				"actions": {
					{"available_phases": "3", "name": "Add header", "type": "add_header", "custom_key": "X-Checked", "value": "yes"},
					{"available_phases": "3", "name": "Remove header", "type": "remove_header", "custom_key": "", "value": "Server"},
				},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, wafRuleDomainLookup(map[string]lifecycleAnswer{
				wafRuleCreate: lifecycleData(tc.answer),
				wafRuleList:   lifecycleData(other, tc.answer),
			}))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, tc.config)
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
			if state == nil || !maps.Equal(state.Attributes, tc.state.Attributes) {
				t.Fatalf("state = %v, want %v", state, tc.state.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", replanned)
			}

			state, diags = resourceMyrasecWAFRule().RefreshWithoutUpgrade(context.Background(), state, client)
			if len(diags) != 0 || state == nil || !maps.Equal(state.Attributes, tc.state.Attributes) {
				t.Fatalf("state after a refresh = %v, diagnostics = %v, want %v", state, diags, tc.state.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the refresh changes %v, want nothing", replanned)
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

		state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}))
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := wafRuleRoutes(api), []string{create, wafRuleList}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
		if want := wafRuleState(map[string]string{"subdomain_name": "ALL-1."}, nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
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

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(nil))
			lifecycleWantError(t, diags, "Error creating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
		})
	}

	t.Run("the lookup of the domain is refused", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

		state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(nil))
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

		state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}))
		lifecycleWantError(t, diags, "Error loading WAF rules", "server error")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
	})

	// Without the ID of the new rule nothing can be read or kept, so the create fails.
	for name, id := range map[string]int{"no ID": 0, "a negative ID": -1} {
		t.Run("the answer to the create holds "+name, func(t *testing.T) {
			t.Parallel()
			answer := wafRuleJSON(map[string]any{"subDomainName": "ALL-1.", "id": id})
			api, client := wafRuleClient(t, map[string]lifecycleAnswer{"POST /domain/1/ALL-1/waf-rules": lifecycleData(answer)})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}))
			lifecycleWantError(t, diags, "API returned a WAF rule without a positive ID", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := wafRuleRoutes(api), []string{"POST /domain/1/ALL-1/waf-rules"}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The request created the rule, so the create keeps its ID next to the error: Terraform
	// then holds the resource as tainted and the next apply replaces it instead of creating a
	// second one.
	for name, listed := range map[string]lifecycleAnswer{"is not listed": lifecycleData(other), "does not exist": lifecycleGone} {
		t.Run("the new rule "+name, func(t *testing.T) {
			t.Parallel()
			_, client := wafRuleClient(t, map[string]lifecycleAnswer{
				"POST /domain/1/ALL-1/waf-rules": lifecycleData(wafRuleJSON(map[string]any{"subDomainName": "ALL-1."})),
				wafRuleList:                      listed,
			})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, nil, wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}))
			lifecycleWantError(t, diags, "created WAF rule 7 could not be found during read-back", "")
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v, want the rule 7 kept for the next run", state)
			}
		})
	}
}

// TestWAFRuleRead pins what a refresh takes from the list of the rules: the conditions and
// the actions the API holds, with the ID, the alias, the category and the phases of each
// condition. A rule that is not listed is dropped from the state with a warning, like one
// whose list the API answers "does not exist" for. Every other API error keeps the state and
// fails the run.
func TestWAFRuleRead(t *testing.T) {
	t.Parallel()

	t.Run("refreshes the conditions and the actions", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{wafRuleList: lifecycleData(wafRuleJSON(map[string]any{
			"conditions": []any{map[string]any{"id": 75, "name": "url", "matchingType": "EXACT", "value": "/changed", "alias": "Url", "category": "URL", "availablePhases": 1}},
			"actions":    []any{map[string]any{"name": "Log", "type": "log", "availablePhases": 1}},
		}))})

		state, diags := resourceMyrasecWAFRule().RefreshWithoutUpgrade(context.Background(), wafRuleState(nil, nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		want := wafRuleState(nil, map[string][]map[string]string{
			"conditions": {{"condition_id": "75", "name": "url", "matching_type": "EXACT", "key": "", "value": "/changed", "alias": "Url", "category": "URL", "available_phases": "1"}},
			"actions":    {{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""}},
		})
		if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("reads a rule without dates", func(t *testing.T) {
		t.Parallel()
		rule := wafRuleJSON(nil)
		for _, date := range []string{"created", "modified", "expireDate"} {
			delete(rule, date)
		}
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{wafRuleList: lifecycleData(rule)})

		state, diags := resourceMyrasecWAFRule().RefreshWithoutUpgrade(context.Background(), wafRuleState(nil, nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := wafRuleState(map[string]string{"created": "", "modified": "", "expire_date": ""}, nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("drops a rule that is not listed", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{wafRuleList: lifecycleData(wafRuleJSON(map[string]any{"id": 6}))})

		state, diags := resourceMyrasecWAFRule().RefreshWithoutUpgrade(context.Background(), wafRuleState(nil, nil), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find WAF rule" || state != nil {
			t.Fatalf("missing rule was not dropped with a warning: state=%v diags=%v", state, diags)
		}
	})

	// The list answers "does not exist" for a domain that is gone.
	lifecycleGoneRead(t, resourceMyrasecWAFRule, wafRuleClient, func() *terraform.InstanceState { return wafRuleState(nil, nil) }, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{wafRuleList: lifecycleData(wafRuleJSON(nil))}
	}, lifecycleReadRequest{name: "list", route: wafRuleList, summary: "Error loading WAF rules"})
}

// wafRuleRebuilt answers the writes and the list of an API that holds the rule 7. Like the
// API it builds the conditions of the rule anew from the body of an update, in the order of
// the body and with new IDs.
func wafRuleRebuilt() map[string]lifecycleAnswer {
	rule := wafRuleJSON(nil)
	return map[string]lifecycleAnswer{
		wafRuleList: func(w http.ResponseWriter, r lifecycleRequest) { lifecycleData(rule)(w, r) },
		wafRuleWrite: func(w http.ResponseWriter, r lifecycleRequest) {
			conditions := []any{}
			sent, _ := r.body["conditions"].([]any)
			for i, entry := range sent {
				condition := maps.Clone(entry.(map[string]any))
				condition["id"] = 80 + i
				if condition["key"] == "" {
					delete(condition, "key")
				}
				conditions = append(conditions, condition)
			}
			rule = wafRuleJSON(map[string]any{"name": r.body["name"], "modified": "2026-10-03T09:00:00+0200", "conditions": conditions})
			lifecycleData(rule)(w, r)
		},
	}
}

// TestWAFRuleConditionsWithoutBlock pins what a configuration without a conditions block
// means: the rule keeps the conditions the API holds. That is the case for a rule whose
// conditions were set outside Terraform, for an import into such a configuration and for a
// configuration whose blocks were all removed: the provider cannot tell them apart. The
// cases run over the protocol, where the plan is the one Terraform shows.
func TestWAFRuleConditionsWithoutBlock(t *testing.T) {
	t.Parallel()

	stored := []string{"url|PREFIX||/admin", "custom_header|EXACT|X-Token|placeholder"}
	blockless := func(overrides map[string]any) map[string]any {
		config := wafRuleConfig(overrides)
		delete(config, "conditions")
		return config
	}
	seed := map[string]any{"id": "7", "subdomain_name": wafRuleSubdomain + ".", "domain_id": 1}

	t.Run("a refresh leaves nothing to plan", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, wafRuleRebuilt())
		p := newProtocolResource(t, "myrasec_waf_rule", client)

		state := p.read(wafRuleProtocolValue(p.schema.ValueType(), seed))
		planned := p.plan(state, wafRuleProtocolValue(p.schema.ValueType(), blockless(nil)))
		if names := p.changed(state, planned); len(names) != 0 {
			t.Errorf("plan changes %v, want nothing", names)
		}
		if conditions, known := wafRuleProtocolConditions(t, p, planned); !known || !slices.Equal(conditions, stored) {
			t.Errorf("planned conditions = %v (known = %t), want the stored %v", conditions, known, stored)
		}
	})

	t.Run("an update of another attribute sends the conditions of the state", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, wafRuleRebuilt())
		p := newProtocolResource(t, "myrasec_waf_rule", client)

		state := p.read(wafRuleProtocolValue(p.schema.ValueType(), seed))
		config := wafRuleProtocolValue(p.schema.ValueType(), blockless(map[string]any{"name": "renamed"}))
		planned := p.plan(state, config)
		if names := p.changed(state, planned); !slices.Equal(names, []string{"name"}) {
			t.Fatalf("plan changes %v, want the name only", names)
		}
		applied := p.apply(state, planned, config)

		if sent := wafRuleSentConditions(wafRuleSent(t, api, wafRuleWrite).body); !slices.Equal(sent, stored) {
			t.Errorf("update body: conditions = %v, want the stored %v", sent, stored)
		}
		if conditions, known := wafRuleProtocolConditions(t, p, applied); !known || !slices.Equal(conditions, stored) {
			t.Errorf("state: conditions = %v (known = %t), want the stored %v", conditions, known, stored)
		}
		if names := p.changed(applied, p.plan(applied, config)); len(names) != 0 {
			t.Errorf("plan after the update changes %v, want nothing", names)
		}
	})

	// A new rule has no conditions the API could hold: the plan leaves them open, the create
	// sends none and the state takes the empty list of the answer.
	t.Run("a create sends no condition", func(t *testing.T) {
		t.Parallel()
		const create = "POST /domain/1/ALL-1/waf-rules"
		answer := wafRuleJSON(map[string]any{"subDomainName": "ALL-1.", "conditions": []any{}})
		api, client := wafRuleClient(t, map[string]lifecycleAnswer{create: lifecycleData(answer), wafRuleList: lifecycleData(answer)})
		p := newProtocolResource(t, "myrasec_waf_rule", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		config := wafRuleProtocolValue(p.schema.ValueType(), blockless(map[string]any{"subdomain_name": "ALL-1"}))
		planned := p.plan(none, config)
		if conditions, known := wafRuleProtocolConditions(t, p, planned); known {
			t.Errorf("planned conditions = %v, want them known after the apply", conditions)
		}
		created := p.apply(none, planned, config)

		if sent, ok := wafRuleSent(t, api, create).body["conditions"].([]any); !ok || len(sent) != 0 {
			t.Errorf("create body: conditions = %v, want an empty list", wafRuleSent(t, api, create).body["conditions"])
		}
		if conditions, known := wafRuleProtocolConditions(t, p, created); !known || len(conditions) != 0 {
			t.Errorf("state: conditions = %v (known = %t), want none", conditions, known)
		}
		if names := p.changed(created, p.plan(created, config)); len(names) != 0 {
			t.Errorf("plan after the create changes %v, want nothing", names)
		}
	})
}

// TestWAFRuleConditionsOfTheConfiguration pins that a configuration with conditions blocks
// decides which conditions the rule has: a condition that is changed, added or removed is
// planned and sent, the state takes the conditions the API builds from the update.
func TestWAFRuleConditionsOfTheConfiguration(t *testing.T) {
	t.Parallel()

	url := map[string]any{"name": "url", "matching_type": "PREFIX", "value": "/admin"}
	header := map[string]any{"name": "custom_header", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder"}
	seed := map[string]any{"id": "7", "subdomain_name": wafRuleSubdomain + ".", "domain_id": 1}

	for _, tc := range []struct {
		name       string
		conditions []any
		want       []string
	}{
		{
			name:       "a changed condition",
			conditions: []any{map[string]any{"name": "url", "matching_type": "PREFIX", "value": "/login"}, header},
			want:       []string{"url|PREFIX||/login", "custom_header|EXACT|X-Token|placeholder"},
		},
		{
			name:       "an added condition",
			conditions: []any{url, header, map[string]any{"name": "host", "matching_type": "EXACT", "value": "www.example.com"}},
			want:       []string{"url|PREFIX||/admin", "custom_header|EXACT|X-Token|placeholder", "host|EXACT||www.example.com"},
		},
		{
			name:       "a removed condition",
			conditions: []any{header},
			want:       []string{"custom_header|EXACT|X-Token|placeholder"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, wafRuleRebuilt())
			p := newProtocolResource(t, "myrasec_waf_rule", client)

			state := p.read(wafRuleProtocolValue(p.schema.ValueType(), seed))
			config := wafRuleProtocolValue(p.schema.ValueType(), wafRuleConfig(map[string]any{"conditions": tc.conditions}))
			planned := p.plan(state, config)
			if names := p.changed(state, planned); !slices.Equal(names, []string{"conditions"}) {
				t.Fatalf("plan changes %v, want the conditions only", names)
			}
			if conditions, known := wafRuleProtocolConditions(t, p, planned); !known || !slices.Equal(conditions, tc.want) {
				t.Errorf("planned conditions = %v (known = %t), want %v", conditions, known, tc.want)
			}
			applied := p.apply(state, planned, config)

			if sent := wafRuleSentConditions(wafRuleSent(t, api, wafRuleWrite).body); !slices.Equal(sent, tc.want) {
				t.Errorf("update body: conditions = %v, want %v", sent, tc.want)
			}
			if conditions, known := wafRuleProtocolConditions(t, p, applied); !known || !slices.Equal(conditions, tc.want) {
				t.Errorf("state: conditions = %v (known = %t), want %v", conditions, known, tc.want)
			}
			if names := p.changed(applied, p.plan(applied, config)); len(names) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", names)
			}
		})
	}

	// Conditions that are only known after the plan, the blocks of a dynamic block over an
	// unknown value for example, pass the checks of the plan.
	t.Run("conditions that are unknown at the plan", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, wafRuleRebuilt())
		p := newProtocolResource(t, "myrasec_waf_rule", client)

		state := p.read(wafRuleProtocolValue(p.schema.ValueType(), seed))
		planned := p.plan(state, wafRuleProtocolValue(p.schema.ValueType(), wafRuleConfig(map[string]any{"conditions": tftypes.UnknownValue})))
		if conditions, known := wafRuleProtocolConditions(t, p, planned); known {
			t.Errorf("planned conditions = %v, want them known after the apply", conditions)
		}
	})
}

// TestWAFRuleConditionForm pins that the plan takes the form in which the API stores a
// condition for the configured one. The API looks the name up without regard to case and to
// trailing blanks and answers the stored name. It removes space, tab, line feed, carriage
// return, form feed and vertical tab from the countries and continents of a condition. It
// trims space, tab, line feed, carriage return, vertical tab and NUL from the value of a
// http_status condition and from the key of a custom_header or header_regex condition. Any
// other difference is a change, also one in other white space like a no-break space.
func TestWAFRuleConditionForm(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// condition is the configured name of the condition and stored the one of the state,
		// the same without one
		condition, stored string
		// key and value are the configured ones, storedKey and storedValue the ones of the
		// state
		key, value             string
		storedKey, storedValue string
		// want are the attributes the plan changes
		want []string
	}{
		{name: "name in upper case", condition: "URL", stored: "url", value: "/admin", storedValue: "/admin"},
		{name: "name in mixed case with trailing blanks", condition: "Url  ", stored: "url", value: "/admin", storedValue: "/admin"},
		{name: "name with a leading blank", condition: " url", stored: "url", value: "/admin", storedValue: "/admin", want: []string{"conditions.0.name"}},
		{name: "name with a trailing tab", condition: "url\t", stored: "url", value: "/admin", storedValue: "/admin", want: []string{"conditions.0.name"}},
		{name: "another name", condition: "host", stored: "url", value: "/admin", storedValue: "/admin", want: []string{"conditions.0.name"}},

		{name: "countries with white space", condition: "country", value: "DE, AT", storedValue: "DE,AT"},
		{name: "countries with every kind of white space the API removes", condition: "country", value: " DE,\tAT,\nCH,\rFR,\fIT,\vES ", storedValue: "DE,AT,CH,FR,IT,ES"},
		{name: "countries with a no-break space", condition: "country", value: "DE,\u00a0AT", storedValue: "DE,AT", want: []string{"conditions.0.value"}},
		{name: "countries with a NUL", condition: "country", value: "DE,\x00AT", storedValue: "DE,AT", want: []string{"conditions.0.value"}},
		{name: "countries of a name in another notation", condition: "Country ", stored: "country", value: "DE, AT", storedValue: "DE,AT"},
		{name: "other countries", condition: "country", value: "DE, CH", storedValue: "DE,AT", want: []string{"conditions.0.value"}},
		{name: "continents with white space", condition: "continent", value: "EU, NA", storedValue: "EU,NA"},

		{name: "http_status with white space around it", condition: "http_status", value: " \t\n\r\v\x00404 \t\n\r\v\x00", storedValue: "404"},
		{name: "http_status of a name in another notation", condition: "HTTP_Status", stored: "http_status", value: " 404 ", storedValue: "404"},
		{name: "http_status with white space in it", condition: "http_status", value: "40 4", storedValue: "404", want: []string{"conditions.0.value"}},
		{name: "http_status with a form feed around it", condition: "http_status", value: "\f404", storedValue: "404", want: []string{"conditions.0.value"}},
		{name: "http_status with a no-break space around it", condition: "http_status", value: "\u00a0404", storedValue: "404", want: []string{"conditions.0.value"}},

		{name: "custom_header key with white space around it", condition: "custom_header", key: " X-Token ", storedKey: "X-Token", value: "yes", storedValue: "yes"},
		{name: "custom_header key of a name in another notation", condition: "CUSTOM_HEADER", stored: "custom_header", key: " X-Token ", storedKey: "X-Token", value: "yes", storedValue: "yes"},
		{name: "custom_header key with a no-break space around it", condition: "custom_header", key: "X-Token\u00a0", storedKey: "X-Token", value: "yes", storedValue: "yes", want: []string{"conditions.0.key"}},
		{name: "header_regex key with white space around it", condition: "header_regex", key: " X-Token ", storedKey: "X-Token", value: "yes", storedValue: "yes"},
		{name: "custom_header value with white space around it", condition: "custom_header", key: "X-Token", storedKey: "X-Token", value: " yes ", storedValue: "yes", want: []string{"conditions.0.value"}},
		{name: "cookie key with white space around it", condition: "cookie", key: " session ", storedKey: "session", value: "yes", storedValue: "yes", want: []string{"conditions.0.key"}},
		{name: "url with white space", condition: "url", value: "/a b", storedValue: "/ab", want: []string{"conditions.0.value"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stored := tc.stored
			if stored == "" {
				stored = tc.condition
			}
			state := wafRuleState(nil, map[string][]map[string]string{
				"conditions": {{"condition_id": "71", "name": stored, "matching_type": "EXACT", "key": tc.storedKey, "value": tc.storedValue, "alias": "", "category": "", "available_phases": "1"}},
				"actions":    {{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""}},
			})
			config := wafRuleConfig(map[string]any{
				"conditions": []any{map[string]any{"name": tc.condition, "matching_type": "EXACT", "key": tc.key, "value": tc.value}},
				"actions":    []any{map[string]any{"type": "log"}},
			})

			if changed, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), state, config); !slices.Equal(changed, tc.want) {
				t.Errorf("plan changes %v, want %v", changed, tc.want)
			}
		})
	}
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
			}, map[string][]map[string]string{
				"conditions": {{"condition_id": "73", "name": "url", "matching_type": "EXACT", "key": "", "value": "/admin/login", "alias": "Url", "category": "URL", "available_phases": "1"}},
				"actions": {
					{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""},
					{"available_phases": "3", "name": "Remove header", "type": "remove_header", "custom_key": "", "value": "X-Checked"},
				},
			}),
		},
		{
			// A configuration without a conditions block keeps the conditions of the rule: the
			// update sends the ones of the state. The API builds them anew and gives them new
			// IDs. The sort has no default. Without a configured one the update reads the value
			// the API holds first, see lifecycleSortCases.
			name:   "sends the defaults for the attributes the configuration leaves out",
			prior:  map[string]string{"expire_date": "", "process_next": "true", "enabled": "false"},
			config: map[string]any{"subdomain_name": wafRuleSubdomain, "name": "block admin", "direction": "in", "sort": 3, "actions": []any{map[string]any{"type": "block"}}},
			body: map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200",
				"name": "block admin", "description": "", "logIdentifier": "",
				"sort": 3, "sync": false, "processNext": false, "enabled": true,
				"conditions": []any{
					map[string]any{"name": "url", "matchingType": "PREFIX", "value": "/admin"},
					map[string]any{"name": "custom_header", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder"},
				},
				"actions": []any{map[string]any{"type": "block"}},
			},
			answer: map[string]any{
				"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "domain", "template": false,
				"subDomainName": wafRuleSubdomain + ".", "vhostId": 42,
				"name": "block admin", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 3, "sync": false, "processNext": false, "enabled": true,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-03T09:00:00+0200",
				"conditions": []any{
					map[string]any{"id": 73, "name": "url", "matchingType": "PREFIX", "value": "/admin", "alias": "Url", "category": "URL", "availablePhases": 1},
					map[string]any{"id": 74, "name": "custom_header", "matchingType": "EXACT", "key": "X-Token", "value": "placeholder", "alias": "Custom header", "category": "HEADER", "availablePhases": 3},
				},
				"actions": []any{map[string]any{"name": "Block", "type": "block", "availablePhases": 1}},
			},
			state: wafRuleState(map[string]string{
				"description": "", "log_identifier": "", "sync": "false", "expire_date": "",
				"modified": "2026-10-03T09:00:00+02:00",
			}, map[string][]map[string]string{
				"conditions": {
					{"condition_id": "73", "name": "url", "matching_type": "PREFIX", "key": "", "value": "/admin", "alias": "Url", "category": "URL", "available_phases": "1"},
					{"condition_id": "74", "name": "custom_header", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder", "alias": "Custom header", "category": "HEADER", "available_phases": "3"},
				},
				"actions": {{"available_phases": "1", "name": "Block", "type": "block", "custom_key": "", "value": ""}},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, stored("2026-10-02T11:30:00+0200", tc.answer))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(tc.prior, nil), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := wafRuleRoutes(api), []string{wafRuleWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := wafRuleBody(t, wafRuleSent(t, api, wafRuleWrite).body, "id", "modified"), wafRuleBody(t, tc.body, "id", "modified"); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}
			if state == nil || !maps.Equal(state.Attributes, tc.state.Attributes) {
				t.Fatalf("state = %v, want %v", state, tc.state.Attributes)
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

		state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(nil, nil), renamed)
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

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(nil, nil), renamed)
			lifecycleWantError(t, diags, "Error updating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the rule 7", state)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(map[string]string{"modified": "yesterday"}, nil), renamed)
		lifecycleWantError(t, diags, "Error building WAF rule", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(map[string]string{"id": "seven"}, nil), renamed)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	// Without the ID of the domain in the state the domain of the subdomain is looked up.
	t.Run("the lookup of the domain is refused", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

		prior := wafRuleState(nil, nil)
		delete(prior.Attributes, "domain_id")
		state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, prior, renamed)
		lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
	})
}

// TestWAFRuleReplace pins that a rule does not move to another subdomain: Terraform replaces
// it. The replacement runs the way Terraform runs it by default: the old rule is destroyed
// and the new one is created from the configuration alone. So a rule with conditions is only
// moved when the configuration names its conditions. A configuration without a conditions
// block would create the new rule without the conditions the API holds for the old one,
// and the plan refuses that.
func TestWAFRuleReplace(t *testing.T) {
	t.Parallel()

	const create = "POST /domain/1/ALL-1/waf-rules"
	seed := map[string]any{"id": "7", "subdomain_name": wafRuleSubdomain + ".", "domain_id": 1}
	blockless := func(overrides map[string]any) map[string]any {
		config := wafRuleConfig(overrides)
		delete(config, "conditions")
		return config
	}
	// moved are the answers of an API that holds the passed rule 7 until it is deleted and
	// the rule 8 on the general domain name once it is created, with the conditions the
	// create sent.
	moved := func(rule map[string]any) map[string]lifecycleAnswer {
		listed := []map[string]any{rule}
		return map[string]lifecycleAnswer{
			wafRuleList: func(w http.ResponseWriter, r lifecycleRequest) { lifecycleData(listed...)(w, r) },
			wafRuleDelete: func(w http.ResponseWriter, r lifecycleRequest) {
				listed = nil
				lifecycleData()(w, r)
			},
			create: func(w http.ResponseWriter, r lifecycleRequest) {
				conditions := []any{}
				sent, _ := r.body["conditions"].([]any)
				for i, entry := range sent {
					condition := maps.Clone(entry.(map[string]any))
					condition["id"] = 80 + i
					if condition["key"] == "" {
						delete(condition, "key")
					}
					conditions = append(conditions, condition)
				}
				created := wafRuleJSON(map[string]any{
					"id": 8, "subDomainName": "ALL-1.", "conditions": conditions,
					"created": "2026-10-03T09:00:00+0200", "modified": "2026-10-03T09:00:00+0200",
				})
				listed = []map[string]any{created}
				lifecycleData(created)(w, r)
			},
		}
	}

	for _, tc := range []struct {
		name string
		// rule is the rule 7 the API holds and config the configuration that moves it
		rule   map[string]any
		config map[string]any
		// want are the conditions the create sends and the state of the new rule holds
		want []string
	}{
		{
			name:   "moves a rule whose configuration names its conditions",
			rule:   wafRuleJSON(nil),
			config: wafRuleConfig(map[string]any{"subdomain_name": "ALL-1"}),
			want:   []string{"url|PREFIX||/admin", "custom_header|EXACT|X-Token|placeholder"},
		},
		{
			name:   "moves a rule without conditions",
			rule:   wafRuleJSON(map[string]any{"conditions": []any{}}),
			config: blockless(map[string]any{"subdomain_name": "ALL-1"}),
			want:   []string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, moved(tc.rule))
			p := newProtocolResource(t, "myrasec_waf_rule", client)

			state := p.read(wafRuleProtocolValue(p.schema.ValueType(), seed))
			config := wafRuleProtocolValue(p.schema.ValueType(), tc.config)
			created := wafRuleReplace(t, p, state, config, "subdomain_name")

			routes := wafRuleRoutes(api)
			if deleted, sent := slices.Index(routes, wafRuleDelete), slices.Index(routes, create); deleted < 0 || sent < deleted {
				t.Fatalf("requests = %v, want the delete of the rule 7 and then the create", routes)
			}
			if sent := wafRuleSentConditions(wafRuleSent(t, api, create).body); !slices.Equal(sent, tc.want) {
				t.Errorf("create body: conditions = %v, want %v", sent, tc.want)
			}
			if id := valueText(t, p.attributes(created)["id"]); id != "8" {
				t.Errorf("state: id = %s, want the rule 8", id)
			}
			if conditions, known := wafRuleProtocolConditions(t, p, created); !known || !slices.Equal(conditions, tc.want) {
				t.Errorf("state: conditions = %v (known = %t), want %v", conditions, known, tc.want)
			}

			// A refresh of the new rule leaves nothing to plan.
			refreshed := p.read(created)
			if names := p.changed(refreshed, p.plan(refreshed, config)); len(names) != 0 {
				t.Errorf("plan after a refresh of the new rule changes %v, want nothing", names)
			}
		})
	}

	// A subdomain that is only known after the plan counts as another one.
	for name, subdomain := range map[string]any{"another subdomain": "ALL-1", "a subdomain that is unknown at the plan": tftypes.UnknownValue} {
		t.Run("refuses to move a rule with conditions without a conditions block/"+name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, moved(wafRuleJSON(nil)))
			p := newProtocolResource(t, "myrasec_waf_rule", client)

			state := p.read(wafRuleProtocolValue(p.schema.ValueType(), seed))
			config := wafRuleProtocolValue(p.schema.ValueType(), blockless(map[string]any{"subdomain_name": subdomain}))
			plan, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(state), ProposedNewState: p.encode(p.proposed(state, config)), Config: p.encode(config),
			})
			if err != nil {
				t.Fatal(err)
			}

			const want = "Write the conditions into the configuration before the rule is moved"
			refused := slices.ContainsFunc(plan.Diagnostics, func(diagnostic *tfprotov5.Diagnostic) bool {
				return diagnostic.Severity == tfprotov5.DiagnosticSeverityError && strings.Contains(diagnostic.Summary+diagnostic.Detail, want)
			})
			if !refused {
				t.Errorf("plan diagnostics = %v, want an error that holds %q", plan.Diagnostics, want)
			}
			if routes := wafRuleRoutes(api); slices.Contains(routes, wafRuleDelete) || slices.Contains(routes, create) {
				t.Errorf("requests = %v, want neither a delete nor a create", routes)
			}
		})
	}

	// The plan of lifecyclePlan carries no configuration the way Terraform passes it, so
	// the provider cannot tell whether the conditions block is missing. Such a plan is not
	// refused.
	t.Run("does not refuse a plan it cannot judge", func(t *testing.T) {
		t.Parallel()
		changed, replacing := lifecyclePlan(t, resourceMyrasecWAFRule(), wafRuleState(nil, nil), blockless(map[string]any{"subdomain_name": "ALL-1"}))
		if !slices.Contains(changed, "subdomain_name") || !slices.Equal(replacing, []string{"subdomain_name"}) {
			t.Errorf("plan changes %v and replaces because of %v, want a new rule because of the subdomain", changed, replacing)
		}
	})
}

// TestWAFRuleDelete pins the destroy: the delete goes to the route of the rule, which names
// nothing but its ID, so the delete needs no other value of the state. A rule that is gone
// already is deleted, also when the API answers its delete with a server error: the lookup
// after a server error reads the subdomain and the domain of the state. Every other refusal
// keeps the rule in the state.
func TestWAFRuleDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
	}{
		{name: "deletes the rule by its route"},
		{name: "takes the ID of the resource for a state without rule_id", without: "rule_id"},
		{name: "does not need the dates of the state", state: map[string]string{"created": "yesterday", "modified": "yesterday", "expire_date": "tomorrow"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := wafRuleClient(t, map[string]lifecycleAnswer{wafRuleDelete: lifecycleData()})

			prior := wafRuleState(tc.state, nil)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, prior, nil)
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

	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the rule is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := wafRuleClient(t, map[string]lifecycleAnswer{
				wafRuleDelete: lifecycleRefusal(tc.status, tc.message),
				wafRuleList:   lifecycleData(),
			})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(nil, nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing rule failed: state=%v diags=%v", state, diags)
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

			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(nil, nil), nil)
			lifecycleWantError(t, diags, "Error deleting WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the rule 7", state)
			}
			if got := api.routes(); !slices.Contains(got, wafRuleDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
			// Only a server error makes the destroy look for the rule
			if looked := slices.Contains(api.routes(), wafRuleList); looked != (tc.status >= http.StatusInternalServerError) {
				t.Errorf("requests = %v: the lookup of the rule after HTTP %d is %v", api.routes(), tc.status, looked)
			}
		})
	}

	// The API answers the delete of a rule whose domain was deleted with a server error. After
	// a server error the destroy looks the rule up: a rule of a domain that no longer exists
	// is deleted. So is a rule the list of its subdomain no longer holds, when the API does
	// not know its ID either: a rule the list does not show can still exist on another
	// subdomain. The destroy then says with a warning on which ground it counts as done. A
	// lookup that fails proves nothing, the rule stays in the state with the error of the delete.
	const single = "GET /domain/waf-rules/7"
	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state, an empty value removes one
		state map[string]string
		// list answers the list of the rules, single the read of the rule by its ID and
		// lookup the search for the domain of a state without the ID of the domain
		list, single, lookup lifecycleAnswer
		// filter is the subdomain the list has to be asked for, without the trailing dot
		filter  string
		deleted bool
	}{
		{name: "the domain is gone", list: lifecycleGone, deleted: true},
		{name: "a rule of the whole domain that is gone", state: map[string]string{"subdomain_name": "ALL-1."}, list: lifecycleGone, filter: "ALL-1", deleted: true},
		{name: "neither the list nor the API holds the rule", list: lifecycleData(), single: lifecycleGone, deleted: true},
		{name: "the list holds other rules only", list: lifecycleData(wafRuleJSON(map[string]any{"id": 6})), single: lifecycleRefusal(http.StatusNotFound, "not found"), deleted: true},
		{
			name: "a state without the ID of the domain", state: map[string]string{"domain_id": ""},
			list: lifecycleData(), single: lifecycleGone, lookup: lifecycleData(map[string]any{"id": 42, "label": wafRuleSubdomain, "value": wafRuleSubdomain + ".", "domainName": "example.com"}),
			deleted: true,
		},
		{name: "the list holds the rule", list: lifecycleData(wafRuleJSON(nil))},
		{name: "the rule is on another subdomain", list: lifecycleData(), single: lifecycleData(wafRuleJSON(map[string]any{"subDomainName": "shop.example.com."}))},
		{name: "the rule cannot be read by its ID", list: lifecycleData(), single: lifecycleRefusal(http.StatusInternalServerError, "read failed")},
		{name: "the list is denied", list: lifecycleRefusal(http.StatusForbidden, "list denied")},
		{name: "the list fails as well", list: lifecycleRefusal(http.StatusInternalServerError, "list failed")},
		{name: "the domain of the state cannot be looked up", state: map[string]string{"domain_id": ""}, lookup: lifecycleRefusal(http.StatusForbidden, "lookup denied")},
	} {
		t.Run("server error on the delete/"+tc.name, func(t *testing.T) {
			t.Parallel()
			answers := map[string]lifecycleAnswer{wafRuleDelete: lifecycleRefusal(http.StatusInternalServerError, "An internal error occurred.")}
			for route, answer := range map[string]lifecycleAnswer{wafRuleList: tc.list, single: tc.single, lifecycleSubdomainList: tc.lookup} {
				if answer != nil {
					answers[route] = answer
				}
			}
			if tc.lookup != nil {
				wafRuleDomainLookup(answers)
				answers[lifecycleSubdomainList] = tc.lookup
			}
			api, client := wafRuleClient(t, answers)

			prior := wafRuleState(tc.state, nil)
			maps.DeleteFunc(prior.Attributes, func(_, value string) bool { return value == "" })
			state, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, prior, nil)
			if !tc.deleted {
				lifecycleWantError(t, diags, "Error deleting WAF rule", "An internal error occurred.")
				if state == nil || state.ID != "7" {
					t.Errorf("state = %v after a failed delete, want the rule 7", state)
				}
				return
			}

			if state != nil || len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find WAF rule" || !strings.Contains(diags[0].Detail, "An internal error occurred.") {
				t.Fatalf("the destroy of a rule the API no longer holds: state=%v diags=%v, want no state and one warning with the answer to the delete", state, diags)
			}
			filter := tc.filter
			if filter == "" {
				filter = wafRuleSubdomain
			}
			if got := api.last(wafRuleList).query.Get("subDomain"); strings.TrimSuffix(got, ".") != filter {
				t.Errorf("the lookup asked for the rules of %q, want those of %q", got, filter)
			}
			// The rule of a domain that is gone is not asked for by its ID
			if asked := slices.Contains(api.routes(), single); asked != (tc.single != nil) {
				t.Errorf("requests = %v: the read of the rule by its ID is %v", api.routes(), asked)
			}
		})
	}

	// The destroy of a replacement gets the private data of the plan of the new rule, from
	// which the SDK reads the new subdomain. The lookup after a server error still has to ask
	// for the rules of the subdomain in the state: the list of the new one never holds the
	// old rule.
	t.Run("server error on the delete of a replaced rule", func(t *testing.T) {
		t.Parallel()
		_, client := wafRuleClient(t, map[string]lifecycleAnswer{
			wafRuleDelete: lifecycleRefusal(http.StatusInternalServerError, "An internal error occurred."),
			wafRuleList: func(w http.ResponseWriter, r lifecycleRequest) {
				if got := strings.TrimSuffix(r.query.Get("subDomain"), "."); got != wafRuleSubdomain {
					t.Errorf("the list was asked for the rules of %q, want those of %s", got, wafRuleSubdomain)
					lifecycleData()(w, r)
					return
				}
				lifecycleData(wafRuleJSON(nil))(w, r)
			},
		})
		p := newProtocolResource(t, "myrasec_waf_rule", client)
		typ := p.schema.ValueType()
		none := tftypes.NewValue(typ, nil)
		state := p.read(wafRuleProtocolValue(typ, map[string]any{"id": "7", "subdomain_name": wafRuleSubdomain + ".", "domain_id": 1}))

		moved := wafRuleProtocolValue(typ, wafRuleConfig(map[string]any{"subdomain_name": "shop.example.com"}))
		plan, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(none), ProposedNewState: p.encode(moved), Config: p.encode(moved),
		})
		if err != nil || len(plan.Diagnostics) != 0 {
			t.Fatalf("plan of the new rule: %v, diagnostics = %v", err, plan.Diagnostics)
		}

		destroy, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(none), Config: p.encode(none), PlannedPrivate: plan.PlannedPrivate,
		})
		if err != nil {
			t.Fatal(err)
		}
		lifecycleWantProtocolError(t, destroy.Diagnostics, "Error deleting WAF rule")
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := wafRuleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecWAFRule(), client, wafRuleState(map[string]string{"id": "seven"}, nil), nil)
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
		if want := wafRuleState(nil, nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Fatalf("imported = %v, want %v", states, want.Attributes)
		}
		if planned, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), states[0], wafRuleConfig(nil)); len(planned) != 0 {
			t.Errorf("plan after the import changes %v, want nothing", planned)
		}
		// A configuration without a conditions block keeps the conditions of the import.
		blockless := wafRuleConfig(nil)
		delete(blockless, "conditions")
		if planned, _ := lifecyclePlan(t, resourceMyrasecWAFRule(), states[0], blockless); len(planned) != 0 {
			t.Errorf("plan after the import into a configuration without conditions changes %v, want nothing", planned)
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
		if want := wafRuleState(map[string]string{"subdomain_name": "ALL-1."}, nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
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
		{
			name:    "the list of the rules does not exist",
			answers: wafRuleDomainLookup(map[string]lifecycleAnswer{wafRuleList: lifecycleGone}),
			want:    "unable to find WAF rule for subdomain [www.example.com] with ID = [7]",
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

// wafRuleSortFixture describes the rules of a subdomain of a domain for the sort cases.
// The client always sends the sort of a rule, the API refuses a rule without one. The API
// answers every rule with the conditions and the actions of wafRuleJSON, which are the ones
// of the configuration.
//
// The rules are listed on the route of the domain. With the parameter subDomain the API
// lists the rules of that subdomain and no others, which are the siblings. Without a
// parameter it lists the rules of the general level of the domain only.
func wafRuleSortFixture(domain int, subdomain string, client func(*testing.T, map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API)) lifecycleSortFixture {
	path := fmt.Sprintf("/domain/%d/%s/waf-rules", domain, subdomain)
	return lifecycleSortFixture{
		resource: "myrasec_waf_rule", what: "WAF rule", first: 1, absent: -1,
		list: fmt.Sprintf("GET /domain/%d/waf-rules", domain), create: "POST " + path, item: path + "/%d", removal: "/domain/waf-rules/%d", current: "/domain/waf-rules/%d",
		filter:    map[string]string{"subDomain": subdomain + "."},
		context:   subdomainSortContext("waf_rule", domain, subdomain),
		client:    client,
		readsBack: true,
		route:     func(route string) string { return wafRuleRoute.ReplaceAllString(route, "$1$2") },
		config: func(n int) map[string]any {
			config := wafRuleConfig(map[string]any{"subdomain_name": subdomain, "name": fmt.Sprintf("rule %d", n)})
			delete(config, "sort")
			return config
		},
		stored: func(id int, body map[string]any) map[string]any {
			rule := wafRuleJSON(map[string]any{"subDomainName": subdomain + ".", "name": fmt.Sprintf("other %d", id)})
			for _, name := range []string{"name", "description", "logIdentifier", "direction", "sync", "processNext", "enabled"} {
				if value, sent := body[name]; sent {
					rule[name] = value
				}
			}
			delete(rule, "sort")
			return rule
		},
		change: "description", value: "changed",
	}
}

// TestWAFRuleSort pins the sort of a rule among the rules of its subdomain, see
// lifecycleSortCases. A general domain name stands for all subdomains of its domain and
// holds the ID of the domain, so no domain is looked up for it.
func TestWAFRuleSort(t *testing.T) {
	t.Parallel()

	lifecycleSortCases(t, func(domain int) lifecycleSortFixture {
		return wafRuleSortFixture(domain, fmt.Sprintf("ALL-%d", domain), wafRuleClient)
	})
	lifecycleSortSubdomainCases(t, wafRuleSortFixture(1, wafRuleSubdomain, func(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
		return wafRuleClient(t, wafRuleDomainLookup(answers))
	}))
}
