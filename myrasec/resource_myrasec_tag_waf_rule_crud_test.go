package myrasec

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	tagWAFRuleTag    = "GET /tags/3"
	tagWAFRuleCreate = "POST /tag/3/waf-rules"
	tagWAFRuleList   = "GET /tag/3/waf-rules"
	tagWAFRuleWrite  = "PUT /tag/3/waf-rules/7"
	tagWAFRuleDelete = "DELETE /tag/3/waf-rules/7"
)

// tagWAFRuleJSON is the rule 7 of the tag 3 the way the API answers it, in the list of the
// rules and after a write: with the names and phases of its actions and with the ID, the
// alias and the category of each condition. A key or a value that is not set is missing.
// The API writes the offset of a date without the colon.
func tagWAFRuleJSON(overrides map[string]any) map[string]any {
	rule := map[string]any{
		"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "tag", "template": false, "tagId": 3,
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

// tagWAFRuleState is the state a read of tagWAFRuleJSON writes: the dates in RFC3339, the
// conditions and the actions. Without blocks it holds the ones of tagWAFRuleJSON. The
// template flag is the one of the configuration, the API is not asked for it.
func tagWAFRuleState(overrides map[string]string, blocks map[string][]map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "rule_id": "7", "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "tag_id": "3", "template": "false",
		"name": "block admin", "description": "keeps the admin area closed", "log_identifier": "admin",
		"direction": "in", "sort": "3", "sync": "true", "process_next": "false", "enabled": "true",
		"expire_date": "2027-01-01T12:00:00+01:00",
		"created":     "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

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

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// tagWAFRuleAttributes returns the attributes of a state without rule_type, which is not
// asserted.
func tagWAFRuleAttributes(state *terraform.InstanceState) map[string]string {
	attributes := maps.Clone(state.Attributes)
	delete(attributes, "rule_type")
	return attributes
}

func tagWAFRuleConfig(overrides map[string]any) map[string]any {
	config := map[string]any{
		"tag_id": 3, "name": "block admin", "description": "keeps the admin area closed",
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

// tagWAFRuleAnswers adds the answer to the read of the tag 3, a tag for WAF rules.
func tagWAFRuleAnswers(answers map[string]lifecycleAnswer) map[string]lifecycleAnswer {
	if _, ok := answers[tagWAFRuleTag]; !ok {
		answers[tagWAFRuleTag] = lifecycleData(map[string]any{
			"id": 3, "name": "edge", "type": "WAF", "sort": 10, "global": false, "assignments": []any{},
			"created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200",
		})
	}
	return answers
}

// tagWAFRuleBody renders what the API reads from the body of a write like wafRuleBody does
// for the rule of a subdomain, with the tag of the rule.
func tagWAFRuleBody(t *testing.T, body map[string]any, names ...string) string {
	t.Helper()
	return wafRuleBody(t, body, append([]string{"tagId"}, names...)...)
}

// TestTagWAFRuleCreate pins the create: the rule is sent to the route of the tag with its
// conditions and actions and the state takes the rule from the list of the rules of the
// tag, with the values the API sets.
func TestTagWAFRuleCreate(t *testing.T) {
	t.Parallel()

	other := tagWAFRuleJSON(map[string]any{"id": 6, "name": "other", "sort": 2})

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
			name:   "sends every configured attribute but the template flag",
			config: tagWAFRuleConfig(map[string]any{"template": true}),
			body: map[string]any{
				"tagId": 3, "name": "block admin", "description": "keeps the admin area closed", "logIdentifier": "admin", "direction": "in",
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
			answer: tagWAFRuleJSON(nil),
			state:  tagWAFRuleState(map[string]string{"template": "true"}, nil),
		},
		{
			name:   "sends the defaults for the attributes the configuration leaves out",
			config: map[string]any{"tag_id": 3, "name": "log all", "direction": "in", "actions": []any{map[string]any{"type": "log"}}},
			body: map[string]any{
				"tagId": 3, "name": "log all", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"conditions": []any{}, "actions": []any{map[string]any{"type": "log"}},
			},
			answer: map[string]any{
				"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "tag", "template": false, "tagId": 3,
				"name": "log all", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
				"conditions": []any{}, "actions": []any{map[string]any{"name": "Log", "type": "log", "availablePhases": 1}},
			},
			state: tagWAFRuleState(map[string]string{
				"name": "log all", "description": "", "log_identifier": "", "sort": "1", "sync": "false", "expire_date": "",
			}, map[string][]map[string]string{"actions": {{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""}}}),
		},
		{
			// A rule for responses has the direction "out". The API takes only conditions and
			// actions for it that are available after the origin.
			name: "creates a rule for responses",
			config: tagWAFRuleConfig(map[string]any{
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
				"tagId": 3, "name": "mark pages", "description": "marks the pages of the shop", "logIdentifier": "pages", "direction": "out",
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
			answer: tagWAFRuleJSON(map[string]any{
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
			state: tagWAFRuleState(map[string]string{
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
			api, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{
				tagWAFRuleCreate: lifecycleData(tc.answer),
				tagWAFRuleList:   lifecycleData(other, tc.answer),
			}))

			state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, nil, tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			body := api.last(tagWAFRuleCreate).body
			if got, want := tagWAFRuleBody(t, body, "direction"), tagWAFRuleBody(t, tc.body, "direction"); got != want {
				t.Errorf("create body = %s, want %s", got, want)
			}
			// The API takes a rule with the template flag for a template in place of the rule
			// of a tag, so the flag of the configuration is not sent.
			if _, sent := body["template"]; sent {
				t.Errorf("create body = %v, want it without the template flag", body)
			}
			if want := tagWAFRuleAttributes(tc.state); state == nil || !maps.Equal(tagWAFRuleAttributes(state), want) {
				t.Fatalf("state = %v, want %v", state, want)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTagWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", replanned)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value should not be blank."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleCreate: lifecycleRefusal(tc.status, tc.message)}))

			state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
			lifecycleWantError(t, diags, "Error creating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
		})
	}

	t.Run("the tag is not readable", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWAFRuleTag: lifecycleRefusal(http.StatusForbidden, "read denied")})

		state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
		lifecycleWantError(t, diags, "Error fetching tag for given ID", "read denied")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
	})

	// The rule exists once the create is answered, so the state keeps its ID when the list
	// of the rules cannot be read.
	t.Run("the new rule is not readable", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{
			tagWAFRuleCreate: lifecycleData(tagWAFRuleJSON(nil)),
			tagWAFRuleList:   lifecycleRefusal(http.StatusInternalServerError, "server error"),
		}))

		state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
		lifecycleWantError(t, diags, "Error loading tag WAF rules", "server error")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
	})
}

// TestTagWAFRuleUpdate pins the update: it goes to the route of the rule with the ID and the
// modified date of the state, which the API takes for the version the update is based on.
// The state takes the rule of the answer.
func TestTagWAFRuleUpdate(t *testing.T) {
	t.Parallel()

	// stored are the answers of an API that holds the rule 7. Like the API it refuses an
	// update that is not based on its version of the rule. It answers one it accepts with
	// the passed rule.
	stored := func(modified string, answer map[string]any) map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{
			tagWAFRuleWrite: func(w http.ResponseWriter, r lifecycleRequest) {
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
			config: tagWAFRuleConfig(map[string]any{
				"name": "watch admin", "description": "watches the admin area", "log_identifier": "admin-log",
				"sort": 4, "sync": false, "process_next": true, "enabled": false, "expire_date": "2027-06-01T00:00:00+02:00",
				"conditions": []any{map[string]any{"name": "url", "matching_type": "EXACT", "value": "/admin/login"}},
				"actions":    []any{map[string]any{"type": "log"}, map[string]any{"type": "remove_header", "value": "X-Checked"}},
			}),
			body: map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200", "tagId": 3,
				"name": "watch admin", "description": "watches the admin area", "logIdentifier": "admin-log",
				"sort": 4, "sync": false, "processNext": true, "enabled": false, "expireDate": "2027-06-01T00:00:00+0200",
				"conditions": []any{map[string]any{"name": "url", "matchingType": "EXACT", "value": "/admin/login"}},
				"actions":    []any{map[string]any{"type": "log"}, map[string]any{"type": "remove_header", "value": "X-Checked"}},
			},
			answer: tagWAFRuleJSON(map[string]any{
				"name": "watch admin", "description": "watches the admin area", "logIdentifier": "admin-log",
				"sort": 4, "sync": false, "processNext": true, "enabled": false, "expireDate": "2027-06-01T00:00:00+0200",
				"modified":   "2026-10-03T09:00:00+0200",
				"conditions": []any{map[string]any{"id": 73, "name": "url", "matchingType": "EXACT", "value": "/admin/login", "alias": "Url", "category": "URL", "availablePhases": 1}},
				"actions": []any{
					map[string]any{"name": "Log", "type": "log", "availablePhases": 1},
					map[string]any{"name": "Remove header", "type": "remove_header", "availablePhases": 3, "value": "X-Checked"},
				},
			}),
			state: tagWAFRuleState(map[string]string{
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
			name:   "sends the defaults for the attributes the configuration leaves out",
			prior:  map[string]string{"expire_date": "", "process_next": "true", "enabled": "false"},
			config: map[string]any{"tag_id": 3, "name": "block admin", "direction": "in", "actions": []any{map[string]any{"type": "block"}}},
			body: map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200", "tagId": 3,
				"name": "block admin", "description": "", "logIdentifier": "",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"conditions": []any{}, "actions": []any{map[string]any{"type": "block"}},
			},
			answer: map[string]any{
				"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "tag", "template": false, "tagId": 3,
				"name": "block admin", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 1, "sync": false, "processNext": false, "enabled": true,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-03T09:00:00+0200",
				"conditions": []any{}, "actions": []any{map[string]any{"name": "Block", "type": "block", "availablePhases": 1}},
			},
			state: tagWAFRuleState(map[string]string{
				"description": "", "log_identifier": "", "sort": "1", "sync": "false", "expire_date": "",
				"modified": "2026-10-03T09:00:00+02:00",
			}, map[string][]map[string]string{"actions": {{"available_phases": "1", "name": "Block", "type": "block", "custom_key": "", "value": ""}}}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, stored("2026-10-02T11:30:00+0200", tc.answer))

			state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(tc.prior, nil), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{tagWAFRuleWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := tagWAFRuleBody(t, api.last(tagWAFRuleWrite).body, "id", "modified"), tagWAFRuleBody(t, tc.body, "id", "modified"); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}
			if want := tagWAFRuleAttributes(tc.state); state == nil || !maps.Equal(tagWAFRuleAttributes(state), want) {
				t.Fatalf("state = %v, want %v", state, want)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTagWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	renamed := tagWAFRuleConfig(map[string]any{"name": "renamed"})

	// The rule was changed after the last refresh, so the API holds a newer version than the
	// state and refuses the update.
	t.Run("the rule was changed in the meantime", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, stored("2026-10-02T12:00:00+0200", tagWAFRuleJSON(nil)))

		state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), renamed)
		lifecycleWantError(t, diags, "Error updating WAF rule", staleMessage)
		if modified := api.last(tagWAFRuleWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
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
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWAFRuleWrite: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), renamed)
			lifecycleWantError(t, diags, "Error updating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the rule 7", state)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(map[string]string{"modified": "yesterday"}, nil), renamed)
		lifecycleWantError(t, diags, "Error building WAF rule", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(map[string]string{"id": "seven"}, nil), renamed)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagWAFRuleReplace pins that a rule does not move to another tag: the plan replaces it.
func TestTagWAFRuleReplace(t *testing.T) {
	t.Parallel()

	changed, replacing := lifecyclePlan(t, resourceMyrasecTagWAFRule(), tagWAFRuleState(nil, nil), tagWAFRuleConfig(map[string]any{"tag_id": 4}))
	if !slices.Contains(changed, "tag_id") || !slices.Equal(replacing, []string{"tag_id"}) {
		t.Errorf("plan changes %v and replaces because of %v, want a new rule because of the tag", changed, replacing)
	}
}

// TestTagWAFRuleDelete pins the destroy: the delete goes to the route of the rule, which
// names the tag and the ID. A refused delete keeps the rule in the state.
func TestTagWAFRuleDelete(t *testing.T) {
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
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWAFRuleDelete: lifecycleData()})

			prior := tagWAFRuleState(nil, nil)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{tagWAFRuleDelete}; !slices.Equal(got, want) {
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
			api, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{
				tagWAFRuleDelete: lifecycleRefusal(tc.status, tc.message),
				tagWAFRuleList:   lifecycleData(tagWAFRuleJSON(nil)),
			}))

			state, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), nil)
			lifecycleWantError(t, diags, "Error deleting WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the rule 7", state)
			}
			if got := api.routes(); !slices.Contains(got, tagWAFRuleDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(map[string]string{"id": "seven"}, nil), nil)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagWAFRuleImport pins the import. The ID names the tag and the rule, which is taken
// from the list of the rules of the tag.
func TestTagWAFRuleImport(t *testing.T) {
	t.Parallel()

	other := tagWAFRuleJSON(map[string]any{"id": 6, "name": "other", "sort": 2})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecTagWAFRule(), client, id)
		return api, states, err
	}
	// imported is the state of an import: the rule without the template flag, which only a
	// configuration sets.
	imported := func() map[string]string {
		want := tagWAFRuleAttributes(tagWAFRuleState(nil, nil))
		delete(want, "template")
		return want
	}

	t.Run("takes the listed rule with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "3:7", tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecycleData(other, tagWAFRuleJSON(nil))}))
		if err != nil {
			t.Fatal(err)
		}
		if want := imported(); len(states) != 1 || !maps.Equal(tagWAFRuleAttributes(states[0]), want) {
			t.Errorf("imported = %v, want %v", states, want)
		}
	})

	t.Run("finds the rule on the second page of the list", func(t *testing.T) {
		t.Parallel()
		rows := make([]map[string]any, listPageSize, listPageSize+1)
		for i := range rows {
			rows[i] = map[string]any{
				"id": 100 + i, "name": "other", "direction": "in", "ruleType": "tag", "tagId": 3,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200", "conditions": []any{}, "actions": []any{},
			}
		}
		_, states, err := run(t, "3:7", tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecyclePages(append(rows, tagWAFRuleJSON(nil)))}))
		if err != nil {
			t.Fatal(err)
		}
		if len(states) != 1 || states[0].Attributes["name"] != "block admin" {
			t.Errorf("imported = %v, want the rule 7", states)
		}
	})

	for _, tc := range []struct {
		id, want string
	}{
		{id: "", want: "error parsing tag WAF rule ID"},
		{id: "7", want: "error parsing tag WAF rule ID"},
		{id: ":7", want: "error parsing tag WAF rule ID"},
		{id: "3:", want: "error parsing tag WAF rule ID"},
		{id: "3:seven", want: "error parsing tag WAF rule ID"},
		{id: "3:7:8", want: "error parsing tag WAF rule ID"},
		{id: "three:7", want: "unable to convert tagID to int"},
	} {
		t.Run("malformed ID "+strconv.Quote(tc.id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, tc.id, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	t.Run("the list of the rules is refused", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "3:7", tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecycleRefusal(http.StatusForbidden, "read denied")}))
		if err == nil || !strings.Contains(err.Error(), "read denied") {
			t.Errorf("error = %v, want one that holds %q", err, "read denied")
		}
		if len(states) != 0 {
			t.Errorf("imported = %v with the error, want nothing", states)
		}
	})
}

// TestTagWAFRulePlanValidation pins that the plan of a rule of a tag checks its actions and
// conditions like the plan of a rule of a subdomain.
func TestTagWAFRulePlanValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// config overwrites attributes of a rule for requests that logs them
		config map[string]any
		// want is the error of the plan, empty for a plan without one
		want string
	}{
		{name: "an action that is allowed", config: nil},
		{
			name:   "an action that is not allowed on a response",
			config: map[string]any{"direction": "out", "actions": []any{map[string]any{"type": "block"}}},
			want:   "action type `block` is not allowed on direction `out`",
		},
		{
			name:   "a condition without the key it needs",
			config: map[string]any{"conditions": []any{map[string]any{"name": "cookie", "matching_type": "EXACT", "value": "yes"}}},
			want:   "key is required for condition cookie",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := map[string]any{"tag_id": 3, "name": "rule", "direction": "in", "actions": []any{map[string]any{"type": "log"}}}
			maps.Copy(config, tc.config)

			_, err := resourceMyrasecTagWAFRule().Diff(context.Background(), nil, terraform.NewResourceConfigRaw(config), nil)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("plan failed: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("plan error = %v, want one that holds %q", err, tc.want)
			}
		})
	}
}
