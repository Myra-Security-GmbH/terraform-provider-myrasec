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

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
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
// rule type of a rule of a tag, the conditions and the actions. Without blocks it holds the
// ones of tagWAFRuleJSON, which are those of wafRuleJSON. The template flag is the one of
// the configuration, the API is not asked for it.
func tagWAFRuleState(overrides map[string]string, blocks map[string][]map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "rule_id": "7", "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "rule_type": "tag", "tag_id": "3", "template": "false",
		"name": "block admin", "description": "keeps the admin area closed", "log_identifier": "admin",
		"direction": "in", "sort": "3", "sync": "true", "process_next": "false", "enabled": "true",
		"expire_date": "2027-01-01T12:00:00+01:00",
		"created":     "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)
	wafRuleBlocks(attributes, blocks)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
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
// tag, with the values the API sets. A refresh of the new rule leaves nothing to plan.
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
			// The API looks the name of a condition up without regard to case and to trailing
			// blanks and answers the stored name.
			name: "takes the stored name of a condition for the configured one",
			config: tagWAFRuleConfig(map[string]any{"conditions": []any{
				map[string]any{"name": "URL", "matching_type": "PREFIX", "value": "/admin"},
				map[string]any{"name": "Custom_Header ", "matching_type": "EXACT", "key": "X-Token", "value": "placeholder"},
			}}),
			body: map[string]any{
				"tagId": 3, "name": "block admin", "description": "keeps the admin area closed", "logIdentifier": "admin", "direction": "in",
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
			answer: tagWAFRuleJSON(nil),
			state:  tagWAFRuleState(nil, nil),
		},
		{
			// The sort has no default, a rule without one is placed behind the others.
			name:   "sends the defaults for the attributes the configuration leaves out",
			config: map[string]any{"tag_id": 3, "name": "log all", "direction": "in", "sort": 1, "actions": []any{map[string]any{"type": "log"}}},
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

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, nil, tc.config)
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
			if state == nil || !maps.Equal(state.Attributes, tc.state.Attributes) {
				t.Fatalf("state = %v, want %v", state, tc.state.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTagWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", replanned)
			}

			state, diags = resourceMyrasecTagWAFRule().RefreshWithoutUpgrade(context.Background(), state, client)
			if len(diags) != 0 || state == nil || !maps.Equal(state.Attributes, tc.state.Attributes) {
				t.Fatalf("state after a refresh = %v, diagnostics = %v, want %v", state, diags, tc.state.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTagWAFRule(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the refresh changes %v, want nothing", replanned)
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

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
			lifecycleWantError(t, diags, "Error creating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
		})
	}

	t.Run("the tag is not readable", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWAFRuleTag: lifecycleRefusal(http.StatusForbidden, "read denied")})

		state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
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

		state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
		lifecycleWantError(t, diags, "Error loading tag WAF rules", "server error")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
	})

	// Without the ID of the new rule nothing can be read or kept, so the create fails.
	for name, id := range map[string]int{"no ID": 0, "a negative ID": -1} {
		t.Run("the answer to the create holds "+name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleCreate: lifecycleData(tagWAFRuleJSON(map[string]any{"id": id}))}))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
			lifecycleWantError(t, diags, "API returned a WAF rule without a positive ID", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got := api.routes(); slices.Contains(got, tagWAFRuleList) {
				t.Errorf("requests = %v, want no read of the rules", got)
			}
		})
	}

	// The request created the rule, so the create keeps its ID next to the error: Terraform
	// then holds the resource as tainted and the next apply replaces it instead of creating a
	// second one. The read after the create asks for the tag and for its rules.
	for name, answers := range map[string]map[string]lifecycleAnswer{
		"is not listed":             {tagWAFRuleList: lifecycleData(other)},
		"is in a list that is gone": {tagWAFRuleList: lifecycleGone},
		// The create reads the tag first and finds it, the read after it does not.
		"belongs to a tag that is gone": {tagWAFRuleTag: lifecycleInTurn(tagWAFRuleAnswers(map[string]lifecycleAnswer{})[tagWAFRuleTag], lifecycleGone)},
	} {
		t.Run("the new rule "+name, func(t *testing.T) {
			t.Parallel()
			answers[tagWAFRuleCreate] = lifecycleData(tagWAFRuleJSON(nil))
			_, client := lifecycleClient(t, tagWAFRuleAnswers(answers))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, nil, tagWAFRuleConfig(nil))
			lifecycleWantError(t, diags, "created tag WAF rule 7 could not be found during read-back", "")
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v, want the rule 7 kept for the next run", state)
			}
		})
	}
}

// TestTagWAFRuleRead pins the refresh: it copes with a rule the API lists without dates. A
// rule that is not listed is dropped from the state with a warning, like one the API answers
// "does not exist" for. Every other API error keeps the state and fails the run.
func TestTagWAFRuleRead(t *testing.T) {
	t.Parallel()

	t.Run("reads a rule without dates", func(t *testing.T) {
		t.Parallel()
		rule := tagWAFRuleJSON(nil)
		for _, date := range []string{"created", "modified", "expireDate"} {
			delete(rule, date)
		}
		_, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecycleData(rule)}))

		state, diags := resourceMyrasecTagWAFRule().RefreshWithoutUpgrade(context.Background(), tagWAFRuleState(nil, nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := tagWAFRuleState(map[string]string{"created": "", "modified": "", "expire_date": ""}, nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("drops a rule that is not listed", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecycleData(tagWAFRuleJSON(map[string]any{"id": 6}))}))

		state, diags := resourceMyrasecTagWAFRule().RefreshWithoutUpgrade(context.Background(), tagWAFRuleState(nil, nil), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find tag WAF rule" || state != nil {
			t.Fatalf("missing rule was not dropped with a warning: state=%v diags=%v", state, diags)
		}
	})

	// The read asks for the tag and then for its rules. Either answers "does not exist" for
	// a tag that is gone.
	lifecycleGoneRead(t, resourceMyrasecTagWAFRule, lifecycleClient, func() *terraform.InstanceState { return tagWAFRuleState(nil, nil) }, func() map[string]lifecycleAnswer {
		return tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecycleData(tagWAFRuleJSON(nil))})
	},
		lifecycleReadRequest{name: "tag", route: tagWAFRuleTag, summary: "Error loading tag"},
		lifecycleReadRequest{name: "list", route: tagWAFRuleList, summary: "Error loading tag WAF rules"},
	)
}

// TestTagWAFRuleConditionForm pins that the plan of a rule of a tag takes the form in which
// the API stores the key or the value of a condition for the configured one, like the plan
// of a rule of a subdomain.
func TestTagWAFRuleConditionForm(t *testing.T) {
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
		{name: "name in another notation", condition: "URL ", stored: "url", value: "/admin", storedValue: "/admin"},
		{name: "another name", condition: "host", stored: "url", value: "/admin", storedValue: "/admin", want: []string{"conditions.0.name"}},
		{name: "countries with white space", condition: "country", value: "DE, AT", storedValue: "DE,AT"},
		{name: "countries with a no-break space", condition: "country", value: "DE,\u00a0AT", storedValue: "DE,AT", want: []string{"conditions.0.value"}},
		{name: "custom_header key with white space around it", condition: "custom_header", key: " X-Token ", storedKey: "X-Token", value: "yes", storedValue: "yes"},
		{name: "url with white space", condition: "url", value: "/a b", storedValue: "/ab", want: []string{"conditions.0.value"}},
		{name: "cookie key with white space around it", condition: "cookie", key: " session ", storedKey: "session", value: "yes", storedValue: "yes", want: []string{"conditions.0.key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stored := tc.stored
			if stored == "" {
				stored = tc.condition
			}
			state := tagWAFRuleState(nil, map[string][]map[string]string{
				"conditions": {{"condition_id": "71", "name": stored, "matching_type": "EXACT", "key": tc.storedKey, "value": tc.storedValue, "alias": "", "category": "", "available_phases": "1"}},
				"actions":    {{"available_phases": "1", "name": "Log", "type": "log", "custom_key": "", "value": ""}},
			})
			config := tagWAFRuleConfig(map[string]any{
				"conditions": []any{map[string]any{"name": tc.condition, "matching_type": "EXACT", "key": tc.key, "value": tc.value}},
				"actions":    []any{map[string]any{"type": "log"}},
			})

			if changed, _ := lifecyclePlan(t, resourceMyrasecTagWAFRule(), state, config); !slices.Equal(changed, tc.want) {
				t.Errorf("plan changes %v, want %v", changed, tc.want)
			}
		})
	}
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
			// The sort has no default. Without a configured one the update reads the value the
			// API holds first, see lifecycleSortCases.
			name:   "sends the defaults for the attributes the configuration leaves out",
			prior:  map[string]string{"expire_date": "", "process_next": "true", "enabled": "false"},
			config: map[string]any{"tag_id": 3, "name": "block admin", "direction": "in", "sort": 3, "actions": []any{map[string]any{"type": "block"}}},
			body: map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200", "tagId": 3,
				"name": "block admin", "description": "", "logIdentifier": "",
				"sort": 3, "sync": false, "processNext": false, "enabled": true,
				"conditions": []any{}, "actions": []any{map[string]any{"type": "block"}},
			},
			answer: map[string]any{
				"id": 7, "uuid": "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d", "ruleType": "tag", "template": false, "tagId": 3,
				"name": "block admin", "description": "", "logIdentifier": "", "direction": "in",
				"sort": 3, "sync": false, "processNext": false, "enabled": true,
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-03T09:00:00+0200",
				"conditions": []any{}, "actions": []any{map[string]any{"name": "Block", "type": "block", "availablePhases": 1}},
			},
			state: tagWAFRuleState(map[string]string{
				"description": "", "log_identifier": "", "sync": "false", "expire_date": "",
				"modified": "2026-10-03T09:00:00+02:00",
			}, map[string][]map[string]string{"actions": {{"available_phases": "1", "name": "Block", "type": "block", "custom_key": "", "value": ""}}}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, stored("2026-10-02T11:30:00+0200", tc.answer))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(tc.prior, nil), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{tagWAFRuleWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := tagWAFRuleBody(t, api.last(tagWAFRuleWrite).body, "id", "modified"), tagWAFRuleBody(t, tc.body, "id", "modified"); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}
			if state == nil || !maps.Equal(state.Attributes, tc.state.Attributes) {
				t.Fatalf("state = %v, want %v", state, tc.state.Attributes)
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

		state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), renamed)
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

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), renamed)
			lifecycleWantError(t, diags, "Error updating WAF rule", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the rule 7", state)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(map[string]string{"modified": "yesterday"}, nil), renamed)
		lifecycleWantError(t, diags, "Error building WAF rule", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(map[string]string{"id": "seven"}, nil), renamed)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagWAFRuleReplace pins that a rule does not move to another tag: Terraform replaces it.
// The replacement runs the way Terraform runs it by default: the old rule is destroyed and
// the new one is created under the other tag.
func TestTagWAFRuleReplace(t *testing.T) {
	t.Parallel()

	const create, list = "POST /tag/4/waf-rules", "GET /tag/4/waf-rules"
	created := tagWAFRuleJSON(map[string]any{"id": 8, "tagId": 4, "created": "2026-10-03T09:00:00+0200", "modified": "2026-10-03T09:00:00+0200"})
	tag := func(id int) lifecycleAnswer {
		return lifecycleData(map[string]any{
			"id": id, "name": "edge", "type": "WAF", "sort": 10, "global": false, "assignments": []any{},
			"created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200",
		})
	}
	// The API holds the rule 7 until it is deleted and the rule 8 once it is created. A rule
	// is listed with the rules of its tag.
	listed := map[string][]map[string]any{tagWAFRuleList: {tagWAFRuleJSON(nil)}}
	rules := func(route string) lifecycleAnswer {
		return func(w http.ResponseWriter, r lifecycleRequest) { lifecycleData(listed[route]...)(w, r) }
	}
	api, client := lifecycleClient(t, map[string]lifecycleAnswer{
		tagWAFRuleTag: tag(3), "GET /tags/4": tag(4),
		tagWAFRuleList: rules(tagWAFRuleList), list: rules(list),
		tagWAFRuleDelete: func(w http.ResponseWriter, r lifecycleRequest) {
			listed[tagWAFRuleList] = nil
			lifecycleData()(w, r)
		},
		create: func(w http.ResponseWriter, r lifecycleRequest) {
			listed[list] = []map[string]any{created}
			lifecycleData(created)(w, r)
		},
	})
	p := newProtocolResource(t, "myrasec_tag_waf_rule", client)

	state := p.read(wafRuleProtocolValue(p.schema.ValueType(), map[string]any{"id": "7", "tag_id": 3}))
	config := wafRuleProtocolValue(p.schema.ValueType(), tagWAFRuleConfig(map[string]any{"tag_id": 4}))
	replaced := wafRuleReplace(t, p, state, config, "tag_id")

	routes := api.routes()
	if deleted, sent := slices.Index(routes, tagWAFRuleDelete), slices.Index(routes, create); deleted < 0 || sent < deleted {
		t.Fatalf("requests = %v, want the delete of the rule 7 and then the create", routes)
	}
	if body := api.last(create).body; body["tagId"] != float64(4) {
		t.Errorf("create body: tagId = %v, want 4", body["tagId"])
	}
	if id := valueText(t, p.attributes(replaced)["id"]); id != "8" {
		t.Errorf("state: id = %s, want the rule 8", id)
	}

	// A refresh of the new rule leaves nothing to plan.
	refreshed := p.read(replaced)
	if names := p.changed(refreshed, p.plan(refreshed, config)); len(names) != 0 {
		t.Errorf("plan after a refresh of the new rule changes %v, want nothing", names)
	}
}

// TestTagWAFRuleDelete pins the destroy: the delete goes to the route of the rule, which
// names the tag and the ID, so the destroy needs no other value of the state. A rule that
// is gone already is deleted, every other refusal keeps the rule in the state.
func TestTagWAFRuleDelete(t *testing.T) {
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
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWAFRuleDelete: lifecycleData()})

			prior := tagWAFRuleState(tc.state, nil)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, prior, nil)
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

	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the rule is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{
				tagWAFRuleDelete: lifecycleRefusal(tc.status, tc.message),
				tagWAFRuleList:   lifecycleData(),
			}))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), nil)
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
			api, client := lifecycleClient(t, tagWAFRuleAnswers(map[string]lifecycleAnswer{
				tagWAFRuleDelete: lifecycleRefusal(tc.status, tc.message),
				tagWAFRuleList:   lifecycleData(tagWAFRuleJSON(nil)),
			}))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(nil, nil), nil)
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

		_, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, tagWAFRuleState(map[string]string{"id": "seven"}, nil), nil)
		lifecycleWantError(t, diags, "Error parsing WAF rule ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	// The route of the delete names the tag, so a state without it cannot be destroyed.
	t.Run("the state holds no tag", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		prior := tagWAFRuleState(nil, nil)
		delete(prior.Attributes, "tag_id")
		state, diags := lifecycleApplyWritten(t, resourceMyrasecTagWAFRule(), client, prior, nil)
		lifecycleWantError(t, diags, "Error parsing resource information", "[tag_id] is not set")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the rule 7", state)
		}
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
		want := tagWAFRuleState(nil, nil).Attributes
		delete(want, "template")
		return want
	}

	t.Run("takes the listed rule with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "3:7", tagWAFRuleAnswers(map[string]lifecycleAnswer{tagWAFRuleList: lifecycleData(other, tagWAFRuleJSON(nil))}))
		if err != nil {
			t.Fatal(err)
		}
		if want := imported(); len(states) != 1 || !maps.Equal(states[0].Attributes, want) {
			t.Fatalf("imported = %v, want %v", states, want)
		}
		// The template flag of the plan is not asserted.
		planned, _ := lifecyclePlan(t, resourceMyrasecTagWAFRule(), states[0], tagWAFRuleConfig(nil))
		if planned = slices.DeleteFunc(planned, func(name string) bool { return name == "template" }); len(planned) != 0 {
			t.Errorf("plan after the import changes %v, want nothing", planned)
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

	for _, tc := range []struct {
		name    string
		answers map[string]lifecycleAnswer
		want    string
	}{
		{name: "the list of the rules is refused", answers: map[string]lifecycleAnswer{tagWAFRuleList: lifecycleRefusal(http.StatusForbidden, "read denied")}, want: "read denied"},
		{name: "the list of the rules does not exist", answers: map[string]lifecycleAnswer{tagWAFRuleList: lifecycleGone}, want: "the imported resource does not exist"},
		{name: "the tag does not exist", answers: map[string]lifecycleAnswer{tagWAFRuleTag: lifecycleGone}, want: "the imported resource does not exist"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "3:7", tagWAFRuleAnswers(tc.answers))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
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

// TestTagWAFRuleSort pins the sort of a rule among the rules of its tag, see
// lifecycleSortCases. The client always sends the sort of a rule, the API refuses a rule
// without one. The API answers every rule with the conditions and the actions of
// tagWAFRuleJSON, which are the ones of the configuration.
func TestTagWAFRuleSort(t *testing.T) {
	t.Parallel()

	lifecycleSortCases(t, func(tag int) lifecycleSortFixture {
		path := fmt.Sprintf("/tag/%d/waf-rules", tag)
		return lifecycleSortFixture{
			resource: "myrasec_tag_waf_rule", what: "tag WAF rule", first: 1, absent: -1,
			list: "GET " + path, create: "POST " + path, item: path + "/%d", removal: path + "/%d", current: path + "/%d",
			context:   tagSortContext("tag_waf_rule", tag),
			readsBack: true,
			client: func(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
				answers[fmt.Sprintf("GET /tags/%d", tag)] = lifecycleData(map[string]any{
					"id": tag, "name": "edge", "type": "WAF", "sort": 10, "global": false, "assignments": []any{},
					"created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200",
				})
				return lifecycleClient(t, answers)
			},
			config: func(n int) map[string]any {
				config := tagWAFRuleConfig(map[string]any{"tag_id": tag, "name": fmt.Sprintf("rule %d", n)})
				delete(config, "sort")
				return config
			},
			stored: func(id int, body map[string]any) map[string]any {
				rule := tagWAFRuleJSON(map[string]any{"tagId": tag, "name": fmt.Sprintf("other %d", id)})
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
	})
}
