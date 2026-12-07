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
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	tagCreate = "POST /tags"
	tagSingle = "GET /tags/7"
	tagWrite  = "PUT /tags/7"
	tagDelete = "DELETE /tags/7"
)

// tagAssigned is an assignment of a tag the way the API answers it. The API writes the
// subdomain of an assignment with the trailing dot and names it in the title without. The
// assignment of a domain has the name of the domain for its title and no subdomain.
func tagAssigned(id int, kind, name string) map[string]any {
	assignment := map[string]any{
		"id": id, "type": kind, "title": name,
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:00:00+0200",
	}
	if kind == "SUBDOMAIN" {
		assignment["subDomainName"] = name + "."
	}
	return assignment
}

// tagAnswer is the tag 7 the way the API answers a create, an update and the read of a
// single tag: with its assignments, here the subdomain www.example.com and the domain
// example.com. The API writes the offset of a date without the colon.
func tagAnswer(overrides map[string]any) map[string]any {
	tag := map[string]any{
		"id": 7, "name": "edge", "type": "WAF", "sort": 30, "global": false, "comment": "rules of the edge",
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
		"assignments": []any{tagAssigned(31, "SUBDOMAIN", "www.example.com"), tagAssigned(32, "DOMAIN", "example.com")},
	}
	maps.Copy(tag, overrides)
	return tag
}

// tagState is the state a read of tagAnswer writes: the dates in RFC3339 and the
// assignments. Without assignments it holds the two of tagAnswer. An assignment is passed
// the way the API answers it.
func tagState(overrides map[string]string, assignments ...map[string]any) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "tag_id": "7", "name": "edge", "type": "WAF", "sort": "30", "global": "false", "comment": "rules of the edge",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	if assignments == nil {
		assignments = []map[string]any{tagAssigned(31, "SUBDOMAIN", "www.example.com"), tagAssigned(32, "DOMAIN", "example.com")}
	}
	attributes["assignments.#"] = strconv.Itoa(len(assignments))
	for _, assignment := range assignments {
		// The state names the domain of an assignment in subdomain_name as well.
		name, ok := assignment["subDomainName"].(string)
		if !ok {
			name = assignment["title"].(string)
		}
		// The assignments are a set, the state addresses each by the hash of its type and
		// name, which the set function of the resource computes.
		hash := resourceMyrasecTag().Schema["assignments"].Set(map[string]any{"type": assignment["type"], "subdomain_name": name})
		prefix := fmt.Sprintf("assignments.%d.", max(hash, -hash))
		attributes[prefix+"id"] = strconv.Itoa(assignment["id"].(int))
		attributes[prefix+"type"] = assignment["type"].(string)
		attributes[prefix+"title"] = assignment["title"].(string)
		attributes[prefix+"subdomain_name"] = name
		attributes[prefix+"created"] = "2026-10-01T10:00:00+02:00"
		attributes[prefix+"modified"] = "2026-10-01T10:00:00+02:00"
	}

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// tagDates sets every date of a state, the ones of the tag and the ones of its assignments.
func tagDates(state *terraform.InstanceState, date string) *terraform.InstanceState {
	for name := range state.Attributes {
		if name == "created" || name == "modified" || strings.HasSuffix(name, ".created") || strings.HasSuffix(name, ".modified") {
			state.Attributes[name] = date
		}
	}
	return state
}

// tagBody renders what the API reads from the body of a write: the name, the sort, the
// comment, the flag for a tag of all organizations, the named values and for each assignment
// the ID, the type and the name, which is the title for a domain and the subdomain in either
// notation for a subdomain. A body without a comment is one with an empty comment and one
// without the flag is one that does not set it. Without a sort the API chooses one, so a
// missing sort stays missing. The assignments are a set, their order in the body says
// nothing.
func tagBody(t *testing.T, body map[string]any, names ...string) string {
	t.Helper()
	read := map[string]any{"comment": "", "global": false}
	for _, name := range append([]string{"name", "sort", "comment", "global"}, names...) {
		if value, ok := body[name]; ok {
			read[name] = value
		}
	}

	// A tag without assignments is sent with an empty list.
	sent, ok := body["assignments"].([]any)
	if !ok {
		t.Errorf("body holds no list of assignments: %v", body["assignments"])
	}
	assignments := []string{}
	for _, entry := range sent {
		assignment := entry.(map[string]any)
		name := assignment["title"]
		if assignment["type"] == "SUBDOMAIN" {
			name = myrasec.RemoveTrailingDot(assignment["subDomainName"].(string))
		}
		assignments = append(assignments, fmt.Sprintf("%v %v %v", assignment["id"], assignment["type"], name))
	}
	slices.Sort(assignments)
	read["assignments"] = assignments

	return lifecycleText(t, read)
}

// tagProtocolAssignments builds assignments of the tag resource for the protocol. An
// assignment of a configuration names the type and the subdomain or domain, its computed
// attributes are null. An assignment of a state is passed the way the API answers it.
func tagProtocolAssignments(p *protocolResource, assignments ...map[string]any) []tftypes.Value {
	element := p.schema.ValueType().(tftypes.Object).AttributeTypes["assignments"].(tftypes.Set).ElementType.(tftypes.Object)

	values := make([]tftypes.Value, len(assignments))
	for i, assignment := range assignments {
		attributes := assignment
		if id, stored := assignment["id"]; stored {
			// The state names the domain of an assignment in subdomain_name as well.
			name, ok := assignment["subDomainName"]
			if !ok {
				name = assignment["title"]
			}
			attributes = map[string]any{
				"id": id, "type": assignment["type"], "title": assignment["title"], "subdomain_name": name,
				"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-01T10:00:00+02:00",
			}
		}

		object := make(map[string]tftypes.Value, len(element.AttributeTypes))
		for name, attributeType := range element.AttributeTypes {
			object[name] = tftypes.NewValue(attributeType, attributes[name])
		}
		values[i] = tftypes.NewValue(element, object)
	}
	return values
}

// tagProtocolState is tagState as a value of the protocol.
func tagProtocolState(p *protocolResource, overrides map[string]any, assignments ...map[string]any) tftypes.Value {
	values := map[string]any{
		"id": "7", "tag_id": 7, "name": "edge", "type": "WAF", "sort": 30, "global": false, "comment": "rules of the edge",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(values, overrides)

	if assignments == nil {
		assignments = []map[string]any{tagAssigned(31, "SUBDOMAIN", "www.example.com"), tagAssigned(32, "DOMAIN", "example.com")}
	}
	values["assignments"] = tagProtocolAssignments(p, assignments...)

	return p.object(values)
}

// TestTagCreate pins the create: the tag is sent with its assignments and the state takes
// the tag the API returns for the new ID, with the values the API sets. The creates that
// succeed run over the protocol, where the create sees the configuration the way Terraform
// passes it.
func TestTagCreate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// config is the configuration without its assignments
		config      map[string]any
		assignments []map[string]any
		// body is what the API reads from the body of the create
		body map[string]any
		// answer is the tag the API answers. state overwrites attributes of the state of
		// tagAnswer and stored are the assignments of the state.
		answer map[string]any
		state  map[string]any
		stored []map[string]any
	}{
		{
			name:   "sends every configured attribute",
			config: map[string]any{"name": "edge", "type": "WAF", "sort": 30, "comment": "rules of the edge"},
			assignments: []map[string]any{
				{"type": "SUBDOMAIN", "subdomain_name": "www.example.com"},
				{"type": "DOMAIN", "subdomain_name": "example.com"},
			},
			body: map[string]any{"name": "edge", "type": "WAF", "sort": 30, "comment": "rules of the edge", "assignments": []any{
				map[string]any{"type": "SUBDOMAIN", "subDomainName": "www.example.com"},
				map[string]any{"type": "DOMAIN", "title": "example.com"},
			}},
			answer: tagAnswer(nil),
		},
		{
			// The API only knows the types of an assignment in upper case and answers them
			// that way. The plan after the create takes both for the same assignment.
			name:   "sends the type of an assignment in upper case",
			config: map[string]any{"name": "edge", "type": "WAF", "sort": 30, "comment": "rules of the edge"},
			assignments: []map[string]any{
				{"type": "subdomain", "subdomain_name": "www.example.com"},
				{"type": "Domain", "subdomain_name": "example.com"},
			},
			body: map[string]any{"name": "edge", "type": "WAF", "sort": 30, "comment": "rules of the edge", "assignments": []any{
				map[string]any{"type": "SUBDOMAIN", "subDomainName": "www.example.com"},
				map[string]any{"type": "DOMAIN", "title": "example.com"},
			}},
			answer: tagAnswer(nil),
		},
		{
			// Without a sort in the body the API puts the tag behind the last one.
			name:   "leaves the sort to the API and sends no assignment",
			config: map[string]any{"name": "edge", "type": "CACHE"},
			body:   map[string]any{"name": "edge", "type": "CACHE", "assignments": []any{}},
			answer: map[string]any{
				"id": 7, "name": "edge", "type": "CACHE", "sort": 40, "global": false, "assignments": []any{},
				"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
			},
			state:  map[string]any{"type": "CACHE", "sort": 40, "comment": ""},
			stored: []map[string]any{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCreate: lifecycleData(tc.answer), tagSingle: lifecycleData(tc.answer)})
			p := newProtocolResource(t, "myrasec_tag", client)

			values := maps.Clone(tc.config)
			values["assignments"] = tagProtocolAssignments(p, tc.assignments...)
			none, config := tftypes.NewValue(p.schema.ValueType(), nil), p.object(values)
			state := p.apply(none, p.plan(none, config), config)

			if got, want := tagBody(t, api.last(tagCreate).body, "type"), tagBody(t, tc.body, "type"); got != want {
				t.Errorf("create body = %s, want %s", got, want)
			}
			if names := p.changed(tagProtocolState(p, tc.state, tc.stored...), state); len(names) != 0 {
				t.Fatalf("state differs in %v: %v", names, state)
			}
			if names := p.changed(state, p.plan(state, config)); len(names) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", names)
			}
		})
	}

	config := map[string]any{"name": "edge", "type": "WAF"}

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value should not be blank."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCreate: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, nil, config)
			lifecycleWantError(t, diags, "Error creating tag", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := api.routes(), []string{tagCreate}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The tag exists once the create is answered, so the state keeps its ID when the read of
	// the new tag fails.
	t.Run("the new tag is not readable", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			tagCreate: lifecycleData(tagAnswer(nil)),
			tagSingle: lifecycleRefusal(http.StatusInternalServerError, "server error"),
		})

		state, diags := lifecycleApply(t, resourceMyrasecTag(), client, nil, config)
		lifecycleWantError(t, diags, "Error loading tag", "server error")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the tag 7", state)
		}
	})

	// Without the ID of the new tag nothing can be read or kept, so the create fails.
	for name, id := range map[string]int{"no ID": 0, "a negative ID": -1} {
		t.Run("the answer to the create holds "+name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCreate: lifecycleData(tagAnswer(map[string]any{"id": id}))})

			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, nil, config)
			lifecycleWantError(t, diags, "API returned a tag without a positive ID", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := api.routes(), []string{tagCreate}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The request created the tag, so the create keeps its ID next to the error: Terraform
	// then holds the resource as tainted and the next apply replaces it instead of creating a
	// second one.
	t.Run("the new tag is not found", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			tagCreate: lifecycleData(tagAnswer(nil)),
			tagSingle: lifecycleRefusal(http.StatusForbidden, "The entity does not exist."),
		})

		state, diags := lifecycleApply(t, resourceMyrasecTag(), client, nil, config)
		lifecycleWantError(t, diags, "created tag 7 could not be found during read-back", "")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the tag 7 kept for the next run", state)
		}
	})
}

// TestTagUpdate pins what an update sends besides the values of the tag: the ID and the
// modified date of the state, which the API takes for the version the update is based on,
// and the assignments. The API keeps the assignments the body names with their ID, adds
// those without an ID and removes the ones the body does not name.
func TestTagUpdate(t *testing.T) {
	t.Parallel()

	kept, removed, added := tagAssigned(31, "SUBDOMAIN", "www.example.com"), tagAssigned(32, "DOMAIN", "example.com"), tagAssigned(33, "SUBDOMAIN", "shop.example.com")

	for _, tc := range []struct {
		name string
		// global tells whether the tag is one of all organizations
		global bool
		// without is an attribute the state does not hold
		without string
		// assignments are the ones of the configuration
		assignments []any
		// sent are the assignments the API reads from the body and stored the ones it
		// answers
		sent   []any
		stored []map[string]any
	}{
		{
			name: "keeps, adds and removes assignments",
			assignments: []any{
				map[string]any{"type": "SUBDOMAIN", "subdomain_name": "www.example.com"},
				map[string]any{"type": "SUBDOMAIN", "subdomain_name": "shop.example.com"},
			},
			sent: []any{
				map[string]any{"id": 31, "type": "SUBDOMAIN", "subDomainName": "www.example.com"},
				map[string]any{"type": "SUBDOMAIN", "subDomainName": "shop.example.com"},
			},
			stored: []map[string]any{kept, added},
		},
		{
			// The API takes a body without the flag for one that takes it away.
			name:   "sends the flag of a tag of all organizations",
			global: true,
			assignments: []any{
				map[string]any{"type": "SUBDOMAIN", "subdomain_name": "www.example.com"},
				map[string]any{"type": "DOMAIN", "subdomain_name": "example.com"},
			},
			sent: []any{
				map[string]any{"id": 31, "type": "SUBDOMAIN", "subDomainName": "www.example.com"},
				map[string]any{"id": 32, "type": "DOMAIN", "title": "example.com"},
			},
			stored: []map[string]any{kept, removed},
		},
		{
			// The API only knows the types of an assignment in upper case.
			name: "sends the type of a new assignment in upper case",
			assignments: []any{
				map[string]any{"type": "subdomain", "subdomain_name": "www.example.com"},
				map[string]any{"type": "subdomain", "subdomain_name": "shop.example.com"},
			},
			sent: []any{
				map[string]any{"id": 31, "type": "SUBDOMAIN", "subDomainName": "www.example.com"},
				map[string]any{"type": "SUBDOMAIN", "subDomainName": "shop.example.com"},
			},
			stored: []map[string]any{kept, added},
		},
		{
			name:    "takes the ID of the resource for a state without tag_id",
			without: "tag_id",
			assignments: []any{
				map[string]any{"type": "SUBDOMAIN", "subdomain_name": "www.example.com"},
				map[string]any{"type": "DOMAIN", "subdomain_name": "example.com"},
			},
			sent: []any{
				map[string]any{"id": 31, "type": "SUBDOMAIN", "subDomainName": "www.example.com"},
				map[string]any{"id": 32, "type": "DOMAIN", "title": "example.com"},
			},
			stored: []map[string]any{kept, removed},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			answered := make([]any, len(tc.stored))
			for i, assignment := range tc.stored {
				answered[i] = assignment
			}
			changed := tagAnswer(map[string]any{"name": "renamed", "global": tc.global, "modified": "2026-10-03T09:00:00+0200", "assignments": answered})
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWrite: lifecycleData(changed), tagSingle: lifecycleData(changed)})

			config := map[string]any{"name": "renamed", "type": "WAF", "sort": 30, "comment": "rules of the edge", "assignments": tc.assignments}
			prior := tagState(map[string]string{"global": strconv.FormatBool(tc.global)})
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, prior, config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}

			want := tagBody(t, map[string]any{
				"id": 7, "modified": "2026-10-02T11:30:00+0200", "name": "renamed", "sort": 30, "comment": "rules of the edge",
				"global": tc.global, "assignments": tc.sent,
			}, "id", "modified")
			if got := tagBody(t, api.last(tagWrite).body, "id", "modified"); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			wantState := tagState(map[string]string{"name": "renamed", "global": strconv.FormatBool(tc.global), "modified": "2026-10-03T09:00:00+02:00"}, tc.stored...)
			if state == nil || !maps.Equal(state.Attributes, wantState.Attributes) {
				t.Fatalf("state = %v, want %v", state, wantState.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTag(), state, config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}
}

// TestTagUpdateRefused pins what happens to an update the API does not carry out. An update
// that is based on another version of the tag than the one the API holds is one of them: it
// carries the modified date of the state.
func TestTagUpdateRefused(t *testing.T) {
	t.Parallel()

	renamed := map[string]any{"name": "renamed", "type": "WAF", "sort": 30, "comment": "rules of the edge", "assignments": []any{
		map[string]any{"type": "SUBDOMAIN", "subdomain_name": "www.example.com"},
		map[string]any{"type": "DOMAIN", "subdomain_name": "example.com"},
	}}

	for _, tc := range []apiErrorCase{
		{name: "the tag was changed in the meantime", status: http.StatusBadRequest, message: staleMessage},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagWrite: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, tagState(nil), renamed)
			lifecycleWantError(t, diags, "Error updating tag", wantErrorDetail(tc.status, tc.message))
			if modified := api.last(tagWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
				t.Errorf("update body: modified = %v, want the one of the state", modified)
			}
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the tag 7", state)
			}
			if got, want := api.routes(), []string{tagWrite}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTag(), client, tagState(map[string]string{"modified": "yesterday"}), renamed)
		lifecycleWantError(t, diags, "Error building Tag", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagReplace pins that the type of a tag cannot change: the API sets it with the create
// only, so the plan replaces the tag.
func TestTagReplace(t *testing.T) {
	t.Parallel()

	config := map[string]any{"name": "edge", "type": "CACHE", "sort": 30, "comment": "rules of the edge", "assignments": []any{
		map[string]any{"type": "SUBDOMAIN", "subdomain_name": "www.example.com"},
		map[string]any{"type": "DOMAIN", "subdomain_name": "example.com"},
	}}
	changed, replacing := lifecyclePlan(t, resourceMyrasecTag(), tagState(nil), config)
	if !slices.Contains(changed, "type") || !slices.Equal(replacing, []string{"type"}) {
		t.Errorf("plan changes %v and replaces because of %v, want a new tag because of the type", changed, replacing)
	}
}

// TestTagDelete pins the destroy: the delete goes to the route of the tag, which names
// nothing but its ID, so the destroy needs no other value of the state. A tag that is gone
// already is deleted, every other refusal keeps the tag in the state.
func TestTagDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		state *terraform.InstanceState
		// without is an attribute the state does not hold
		without string
	}{
		{name: "deletes the tag by its route", state: tagState(nil)},
		{name: "takes the ID of the resource for a state without tag_id", state: tagState(nil), without: "tag_id"},
		{name: "does not need the dates of the state", state: tagDates(tagState(nil), "yesterday")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagDelete: lifecycleData()})

			delete(tc.state.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, tc.state, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{tagDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the tag is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				tagDelete: lifecycleRefusal(tc.status, tc.message),
				tagSingle: lifecycleRefusal(tc.status, tc.message),
			})

			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, tagState(nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing tag failed: state=%v diags=%v", state, diags)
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
			// The tag still exists: a lookup after the refusal finds it.
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				tagDelete: lifecycleRefusal(tc.status, tc.message),
				tagSingle: lifecycleData(tagAnswer(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecTag(), client, tagState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting tag", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the tag 7", state)
			}
			if got := api.routes(); !slices.Contains(got, tagDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTag(), client, tagState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing tag ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagImport pins the import of a tag by its ID. The ID of the import holds a name in
// front of the ID of the tag, the name is not used.
func TestTagImport(t *testing.T) {
	t.Parallel()

	t.Run("takes the tag with the ID", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSingle: lifecycleData(tagAnswer(nil))})

		states, err := lifecycleImport(t, resourceMyrasecTag(), client, "edge:7")
		if err != nil {
			t.Fatal(err)
		}
		if want := tagState(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	// The state takes the flag of a tag of all organizations from the API.
	t.Run("takes the flag of a tag of all organizations", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSingle: lifecycleData(tagAnswer(map[string]any{"global": true}))})

		states, err := lifecycleImport(t, resourceMyrasecTag(), client, "edge:7")
		if err != nil {
			t.Fatal(err)
		}
		if want := tagState(map[string]string{"global": "true"}); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	for _, id := range []string{"", "7", "edge", ":7", "edge:", "edge:seven", "edge:7:8"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, nil)

			states, err := lifecycleImport(t, resourceMyrasecTag(), client, id)
			if err == nil || !strings.Contains(err.Error(), "error parsing tag id") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}
}

// TestTagRead pins how a refresh takes over the assignments the API holds for the tag: the
// state loses the assignment that is gone and gains the new one.
func TestTagRead(t *testing.T) {
	t.Parallel()

	t.Run("refreshes the assignments", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSingle: lifecycleData(tagAnswer(map[string]any{
			"assignments": []any{tagAssigned(32, "DOMAIN", "example.com"), tagAssigned(33, "SUBDOMAIN", "shop.example.com")},
		}))})

		state, diags := resourceMyrasecTag().RefreshWithoutUpgrade(context.Background(), tagState(nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		want := tagState(nil, tagAssigned(32, "DOMAIN", "example.com"), tagAssigned(33, "SUBDOMAIN", "shop.example.com"))
		if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	// The flag of a tag of all organizations is the one the API holds, whatever the state
	// held before.
	for _, global := range []bool{true, false} {
		t.Run("refreshes the flag of a tag of all organizations to "+strconv.FormatBool(global), func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSingle: lifecycleData(tagAnswer(map[string]any{"global": global}))})

			state, diags := resourceMyrasecTag().RefreshWithoutUpgrade(context.Background(), tagState(map[string]string{"global": strconv.FormatBool(!global)}), client)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if want := tagState(map[string]string{"global": strconv.FormatBool(global)}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state = %v, want %v", state, want.Attributes)
			}
		})
	}

	t.Run("reads a tag without dates", func(t *testing.T) {
		t.Parallel()
		subdomain, domain := tagAssigned(31, "SUBDOMAIN", "www.example.com"), tagAssigned(32, "DOMAIN", "example.com")
		tag := tagAnswer(map[string]any{"assignments": []any{subdomain, domain}})
		for _, object := range []map[string]any{tag, subdomain, domain} {
			delete(object, "created")
			delete(object, "modified")
		}
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSingle: lifecycleData(tag)})

		state, diags := resourceMyrasecTag().RefreshWithoutUpgrade(context.Background(), tagState(nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := tagDates(tagState(nil), ""); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := resourceMyrasecTag().RefreshWithoutUpgrade(context.Background(), tagState(map[string]string{"id": "seven"}), client)
		lifecycleWantError(t, diags, "Error parsing tag ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}
