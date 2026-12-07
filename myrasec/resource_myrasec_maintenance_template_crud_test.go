package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	maintenanceTemplateCrudList   = "GET /domain/1/maintenance-templates"
	maintenanceTemplateCrudCreate = "POST /domain/1/maintenance-templates"
	maintenanceTemplateCrudDelete = "DELETE /domain/1/maintenance-templates/9"

	maintenanceTemplateCrudPage = "<html><body>Back soon</body></html>"
)

// maintenanceTemplateCrudJSON is the template 9 the way the API returns it, in the list too:
// with its content. The API writes the offset of a date without the colon.
func maintenanceTemplateCrudJSON(overrides map[string]any) map[string]any {
	template := map[string]any{
		"id": 9, "name": "Back soon", "content": maintenanceTemplateCrudPage,
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(template, overrides)
	return template
}

// maintenanceTemplateCrudState is the state of the template 9 after a read of
// maintenanceTemplateCrudJSON: it holds the hash of the content and not the content.
func maintenanceTemplateCrudState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "9", "maintenance_template_id": "9", "domain_id": "1", "domain_name": "example.com", "name": "Back soon",
		"content": "", "content_hash": dataSourceReadHash(maintenanceTemplateCrudPage),
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// maintenanceTemplateCrudOthers returns a full page of templates the tests do not manage.
func maintenanceTemplateCrudOthers() []map[string]any {
	rows := make([]map[string]any, listPageSize)
	for i := range rows {
		rows[i] = maintenanceTemplateCrudJSON(map[string]any{"id": 100 + i, "name": "other", "content": "<html><body>Other</body></html>"})
	}
	return rows
}

// TestMaintenanceTemplateCreate pins the create: the name and the content are sent to the
// route of the domain, the template is read from the list after the create and the state
// takes the hash of the content the API holds.
func TestMaintenanceTemplateCreate(t *testing.T) {
	t.Parallel()

	config := map[string]any{"domain_name": "example.com", "name": "Back soon", "content": maintenanceTemplateCrudPage}

	t.Run("sends name and content and stores the hash of the content", func(t *testing.T) {
		t.Parallel()
		other := maintenanceTemplateCrudJSON(map[string]any{"id": 3, "name": "other", "content": "<html><body>Other</body></html>"})
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate: lifecycleData(maintenanceTemplateCrudJSON(nil)),
			maintenanceTemplateCrudList:   lifecyclePages([]map[string]any{other, maintenanceTemplateCrudJSON(nil)}),
		})

		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudCreate, maintenanceTemplateCrudList}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v after the lookups of the domain", got, want)
		}
		want := map[string]any{"name": "Back soon", "content": maintenanceTemplateCrudPage}
		if got, want := lifecycleText(t, api.last(maintenanceTemplateCrudCreate).body), lifecycleText(t, want); got != want {
			t.Errorf("create body = %s, want %s", got, want)
		}
		if want := maintenanceTemplateCrudState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}

		// The same configuration plans no change for the created template.
		if changed, _ := lifecyclePlan(t, resourceMyrasecMaintenanceTemplate(), state, config); len(changed) != 0 {
			t.Errorf("plan after the create changes %v, want nothing", changed)
		}
	})

	// The state takes the name and the hash of the content from the API: when the API
	// holds something else than the configuration, the next plan shows both.
	t.Run("stores the name and the hash of the content the API holds", func(t *testing.T) {
		t.Parallel()
		stored := maintenanceTemplateCrudJSON(map[string]any{"name": "Back soon.", "content": "<html><body>Back soon.</body></html>"})
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate: lifecycleData(stored),
			maintenanceTemplateCrudList:   lifecyclePages([]map[string]any{stored}),
		})

		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		want := maintenanceTemplateCrudState(map[string]string{"name": "Back soon.", "content_hash": dataSourceReadHash("<html><body>Back soon.</body></html>")})
		if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Fatalf("state = %v, want %v", state, want.Attributes)
		}
		if changed, _ := lifecyclePlan(t, resourceMyrasecMaintenanceTemplate(), state, config); !slices.Equal(changed, []string{"content", "name"}) {
			t.Errorf("plan changes %v, want the content and the name", changed)
		}
	})

	t.Run("finds the created template on the second page of the list", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate: lifecycleData(maintenanceTemplateCrudJSON(nil)),
			maintenanceTemplateCrudList:   lifecyclePages(append(maintenanceTemplateCrudOthers(), maintenanceTemplateCrudJSON(nil))),
		})

		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := maintenanceTemplateCrudState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
		if query := api.last(maintenanceTemplateCrudList).query; query.Get("page") != "2" {
			t.Errorf("last list request = %v, want the second page", query)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value should not be blank."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudCreate: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
			lifecycleWantError(t, diags, "Error creating maintenance template", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudCreate}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v after the lookup of the domain", got, want)
			}
		})
	}

	// The request created the template, so the create keeps its ID next to the error: Terraform
	// then holds the resource as tainted and the next apply replaces it instead of creating a
	// second one.
	other := maintenanceTemplateCrudJSON(map[string]any{"id": 3, "name": "other", "content": "<html><body>Other</body></html>"})
	for name, listed := range map[string]lifecycleAnswer{"is not listed": lifecyclePages([]map[string]any{other}), "does not exist": lifecycleGone} {
		t.Run("the created template "+name+" at the read", func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				maintenanceTemplateCrudCreate: lifecycleData(maintenanceTemplateCrudJSON(nil)),
				maintenanceTemplateCrudList:   listed,
			})

			state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
			lifecycleWantError(t, diags, "created maintenance template 9 could not be found during read-back", "")
			if state == nil || state.ID != "9" {
				t.Errorf("state = %v, want the template 9 kept for the next run", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudCreate, maintenanceTemplateCrudList}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v after the lookups of the domain", got, want)
			}
		})
	}

	// The same create over the protocol: Terraform gets the error together with a state
	// that holds the ID. An object a create hands back with an error is what Terraform keeps
	// as tainted. An error without a state would leave it with nothing.
	t.Run("the created template is not listed at the read, over the protocol", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate: lifecycleData(maintenanceTemplateCrudJSON(nil)),
			maintenanceTemplateCrudList:   lifecyclePages([]map[string]any{other}),
		})
		p := newProtocolResource(t, "myrasec_maintenance_template", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		planned := p.object(map[string]any{"domain_name": "example.com", "name": "Back soon", "content": maintenanceTemplateCrudPage})
		state, diagnostics := lifecycleApplyAnswer(t, p, none, p.plan(none, planned), planned)
		lifecycleWantProtocolError(t, diagnostics, "created maintenance template 9 could not be found during read-back")
		if state.IsNull() {
			t.Fatal("state = none, want the template 9 kept for the next run")
		}
		var id string
		if err := p.attributes(state)["id"].As(&id); err != nil || id != "9" {
			t.Errorf("ID of the state = %q (error %v), want 9", id, err)
		}
	})

	t.Run("the API answers the create without an ID", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate: lifecycleData(map[string]any{"name": "Back soon", "content": maintenanceTemplateCrudPage}),
			maintenanceTemplateCrudList:   lifecyclePages([]map[string]any{maintenanceTemplateCrudJSON(nil)}),
		})

		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
		lifecycleWantError(t, diags, "API returned a maintenance template without a positive ID", "")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudCreate}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v after the lookups of the domain", got, want)
		}
	})

	// The template exists, so the state keeps its ID for the next run.
	t.Run("the read after the create fails", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate: lifecycleData(maintenanceTemplateCrudJSON(nil)),
			maintenanceTemplateCrudList:   lifecycleRefusal(http.StatusInternalServerError, "server error"),
		})

		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
		lifecycleWantError(t, diags, "Error loading maintenance template", "server error")
		if state == nil || state.ID != "9" {
			t.Errorf("state = %v, want the template 9", state)
		}
	})

	t.Run("the domain list is refused", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "list denied")})

		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, nil, config)
		lifecycleWantError(t, diags, "Error fetching domain for given domain name", "list denied")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookup of the domain", got)
		}
	})
}

// TestMaintenanceTemplateDelete pins the destroy: the delete goes to the route of the domain
// and the ID of the template. The API takes the template from the route, the body is not
// asserted. The domain is only looked up when the state does not tell its ID.
func TestMaintenanceTemplateDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
		// lookup tells whether the domain is looked up
		lookup bool
	}{
		{name: "deletes the template by its ID"},
		{name: "takes the ID of the resource for a state without maintenance_template_id", without: "maintenance_template_id"},
		{name: "looks the domain up for a state without domain_id", without: "domain_id", lookup: true},
		{name: "deletes a template whose state holds dates that cannot be read", state: map[string]string{"created": "yesterday", "modified": "yesterday"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudDelete: lifecycleDeleted})

			prior := maintenanceTemplateCrudState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
			if got := lifecycleLookedUp(api); got != tc.lookup {
				t.Errorf("the destroy asked for the domain: %t, want %t", got, tc.lookup)
			}
		})
	}

	// The API answers the delete of a template that does not exist like the read of one. Whether
	// the provider then asks for it again is not asserted, the stand-in answers that it is gone.
	for _, tc := range []apiErrorCase{
		{name: "missing template", status: http.StatusForbidden, message: "The entity does not exist."},
		{name: "missing template with the status 404", status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				maintenanceTemplateCrudDelete: lifecycleRefusal(tc.status, tc.message),
				maintenanceTemplateCrudList:   lifecycleData(),
			})

			state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, maintenanceTemplateCrudState(nil), nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got := api.routes(); !slices.Contains(got, maintenanceTemplateCrudDelete) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	// The API refuses the delete of a template that is still there. Whether the provider then
	// asks whether the template still exists is not asserted, the stand-in lists it.
	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				maintenanceTemplateCrudDelete: lifecycleRefusal(tc.status, tc.message),
				maintenanceTemplateCrudList:   lifecycleData(maintenanceTemplateCrudJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, maintenanceTemplateCrudState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting maintenance template", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "9" {
				t.Errorf("state = %v after a refused delete, want the template 9", state)
			}
			if got := api.routes(); !slices.Contains(got, maintenanceTemplateCrudDelete) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, maintenanceTemplateCrudState(map[string]string{"id": "nine"}), nil)
		lifecycleWantError(t, diags, "Error parsing maintenance template ID", "nine")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("the domain list is refused", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "list denied")})

		prior := maintenanceTemplateCrudState(nil)
		delete(prior.Attributes, "domain_id")
		state, diags := lifecycleApply(t, resourceMyrasecMaintenanceTemplate(), client, prior, nil)
		lifecycleWantError(t, diags, "Error fetching domain for given domain name", "list denied")
		if state == nil || state.ID != "9" {
			t.Errorf("state = %v, want the template 9", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookup of the domain", got)
		}
	})
}

// TestMaintenanceTemplateImport pins the import by "<domain name>:<template ID>": the domain
// is looked up by its name, the template is taken from the list of the domain and the state
// holds the hash of its content.
func TestMaintenanceTemplateImport(t *testing.T) {
	t.Parallel()

	other := maintenanceTemplateCrudJSON(map[string]any{"id": 3, "name": "other", "content": "<html><body>Other</body></html>"})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleLookupClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecMaintenanceTemplate(), client, id)
		return api, states, err
	}

	for _, tc := range []struct {
		name string
		rows []map[string]any
		// state overwrites attributes of the imported state
		state map[string]string
	}{
		{name: "takes the listed template with the ID", rows: []map[string]any{other, maintenanceTemplateCrudJSON(nil)}},
		{name: "finds the template on the second page of the list", rows: append(maintenanceTemplateCrudOthers(), maintenanceTemplateCrudJSON(nil))},
		{
			name:  "leaves the dates of a template without dates empty",
			rows:  []map[string]any{{"id": 9, "name": "Back soon", "content": maintenanceTemplateCrudPage}},
			state: map[string]string{"created": "", "modified": ""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, "example.com:9", map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecyclePages(tc.rows)})
			if err != nil {
				t.Fatal(err)
			}
			if want := maintenanceTemplateCrudState(tc.state); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
				t.Errorf("imported = %v, want %v", states, want.Attributes)
			}
			if got := lifecycleRoutesWithoutLookups(api); slices.ContainsFunc(got, func(route string) bool { return route != maintenanceTemplateCrudList }) {
				t.Errorf("requests = %v, want nothing but the lookups of the domain and the list of the templates", got)
			}
		})
	}

	for _, id := range []string{"", "9", "example.com", ":9", "example.com:", "example.com:nine", "example.com:9:1"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing maintenance template ID") {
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
			name:    "no template with the ID",
			answers: map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecyclePages([]map[string]any{other})},
			want:    "unable to find maintenance template for domain [example.com] with ID = [9]",
		},
		{
			name:    "the list is refused",
			answers: map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
		{
			name:    "the list does not exist",
			answers: map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleGone},
			want:    "unable to find maintenance template for domain [example.com] with ID = [9]",
		},
		{
			name:    "server error",
			answers: map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleRefusal(http.StatusInternalServerError, "server error")},
			want:    "server error",
		},
		{
			name:    "the domain list is refused",
			answers: map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "domains denied")},
			want:    "domains denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "example.com:9", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// TestMaintenanceTemplateRead pins the refresh of a template the API does not find. A
// template that is not listed is dropped from the state with a warning, like one whose list
// the API answers "does not exist" for. Every other API error keeps the state and fails the
// run.
func TestMaintenanceTemplateRead(t *testing.T) {
	t.Parallel()

	state := func() *terraform.InstanceState { return maintenanceTemplateCrudState(nil) }

	t.Run("drops a template that is not listed", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudList: lifecycleData(maintenanceTemplateCrudJSON(map[string]any{"id": 3, "name": "other"})),
		})

		refreshed, diags := resourceMyrasecMaintenanceTemplate().RefreshWithoutUpgrade(context.Background(), state(), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find maintenance template" || refreshed != nil {
			t.Fatalf("missing template was not dropped with a warning: state=%v diags=%v", refreshed, diags)
		}
	})

	// The list answers "does not exist" for a domain that is gone.
	lifecycleGoneRead(t, resourceMyrasecMaintenanceTemplate, lifecycleLookupClient, state, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleData(maintenanceTemplateCrudJSON(nil))}
	}, lifecycleReadRequest{name: "list", route: maintenanceTemplateCrudList, summary: "Error loading maintenance template"})
}

// TestMaintenanceTemplateReadWithoutDomainName pins the read of a state that names no domain:
// it ends with the error and asks the API for nothing.
func TestMaintenanceTemplateReadWithoutDomainName(t *testing.T) {
	t.Parallel()

	api, client := lifecycleLookupClient(t, nil)
	prior := maintenanceTemplateCrudState(nil)
	delete(prior.Attributes, "domain_name")

	state, diags := resourceMyrasecMaintenanceTemplate().RefreshWithoutUpgrade(context.Background(), prior, client)
	lifecycleWantError(t, diags, "Error parsing resource information", "[domain_name] is not set")
	if state == nil || state.ID != "9" {
		t.Errorf("state = %v, want the template 9", state)
	}
	if got := api.routes(); len(got) != 0 {
		t.Errorf("requests = %v, want none", got)
	}
}
