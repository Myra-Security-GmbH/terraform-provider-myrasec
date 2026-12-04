package myrasec

import (
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	domainDeleteRoute  = "DELETE /domains/1"
	domainDeleteSingle = "GET /domains/1"
)

// domainDeleteState is the state of the domain 1 after a read.
func domainDeleteState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "1", "domain_id": "1", "name": "example.com", "auto_update": "true", "auto_dns": "false", "reversed": "false",
		"verified": "true", "environment": "live", "template": "", "paused": "false",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// domainDeleteJSON is the domain 1 as the API returns it.
func domainDeleteJSON() map[string]any {
	return map[string]any{
		"id": 1, "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
		"name": "example.com", "label": "example.com", "autoUpdate": true, "reversed": false, "locked": false,
		"verified": true, "deleted": false, "environment": "live", "maintenance": false,
	}
}

// TestDomainDelete pins the destroy: the delete goes to the route of the ID of the domain.
// The API takes the domain from the route, the body is not asserted.
func TestDomainDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// without lists attributes the state does not hold
		without []string
	}{
		{name: "deletes the domain by its ID"},
		{name: "takes the ID of the resource for a state without domain_id", without: []string{"domain_id"}},
		{name: "deletes a domain whose state holds no dates", without: []string{"created", "modified"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{domainDeleteRoute: lifecycleDeleted})

			prior := domainDeleteState(nil)
			for _, name := range tc.without {
				delete(prior.Attributes, name)
			}
			state, diags := lifecycleApply(t, resourceMyrasecDomain(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{domainDeleteRoute}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The API refuses the delete of a domain that is still there. Whether the provider then
	// asks whether the domain still exists is not asserted, the stand-in answers both reads
	// of the domain with it.
	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				domainDeleteRoute:   lifecycleRefusal(tc.status, tc.message),
				domainDeleteSingle:  lifecycleData(domainDeleteJSON()),
				lifecycleDomainList: lifecycleDomains(domainDeleteJSON()),
			})

			state, diags := lifecycleApply(t, resourceMyrasecDomain(), client, domainDeleteState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting domain", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "1" {
				t.Errorf("state = %v after a refused delete, want the domain 1", state)
			}
			if got := api.routes(); !slices.Contains(got, domainDeleteRoute) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecDomain(), client, domainDeleteState(map[string]string{"id": "one"}), nil)
		lifecycleWantError(t, diags, "Error parsing domain ID", "one")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}
