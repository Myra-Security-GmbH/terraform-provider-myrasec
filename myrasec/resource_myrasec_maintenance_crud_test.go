package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	maintenanceDeleteRoute  = "DELETE /domain/1/www.example.com/maintenances/7"
	maintenanceDeleteSingle = "GET /domain/1/maintenances/7"
	maintenanceDeleteList   = "GET /domain/1/www.example.com/maintenances"
)

// maintenanceDeleteState is the state of the maintenance 7 of www.example.com after a read.
// The state holds the hash of the page and not the page.
func maintenanceDeleteState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "maintenance_id": "7", "subdomain_name": "www.example.com", "domain_id": "1", "active": "false",
		"start": "2026-12-24T22:00:00+01:00", "end": "2026-12-25T02:00:00+01:00",
		"content": "", "content_hash": createContentHash("<html><body>Back soon</body></html>"),
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// maintenanceDeleteJSON is the maintenance 7 as the API returns it.
func maintenanceDeleteJSON() map[string]any {
	return map[string]any{
		"id": 7, "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
		"content": "<html><body>Back soon</body></html>", "start": "2026-12-24T22:00:00+0100", "end": "2026-12-25T02:00:00+0100",
		"fqdn": "www.example.com", "active": false,
	}
}

// TestMaintenanceDelete pins the destroy: the delete goes to the route of the domain, the
// subdomain and the ID of the maintenance. The API takes the maintenance from the route, the
// body is not asserted. The domain is only looked up when the state does not tell its ID. A
// maintenance that is gone already counts as deleted.
func TestMaintenanceDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
		// lookup tells whether the domain is looked up
		lookup bool
	}{
		{name: "deletes the maintenance by its ID"},
		{name: "takes the ID of the resource for a state without maintenance_id", without: "maintenance_id"},
		{name: "looks the domain up for a state without domain_id", without: "domain_id", lookup: true},
		{
			name:  "deletes a maintenance whose state holds dates that cannot be read",
			state: map[string]string{"created": "yesterday", "modified": "yesterday", "start": "yesterday", "end": "yesterday"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceDeleteRoute: lifecycleDeleted})

			prior := maintenanceDeleteState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecMaintenance(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceDeleteRoute}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
			if looked := lifecycleLookedUp(api); looked != tc.lookup {
				t.Errorf("requests = %v, lookup of the domain: %t, want %t", api.routes(), looked, tc.lookup)
			}
		})
	}

	// The API answers the delete of a maintenance that does not exist like the read of one. Whether
	// the provider then asks for it again is not asserted, the stand-in answers that it is gone.
	for _, tc := range []apiErrorCase{
		{name: "missing maintenance", status: http.StatusForbidden, message: "The entity does not exist."},
		{name: "missing maintenance with the status 404", status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				maintenanceDeleteRoute:  lifecycleRefusal(tc.status, tc.message),
				maintenanceDeleteSingle: lifecycleRefusal(tc.status, tc.message),
				maintenanceDeleteList:   lifecycleData(),
			})

			state, diags := lifecycleApply(t, resourceMyrasecMaintenance(), client, maintenanceDeleteState(nil), nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got := api.routes(); !slices.Contains(got, maintenanceDeleteRoute) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	// The API refuses the delete of a maintenance that is still there. Whether the provider
	// then asks whether the maintenance still exists is not asserted, the stand-in answers
	// the read of the maintenance and the list of the maintenances with it.
	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				maintenanceDeleteRoute:  lifecycleRefusal(tc.status, tc.message),
				maintenanceDeleteSingle: lifecycleData(maintenanceDeleteJSON()),
				maintenanceDeleteList:   lifecycleData(maintenanceDeleteJSON()),
			})

			state, diags := lifecycleApply(t, resourceMyrasecMaintenance(), client, maintenanceDeleteState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting maintenance", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the maintenance 7", state)
			}
			if got := api.routes(); !slices.Contains(got, maintenanceDeleteRoute) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecMaintenance(), client, maintenanceDeleteState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing maintenance ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("the lookup of the domain is refused", func(t *testing.T) {
		t.Parallel()
		refused := lifecycleRefusal(http.StatusForbidden, "list denied")
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			lifecycleSubdomainList: refused, lifecycleDomainList: refused, lifecycleDomainSubdomainList: refused,
		})

		prior := maintenanceDeleteState(nil)
		delete(prior.Attributes, "domain_id")
		state, diags := lifecycleApply(t, resourceMyrasecMaintenance(), client, prior, nil)
		lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the maintenance 7", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookup of the domain", got)
		}
	})

	t.Run("the state names no subdomain", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, nil)

		prior := maintenanceDeleteState(nil)
		delete(prior.Attributes, "subdomain_name")
		state, diags := lifecycleApply(t, resourceMyrasecMaintenance(), client, prior, nil)
		lifecycleWantError(t, diags, "Error parsing resource information", "[subdomain_name] is not set")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the maintenance 7", state)
		}
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestMaintenanceReadDates pins the dates of a read: the state takes the dates of the answer and
// holds an empty one for a date the answer does not have.
func TestMaintenanceReadDates(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// without lists the dates the answer does not have
		without []string
		want    map[string]string
	}{
		{name: "answer with dates"},
		{name: "answer without dates", without: []string{"created", "modified", "start", "end"}, want: map[string]string{"created": "", "modified": "", "start": "", "end": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			answer := maintenanceDeleteJSON()
			for _, date := range tc.without {
				delete(answer, date)
			}
			_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceDeleteList: lifecycleData(answer)})

			state, diags := resourceMyrasecMaintenance().RefreshWithoutUpgrade(context.Background(), maintenanceDeleteState(nil), client)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if want := maintenanceDeleteState(tc.want); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state = %v, want %v", state, want.Attributes)
			}
		})
	}
}
