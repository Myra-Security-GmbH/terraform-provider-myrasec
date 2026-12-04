package myrasec

import (
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	ipFilterDeleteRoute  = "DELETE /domain/1/ip-filters/www.example.com/7"
	ipFilterDeleteSingle = "GET /domain/1/ip-filters/www.example.com/7"
	ipFilterDeleteList   = "GET /domain/1/ip-filters/www.example.com"
)

// ipFilterDeleteState is the state of the filter 7 of www.example.com after a read.
func ipFilterDeleteState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "filter_id": "7", "subdomain_name": "www.example.com", "domain_id": "1", "type": "BLACKLIST",
		"value": "192.0.2.10/32", "enabled": "true", "comment": "scanner", "expire_date": "2027-01-01T00:00:00+01:00",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// ipFilterDeleteJSON is the filter 7 as the API returns it.
func ipFilterDeleteJSON() map[string]any {
	return map[string]any{
		"id": 7, "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200", "comment": "scanner",
		"type": "BLACKLIST", "enabled": true, "expireDate": "2027-01-01T00:00:00+0100", "value": "192.0.2.10/32",
		"subDomainName": "www.example.com",
	}
}

// TestIPFilterDelete pins the destroy: the delete goes to the route of the domain, the
// subdomain and the ID of the filter. The API takes the filter from the route, the body is
// not asserted. The domain is only looked up when the state does not tell its ID.
func TestIPFilterDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
		// route is the route of the delete and lookup tells whether the domain is looked up
		route  string
		lookup bool
	}{
		{name: "deletes the filter by its ID", route: ipFilterDeleteRoute},
		{name: "takes the ID of the resource for a state without filter_id", without: "filter_id", route: ipFilterDeleteRoute},
		{name: "deletes a filter that does not expire", state: map[string]string{"expire_date": ""}, route: ipFilterDeleteRoute},
		{name: "looks the domain up for a state without domain_id", without: "domain_id", route: ipFilterDeleteRoute, lookup: true},
		{
			name:    "takes the domain ID from the name of all subdomains",
			state:   map[string]string{"subdomain_name": "ALL-1"},
			without: "domain_id",
			route:   "DELETE /domain/1/ip-filters/ALL-1/7",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{tc.route: lifecycleDeleted})

			prior := ipFilterDeleteState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecIPFilter(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{tc.route}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
			if looked := lifecycleLookedUp(api); looked != tc.lookup {
				t.Errorf("requests = %v, lookup of the domain: %t, want %t", api.routes(), looked, tc.lookup)
			}
		})
	}

	// The API refuses the delete of a filter that is still there. Whether the provider then
	// asks whether the filter still exists is not asserted, the stand-in answers the read of
	// the filter and the list of the filters with it.
	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				ipFilterDeleteRoute:  lifecycleRefusal(tc.status, tc.message),
				ipFilterDeleteSingle: lifecycleData(ipFilterDeleteJSON()),
				ipFilterDeleteList:   lifecycleData(ipFilterDeleteJSON()),
			})

			state, diags := lifecycleApply(t, resourceMyrasecIPFilter(), client, ipFilterDeleteState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting IP filter", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the filter 7", state)
			}
			if got := api.routes(); !slices.Contains(got, ipFilterDeleteRoute) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecIPFilter(), client, ipFilterDeleteState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing IP filter ID", "seven")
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

		prior := ipFilterDeleteState(nil)
		delete(prior.Attributes, "domain_id")
		state, diags := lifecycleApply(t, resourceMyrasecIPFilter(), client, prior, nil)
		lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the filter 7", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookup of the domain", got)
		}
	})

	t.Run("the state names no subdomain", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, nil)

		prior := ipFilterDeleteState(nil)
		delete(prior.Attributes, "subdomain_name")
		state, diags := lifecycleApply(t, resourceMyrasecIPFilter(), client, prior, nil)
		lifecycleWantError(t, diags, "Error parsing resource information", "[subdomain_name] is not set")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the filter 7", state)
		}
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}
