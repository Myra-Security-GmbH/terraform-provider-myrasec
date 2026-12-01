package myrasec

import (
	"context"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// TestUserDataSourcesOrganizationFields checks the organization, agent and deleted fields of
// the user list and of the group member list. The API sends the agent flag as a string and
// leaves the organization fields out for a user without an organization.
func TestUserDataSourcesOrganizationFields(t *testing.T) {
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/users" && r.URL.Path != "/user/group/10/users" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("page") != "1" {
			accessResponse(w, []any{})
			return
		}
		role := []any{map[string]any{"id": 30, "groupId": 10, "role": "USER"}}
		accessResponse(w, []any{
			map[string]any{"id": 1, "login": "member@example.com", "organizationId": 5, "organizationName": "Example", "isIndirectCustomer": true, "agent": "", "deleted": false, "roles": role},
			map[string]any{"id": 2, "login": "agent@example.com", "agent": "1", "deleted": true, "roles": role},
		})
	}))

	cases := []struct {
		name       string
		dataSource *schema.Resource
		config     map[string]any
		list       string
	}{
		{"users", dataSourceMyrasecUsers(), map[string]any{}, "users"},
		{"group members", dataSourceMyrasecUserGroupMembers(), map[string]any{"group_id": 10}, "members"},
	}
	for _, tc := range cases {
		d := schema.TestResourceDataRaw(t, tc.dataSource.Schema, tc.config)
		if diags := tc.dataSource.ReadContext(context.Background(), d, client); diags.HasError() {
			t.Fatalf("%s: %v", tc.name, diags)
		}
		want := map[string]any{
			"0.organization_id": 5, "0.organization_name": "Example", "0.is_indirect_customer": true, "0.agent": false, "0.deleted": false,
			"1.organization_id": 0, "1.organization_name": "", "1.is_indirect_customer": false, "1.agent": true, "1.deleted": true,
		}
		if d.Get(tc.list+".#") != 2 {
			t.Fatalf("%s: %v", tc.name, d.State())
		}
		for key, value := range want {
			if got := d.Get(tc.list + "." + key); got != value {
				t.Errorf("%s: %s = %#v, want %#v", tc.name, key, got, value)
			}
		}
	}
}
