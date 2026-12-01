package myrasec

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// currentUserAPI answers the request for the own account with the stored user and counts the
// requests by path.
type currentUserAPI struct {
	user     map[string]any
	requests []string
	fail     string
}

func (a *currentUserAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)
	if a.fail != "" {
		accessError(w, http.StatusForbidden, a.fail)
		return
	}
	accessResponse(w, []any{a.user})
}

func readCurrentUser(t *testing.T, api *currentUserAPI) (*schema.ResourceData, error) {
	t.Helper()
	r := dataSourceMyrasecCurrentUser()
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{})
	if diags := r.ReadContext(context.Background(), d, domainTestClient(t, api)); diags.HasError() {
		return d, diagnosticsError(diags)
	}
	return d, nil
}

// TestCurrentUser reads the own account with one request and maps every field, the roles in
// the root groups ordered by group whatever order the API returns them in.
func TestCurrentUser(t *testing.T) {
	api := &currentUserAPI{user: map[string]any{
		"id": 7, "login": "operator@example.com", "email": "contact@example.com",
		"firstname": "Olivia", "lastname": "Operator",
		"created": "2024-01-02T03:04:05+0100", "modified": "2024-02-03T04:05:06+0100",
		"active": true, "locked": true, "tfaEnabled": true, "tfaRequired": true,
		"organizationId": 3, "organizationName": "Example Organization", "isIndirectCustomer": true, "agent": "1",
		"rootGroupRoles": []any{
			map[string]any{"groupId": 9, "groupName": "Second root", "role": "USER"},
			map[string]any{"groupId": 4, "groupName": "First root", "role": "USER"},
			map[string]any{"groupId": 4, "groupName": "First root", "role": "ADMINISTRATOR"},
		},
	}}

	d, err := readCurrentUser(t, api)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(api.requests, []string{"GET /user/me"}) {
		t.Errorf("requests %q", api.requests)
	}
	if d.Id() != "7" {
		t.Errorf("id %q", d.Id())
	}

	for name, want := range map[string]any{
		"user_id": 7, "login": "operator@example.com", "email": "contact@example.com",
		"firstname": "Olivia", "lastname": "Operator",
		"created": "2024-01-02T03:04:05+01:00", "modified": "2024-02-03T04:05:06+01:00",
		"active": true, "locked": true, "tfa_enabled": true, "tfa_required": true,
		"organization_id": 3, "organization_name": "Example Organization", "is_indirect_customer": true, "agent": true,
	} {
		if got := d.Get(name); !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}

	wantRoles := []any{
		map[string]any{"group_id": 4, "group_name": "First root", "role": "ADMINISTRATOR"},
		map[string]any{"group_id": 4, "group_name": "First root", "role": "USER"},
		map[string]any{"group_id": 9, "group_name": "Second root", "role": "USER"},
	}
	if got := d.Get("root_group_roles"); !reflect.DeepEqual(got, wantRoles) {
		t.Errorf("root_group_roles = %v, want %v", got, wantRoles)
	}
}

// TestCurrentUserWithoutRootGroupRoles reads an account that has no role in a root group.
func TestCurrentUserWithoutRootGroupRoles(t *testing.T) {
	d, err := readCurrentUser(t, &currentUserAPI{user: map[string]any{"id": 8, "login": "member@example.com", "agent": ""}})
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Get("root_group_roles").([]any); len(got) != 0 {
		t.Errorf("root_group_roles = %v", got)
	}
	if d.Get("user_id") != 8 || d.Get("agent") != false || d.Get("organization_id") != 0 {
		t.Errorf("user_id %v, agent %v, organization_id %v", d.Get("user_id"), d.Get("agent"), d.Get("organization_id"))
	}
}

// TestCurrentUserErrors reports a refused request and an answer without a user ID. Neither
// leaves an ID behind.
func TestCurrentUserErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		api  *currentUserAPI
		want []string
	}{
		{name: "refused", api: &currentUserAPI{fail: "access.denied"}, want: []string{"Error fetching the current user", "access.denied"}},
		{name: "no id", api: &currentUserAPI{user: map[string]any{"login": "operator@example.com"}}, want: []string{"Error fetching the current user", "without an ID"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := readCurrentUser(t, tc.api)
			if err == nil {
				t.Fatal("no error")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %v, want it to contain %q", err, want)
				}
			}
			if d.Id() != "" {
				t.Errorf("id %q", d.Id())
			}
		})
	}
}

// TestCurrentUserDataSourcesRegistered makes sure the provider offers both data sources and
// that the numeric ID of the user does not take the name of the data source ID.
func TestCurrentUserDataSourcesRegistered(t *testing.T) {
	sources := Provider().DataSourcesMap
	for _, name := range []string{"myrasec_current_user", "myrasec_current_user_permissions"} {
		if sources[name] == nil {
			t.Fatalf("%s is not registered", name)
		}
		if err := sources[name].InternalValidate(nil, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, ok := sources["myrasec_current_user"].Schema["id"]; ok {
		t.Error("myrasec_current_user declares the reserved attribute id")
	}
}
