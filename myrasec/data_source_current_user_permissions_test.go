package myrasec

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// ownPermissionsAPI is an in-memory stand-in for the list of the own permissions. Like the
// API it returns the whole list in one response and adds the plain action to a single load
// balancing action. A request that names object types can lose the permissions of groups
// at the API. The stand-in leaves them out for every such request. It records every request.
type ownPermissionsAPI struct {
	rows     []map[string]any
	requests []string
	fail     string
}

func (a *ownPermissionsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path+"?"+r.URL.Query().Encode())
	if a.fail != "" {
		accessError(w, http.StatusForbidden, a.fail)
		return
	}

	var actions []string
	if v := r.URL.Query().Get("actions"); v != "" {
		actions = strings.Split(v, ",")
	}
	if len(actions) == 1 && strings.HasPrefix(actions[0], "LOADBALANCE_") {
		actions = append(actions, strings.TrimPrefix(actions[0], "LOADBALANCE_"))
	}
	withoutGroups := r.URL.Query().Has("objects")

	list := []any{}
	for _, row := range a.rows {
		if len(actions) > 0 && !containsString(actions, row["action"].(string)) {
			continue
		}
		if withoutGroups && row["objectPermissionType"] == "GROUP" {
			continue
		}
		list = append(list, row)
	}
	accessResponse(w, list)
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// newOwnPermissionsAPI returns the stand-in with six permissions, deliberately not ordered
// by ID.
func newOwnPermissionsAPI() *ownPermissionsAPI {
	return &ownPermissionsAPI{rows: []map[string]any{
		{"id": 40, "objectPermissionType": "GROUP", "action": "EDIT", "objectType": "Domain", "objectInstance": 5, "name": "example.com", "scopes": []any{12, 11}},
		{"id": 10, "objectPermissionType": "USER", "action": "READ", "objectType": "Domain", "objectInstance": 5, "name": "example.com", "value": "www", "created": "2024-01-02T03:04:05+0100", "modified": "2024-02-03T04:05:06+0100"},
		{"id": 30, "objectPermissionType": "USER", "action": "READ", "objectType": "DnsRecord"},
		{"id": 20, "objectPermissionType": "GROUP", "action": "LOADBALANCE_EDIT", "objectType": "DnsRecord", "objectInstance": 8},
		{"id": 60, "objectPermissionType": "USER", "action": "EDIT", "objectType": "DnsRecord", "objectInstance": 8},
		{"id": 50, "objectPermissionType": "USER", "action": "CACHE_CLEAR", "objectType": "Domain"},
	}}
}

// readOwnPermissions runs the data source and returns one line per listed permission.
func readOwnPermissions(t *testing.T, api *ownPermissionsAPI, filter map[string]any) ([]string, *schema.ResourceData, error) {
	t.Helper()
	r := dataSourceMyrasecCurrentUserPermissions()
	config := map[string]any{}
	if filter != nil {
		config["filter"] = []any{filter}
	}
	d := schema.TestResourceDataRaw(t, r.Schema, config)
	if diags := r.ReadContext(context.Background(), d, domainTestClient(t, api)); diags.HasError() {
		return nil, d, diagnosticsError(diags)
	}
	listed := []string{}
	for _, v := range d.Get("permissions").([]any) {
		row := v.(map[string]any)
		listed = append(listed, fmt.Sprintf("%d %s %s %s %d", row["permission_id"], row["object_permission_type"], row["action"], row["object_type"], row["object_instance"]))
	}
	return listed, d, nil
}

// TestCurrentUserPermissionsUnfiltered lists everything with one request that carries no
// filter parameter, ordered by ID, with every field of a row mapped.
func TestCurrentUserPermissionsUnfiltered(t *testing.T) {
	api := newOwnPermissionsAPI()
	listed, d, err := readOwnPermissions(t, api, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"10 USER READ Domain 5", "20 GROUP LOADBALANCE_EDIT DnsRecord 8", "30 USER READ DnsRecord 0",
		"40 GROUP EDIT Domain 5", "50 USER CACHE_CLEAR Domain 0", "60 USER EDIT DnsRecord 8",
	}
	if !reflect.DeepEqual(listed, want) {
		t.Errorf("listed %q, want %q", listed, want)
	}
	if !reflect.DeepEqual(api.requests, []string{"GET /user/permissions?"}) {
		t.Errorf("requests %q", api.requests)
	}
	if d.Id() == "" {
		t.Error("no id")
	}

	first := d.Get("permissions").([]any)[0].(map[string]any)
	for name, want := range map[string]any{
		"name": "example.com", "value": "www",
		"created": "2024-01-02T03:04:05+01:00", "modified": "2024-02-03T04:05:06+01:00",
	} {
		if first[name] != want {
			t.Errorf("%s = %v, want %v", name, first[name], want)
		}
	}
	if _, ok := first["parents"]; ok {
		t.Error("a row has parents, the API does not return them in this list")
	}
	scopes := d.Get("permissions").([]any)[3].(map[string]any)["scopes"].(*schema.Set)
	if scopes.Len() != 2 || !scopes.Contains(11) || !scopes.Contains(12) {
		t.Errorf("scopes %v", scopes.List())
	}
}

// TestCurrentUserPermissionsFiltered sends the actions to the API and matches the rows
// itself, because the API answers some actions with more than was asked for. The object
// types are never sent: with them the answer can miss the permissions of groups.
func TestCurrentUserPermissionsFiltered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		filter  map[string]any
		request string
		want    []string
	}{
		{
			name:    "actions",
			filter:  map[string]any{"actions": []any{"READ", "CACHE_CLEAR"}},
			request: "GET /user/permissions?actions=CACHE_CLEAR%2CREAD",
			want:    []string{"10 USER READ Domain 5", "30 USER READ DnsRecord 0", "50 USER CACHE_CLEAR Domain 0"},
		},
		{
			name:    "object types",
			filter:  map[string]any{"object_types": []any{"Domain"}},
			request: "GET /user/permissions?",
			want:    []string{"10 USER READ Domain 5", "40 GROUP EDIT Domain 5", "50 USER CACHE_CLEAR Domain 0"},
		},
		{
			name:    "actions and object types",
			filter:  map[string]any{"actions": []any{"EDIT", "READ"}, "object_types": []any{"DnsRecord"}},
			request: "GET /user/permissions?actions=EDIT%2CREAD",
			want:    []string{"30 USER READ DnsRecord 0", "60 USER EDIT DnsRecord 8"},
		},
		{
			// The API adds EDIT to a single LOADBALANCE_EDIT.
			name:    "single load balancing action",
			filter:  map[string]any{"actions": []any{"LOADBALANCE_EDIT"}},
			request: "GET /user/permissions?actions=LOADBALANCE_EDIT",
			want:    []string{"20 GROUP LOADBALANCE_EDIT DnsRecord 8"},
		},
		{
			name:    "object types with a permission of a group each",
			filter:  map[string]any{"object_types": []any{"DnsRecord", "Domain"}, "actions": []any{"EDIT", "LOADBALANCE_EDIT"}},
			request: "GET /user/permissions?actions=EDIT%2CLOADBALANCE_EDIT",
			want:    []string{"20 GROUP LOADBALANCE_EDIT DnsRecord 8", "40 GROUP EDIT Domain 5", "60 USER EDIT DnsRecord 8"},
		},
		{
			name:    "unknown object type",
			filter:  map[string]any{"object_types": []any{"Unknown"}},
			request: "GET /user/permissions?",
			want:    []string{},
		},
		{
			name:    "known and unknown object type",
			filter:  map[string]any{"object_types": []any{"Unknown", "DnsRecord"}, "actions": []any{"READ"}},
			request: "GET /user/permissions?actions=READ",
			want:    []string{"30 USER READ DnsRecord 0"},
		},
		{
			name:    "empty filter block",
			filter:  map[string]any{},
			request: "GET /user/permissions?",
			want: []string{
				"10 USER READ Domain 5", "20 GROUP LOADBALANCE_EDIT DnsRecord 8", "30 USER READ DnsRecord 0",
				"40 GROUP EDIT Domain 5", "50 USER CACHE_CLEAR Domain 0", "60 USER EDIT DnsRecord 8",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newOwnPermissionsAPI()
			listed, _, err := readOwnPermissions(t, api, tc.filter)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(listed, tc.want) {
				t.Errorf("listed %q, want %q", listed, tc.want)
			}
			if !reflect.DeepEqual(api.requests, []string{tc.request}) {
				t.Errorf("requests %q, want %q", api.requests, tc.request)
			}
		})
	}
}

// TestCurrentUserPermissionsID gives the same filter the same ID whatever the order of its
// values and another filter another ID.
func TestCurrentUserPermissionsID(t *testing.T) {
	id := func(filter map[string]any) string {
		_, d, err := readOwnPermissions(t, newOwnPermissionsAPI(), filter)
		if err != nil {
			t.Fatal(err)
		}
		return d.Id()
	}

	base := id(map[string]any{"actions": []any{"READ", "EDIT"}})
	if other := id(map[string]any{"actions": []any{"EDIT", "READ"}}); other != base {
		t.Errorf("the order of the actions changes the id: %q and %q", base, other)
	}
	for name, filter := range map[string]map[string]any{
		"no filter":      nil,
		"other actions":  {"actions": []any{"READ"}},
		"object types":   {"object_types": []any{"EDIT", "READ"}},
		"with a type":    {"actions": []any{"READ", "EDIT"}, "object_types": []any{"Domain"}},
		"joined actions": {"actions": []any{"EDIT"}, "object_types": []any{"READ"}},
	} {
		if other := id(filter); other == base {
			t.Errorf("%s: same id %q", name, other)
		}
	}
}

// TestCurrentUserPermissionsRefused reports the error of the API and leaves no ID behind.
func TestCurrentUserPermissionsRefused(t *testing.T) {
	api := newOwnPermissionsAPI()
	api.fail = "access.denied"
	_, d, err := readOwnPermissions(t, api, nil)
	if err == nil || !strings.Contains(err.Error(), "Error fetching the permissions of the current user") || !strings.Contains(err.Error(), "access.denied") {
		t.Fatalf("error %v", err)
	}
	if d.Id() != "" {
		t.Errorf("id %q", d.Id())
	}
}

// TestCurrentUserPermissionsWithoutID refuses an answer with a permission that has no ID,
// also when the filter would not list it.
func TestCurrentUserPermissionsWithoutID(t *testing.T) {
	for _, filter := range []map[string]any{nil, {"object_types": []any{"Domain"}}} {
		api := newOwnPermissionsAPI()
		api.rows = append(api.rows, map[string]any{"objectPermissionType": "USER", "action": "READ", "objectType": "DnsRecord"})
		_, d, err := readOwnPermissions(t, api, filter)
		if err == nil || !strings.Contains(err.Error(), "without a positive ID") {
			t.Fatalf("filter %v: error %v", filter, err)
		}
		if d.Id() != "" {
			t.Errorf("filter %v: id %q", filter, d.Id())
		}
	}
}

// TestCurrentUserPermissionsFilterValidation refuses an action the API does not have and an
// object type that is blank or a list in one value.
func TestCurrentUserPermissionsFilterValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		filter  map[string]any
		wantErr string
	}{
		{name: "no filter values", filter: map[string]any{}},
		{name: "all values", filter: map[string]any{"actions": []any{"READ", "LOADBALANCE_EDIT"}, "object_types": []any{"Domain", "DnsRecord"}}},
		{name: "unknown action", filter: map[string]any{"actions": []any{"WRITE"}}, wantErr: "WRITE"},
		{name: "lower case action", filter: map[string]any{"actions": []any{"read"}}, wantErr: "read"},
		{name: "blank object type", filter: map[string]any{"object_types": []any{" "}}, wantErr: "object_types"},
		{name: "list in one value", filter: map[string]any{"object_types": []any{"Domain,DnsRecord"}}, wantErr: "object_types"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diags := dataSourceMyrasecCurrentUserPermissions().Validate(terraform.NewResourceConfigRaw(map[string]any{"filter": []any{tc.filter}}))
			if tc.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("valid filter was refused: %v", diagnosticsError(diags))
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), tc.wantErr) {
				t.Fatalf("diagnostics %v, want an error containing %q", diags, tc.wantErr)
			}
		})
	}
}
