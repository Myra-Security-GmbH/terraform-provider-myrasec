package myrasec

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestMembershipCreateRejectsExistingOrUnreadableMembers(t *testing.T) {
	for _, role := range []string{"USER", "ADMINISTRATOR", "unreadable"} {
		t.Run(role, func(t *testing.T) {
			posts := 0
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet {
					posts++
					t.Error("create must not write before ownership is known")
				}
				if role == "unreadable" {
					accessError(w, http.StatusForbidden, "Access denied")
					return
				}
				accessResponse(w, []any{map[string]any{"id": 2, "roles": []any{map[string]any{"id": 9, "groupId": 1, "role": role}}}})
			}))
			r := resourceMyrasecUserGroupMember()
			d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"group_id": 1, "user_id": 2, "role": "USER"})
			diags := r.CreateContext(context.Background(), d, client)
			want := "membership already exists, import it as 1:2"
			if role == "unreadable" {
				want = "Access denied"
			}
			if !diags.HasError() || !strings.Contains(fmt.Sprint(diags), want) || d.Id() != "" || posts != 0 {
				t.Fatalf("state=%v posts=%d diagnostics=%v", d.State(), posts, diags)
			}
		})
	}
}

func TestConcurrentDuplicateMembershipCreates(t *testing.T) {
	var mu sync.Mutex
	exists, posts := false, 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if req.Method == http.MethodPost {
			exists = true
			posts++
			accessResponse(w, []any{map[string]any{"id": 9, "userId": 2, "role": "USER"}})
			return
		}
		if !exists {
			accessResponse(w, []any{})
			return
		}
		accessResponse(w, []any{map[string]any{"id": 2, "roles": []any{map[string]any{"id": 9, "groupId": 1, "role": "USER"}}}})
	})
	first, second := domainTestClient(t, handler), domainTestClient(t, handler)
	// Prime both independent clients before either creates the membership.
	for _, client := range []*myrasec.API{first, second} {
		client.EnableCaching()
		if _, err := listGroupMembers(context.Background(), client, 1); err != nil {
			t.Fatal(err)
		}
	}
	r := resourceMyrasecUserGroupMember()
	data := []*schema.ResourceData{
		schema.TestResourceDataRaw(t, r.Schema, map[string]any{"group_id": 1, "user_id": 2, "role": "USER"}),
		schema.TestResourceDataRaw(t, r.Schema, map[string]any{"group_id": 1, "user_id": 2, "role": "USER"}),
	}
	start := make(chan struct{})
	results := make(chan diag.Diagnostics, 2)
	for i, client := range []*myrasec.API{first, second} {
		go func() { <-start; results <- r.CreateContext(context.Background(), data[i], client) }()
	}
	close(start)
	failures := 0
	for range 2 {
		diags := <-results
		if diags.HasError() {
			failures++
			if !strings.Contains(fmt.Sprint(diags), "membership already exists, import it as 1:2") {
				t.Fatal(diags)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	owners := 0
	for _, d := range data {
		if d.Id() == "1:2" {
			owners++
		}
	}
	if failures != 1 || owners != 1 || posts != 1 {
		t.Fatalf("failures=%d owners=%d posts=%d", failures, owners, posts)
	}
}

// TestMembershipOfALargeGroup pins how much of a member list of more than one page is read:
// the refresh of a membership stops at the member, the check of a create for an existing
// membership walks the list once. Either of them reading a large group to its end twice would
// run into the timeout of the resource.
func TestMembershipOfALargeGroup(t *testing.T) {
	members := func() []map[string]any {
		rows := []map[string]any{}
		for id := 1; id <= listPageSize+50; id++ {
			rows = append(rows, map[string]any{"id": id, "roles": []any{map[string]any{"id": 5000 + id, "groupId": 1, "role": "USER"}}})
		}
		return rows
	}
	start := func(t *testing.T) (*myrasec.API, *[]string) {
		rows, requests := members(), &[]string{}
		return domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*requests = append(*requests, r.Method+" page "+r.URL.Query().Get("page")+" of "+r.URL.Query().Get("pageSize"))
			if r.Method != http.MethodGet {
				accessError(w, http.StatusBadRequest, "refused")
				return
			}
			accessResponse(w, dataSourceReadPage(rows, r.URL.Query()))
		})), requests
	}
	want := func(t *testing.T, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("requests = %q, want %q", got, want)
		}
	}

	t.Run("the refresh stops at the member", func(t *testing.T) {
		client, requests := start(t)
		d := resourceMyrasecUserGroupMember().TestResourceData()
		d.SetId("1:7")
		if diags := resourceMyrasecUserGroupMemberRead(context.Background(), d, client); diags.HasError() || d.Get("assignment_id") != 5007 {
			t.Fatalf("state = %v, diagnostics = %v", d.State(), diags)
		}
		want(t, *requests, "GET page 1 of 250")
	})

	t.Run("the refresh of a member that is gone walks twice", func(t *testing.T) {
		client, requests := start(t)
		d := resourceMyrasecUserGroupMember().TestResourceData()
		d.SetId("1:9999")
		if diags := resourceMyrasecUserGroupMemberRead(context.Background(), d, client); diags.HasError() || d.Id() != "" {
			t.Fatalf("state = %v, diagnostics = %v", d.State(), diags)
		}
		want(t, *requests, "GET page 1 of 250", "GET page 2 of 250", "GET page 1 of 199", "GET page 2 of 199")
	})

	t.Run("the check of a create walks once", func(t *testing.T) {
		client, requests := start(t)
		r := resourceMyrasecUserGroupMember()
		d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"group_id": 1, "user_id": 9999, "role": "USER"})
		if diags := r.CreateContext(context.Background(), d, client); !diags.HasError() {
			t.Fatal("the refused create reported no error")
		}
		want(t, *requests, "GET page 1 of 250", "GET page 2 of 250", "POST page  of ")
	})

	t.Run("a create finds a membership on the last page", func(t *testing.T) {
		client, requests := start(t)
		r := resourceMyrasecUserGroupMember()
		d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"group_id": 1, "user_id": listPageSize + 50, "role": "USER"})
		if diags := r.CreateContext(context.Background(), d, client); !strings.Contains(fmt.Sprint(diags), "membership already exists") {
			t.Fatalf("diagnostics = %v", diags)
		}
		want(t, *requests, "GET page 1 of 250", "GET page 2 of 250")
	})
}
