package myrasec

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// refreshListKind is a resource of a subdomain whose refresh takes its objects from a list.
// The objects are the ones of www.example.com in the domain 1.
type refreshListKind struct {
	name     string
	resource func() *schema.Resource
	// list is the route of the list, create the one of a create and single the one of the
	// read of an object by its ID
	list, create string
	single       func(id int) string
	// row is the object with the passed ID the way the API returns it. mark is the attribute
	// that tells the objects apart in the state and marked its value.
	row    func(id int) map[string]any
	mark   string
	marked func(id int) string
	// stored is the state of the object before a refresh: what tells the read which object
	// it is
	stored func(id int) *terraform.InstanceState
	// state is the state of the object 7 after a read, config a configuration that changes
	// its comment and created the configuration of another object. written are the answers
	// of an API that takes the update and the delete of the object 7.
	state   func() *terraform.InstanceState
	config  map[string]any
	created map[string]any
	written func() map[string]lifecycleAnswer
}

func refreshListKinds() []refreshListKind {
	stored := func(id string) func(int) *terraform.InstanceState {
		return func(object int) *terraform.InstanceState {
			return &terraform.InstanceState{ID: strconv.Itoa(object), Attributes: map[string]string{
				"id": strconv.Itoa(object), id: strconv.Itoa(object), "subdomain_name": redirectSubdomain, "domain_id": "1",
			}}
		}
	}
	single := func(list string) func(int) string {
		return func(id int) string { return fmt.Sprintf("%s/%d", list, id) }
	}

	const redirects, filters = "/domain/1/redirects/" + redirectSubdomain, "/domain/1/ip-filters/" + redirectSubdomain
	filter := func(overrides map[string]any) map[string]any {
		row := ipFilterDeleteJSON()
		maps.Copy(row, overrides)
		return row
	}

	return []refreshListKind{
		{
			name:     "redirect",
			resource: resourceMyrasecRedirect,
			list:     "GET " + redirects,
			create:   "POST " + redirects,
			single:   single("GET " + redirects),
			row: func(id int) map[string]any {
				return redirectJSON(map[string]any{"id": id, "source": fmt.Sprintf("/old-%d", id)})
			},
			mark:    "source",
			marked:  func(id int) string { return fmt.Sprintf("/old-%d", id) },
			stored:  stored("redirect_id"),
			state:   func() *terraform.InstanceState { return redirectState(nil) },
			config:  redirectConfig(map[string]any{"comment": "changed"}),
			created: redirectConfig(map[string]any{"source": "/old-8"}),
			written: func() map[string]lifecycleAnswer {
				answers := redirectStored(nil)
				answers[redirectDelete] = lifecycleDeleted
				return answers
			},
		},
		{
			name:     "IP filter",
			resource: resourceMyrasecIPFilter,
			list:     "GET " + filters,
			create:   "POST " + filters,
			single:   single("GET " + filters),
			row: func(id int) map[string]any {
				return filter(map[string]any{"id": id, "value": fmt.Sprintf("192.0.2.%d/32", id)})
			},
			mark:   "value",
			marked: func(id int) string { return fmt.Sprintf("192.0.2.%d/32", id) },
			stored: stored("filter_id"),
			state:  func() *terraform.InstanceState { return ipFilterDeleteState(nil) },
			config: map[string]any{
				"subdomain_name": redirectSubdomain, "type": "BLACKLIST", "value": "192.0.2.10/32", "comment": "changed",
				"expire_date": "2027-01-01T00:00:00+01:00",
			},
			created: map[string]any{"subdomain_name": redirectSubdomain, "type": "BLACKLIST", "value": "192.0.2.8/32", "comment": "scanner"},
			written: func() map[string]lifecycleAnswer {
				return map[string]lifecycleAnswer{
					"PUT " + filters + "/7": lifecycleData(filter(map[string]any{"comment": "changed", "modified": "2026-10-03T09:00:00+0200"})),
					ipFilterDeleteRoute:     lifecycleDeleted,
				}
			},
		},
	}
}

// rows returns the objects 1 to count.
func (k refreshListKind) rows(count int) []map[string]any {
	rows := make([]map[string]any, count)
	for i := range rows {
		rows[i] = k.row(i + 1)
	}
	return rows
}

// refresh refreshes the object with the passed ID.
func (k refreshListKind) refresh(t *testing.T, client *myrasec.API, id int) *terraform.InstanceState {
	t.Helper()
	state, diags := k.resource().RefreshWithoutUpgrade(context.Background(), k.stored(id), client)
	if diags.HasError() {
		t.Fatalf("refresh of the %s %d: %v", k.name, id, diags)
	}
	return state
}

// refreshListLookupClient is refreshListClient for a resource of a subdomain, with the
// lookup routes of lifecycleLookupClient.
func refreshListLookupClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	if answers == nil {
		answers = map[string]lifecycleAnswer{}
	}
	subdomains := lifecycleSubdomains(subdomainRow(11, redirectSubdomain, "example.com", false))
	for route, answer := range map[string]lifecycleAnswer{
		lifecycleDomainList:          lifecycleDomains(map[string]any{"id": 1, "name": "example.com"}),
		lifecycleSubdomainList:       subdomains,
		lifecycleDomainSubdomainList: subdomains,
	} {
		if _, ok := answers[route]; !ok {
			answers[route] = answer
		}
	}
	return refreshListClient(t, answers)
}

// requestsFor counts the requests the stand-in got for the route.
func requestsFor(api *lifecycleAPI, route string) int {
	count := 0
	for _, got := range api.routes() {
		if got == route {
			count++
		}
	}
	return count
}

// TestRefreshTakesObjectsOfASubdomainFromTheList pins that the refresh of a redirect and of
// an IP filter reads the object from the list of its subdomain, that the state is the one
// the read by ID gives and that the list is asked for in the order of the IDs: neither
// endpoint keeps a fixed order of its own.
func TestRefreshTakesObjectsOfASubdomainFromTheList(t *testing.T) {
	t.Parallel()

	for _, kind := range refreshListKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			api, client := refreshListClient(t, map[string]lifecycleAnswer{kind.list: lifecyclePages(kind.rows(3))})
			listed := kind.refresh(t, client, 2)

			_, plain := lifecycleClient(t, map[string]lifecycleAnswer{kind.single(2): lifecycleData(kind.row(2))})
			byID := kind.refresh(t, plain, 2)

			if listed == nil || byID == nil || listed.Attributes[kind.mark] != kind.marked(2) {
				t.Fatalf("state from the list = %v, state from the read by ID = %v, want the object 2", listed, byID)
			}
			if !maps.Equal(listed.Attributes, byID.Attributes) {
				t.Errorf("state from the list = %v, want the one of the read by ID: %v", listed.Attributes, byID.Attributes)
			}
			if got := api.routes(); !slices.Equal(got, []string{kind.list}) {
				t.Errorf("requests = %v, want one for the list", got)
			}
			if query := api.last(kind.list).query; query.Get("page") != "1" || query.Get("pageSize") != strconv.Itoa(listPageSize) || query.Get("sort") != listPageOrder {
				t.Errorf("query = %v, want the first page in the order of the IDs", query)
			}
		})
	}
}

// TestRefreshOfManyObjectsOfASubdomainSendsOneRequest pins that the objects Terraform
// refreshes side by side share one request.
func TestRefreshOfManyObjectsOfASubdomainSendsOneRequest(t *testing.T) {
	t.Parallel()

	const count = 40
	for _, kind := range refreshListKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			api, client := refreshListClient(t, map[string]lifecycleAnswer{kind.list: lifecyclePages(kind.rows(count))})

			marks := make([]string, count)
			var wg sync.WaitGroup
			for id := 1; id <= count; id++ {
				wg.Go(func() {
					state, diags := kind.resource().RefreshWithoutUpgrade(context.Background(), kind.stored(id), client)
					if !diags.HasError() && state != nil {
						marks[id-1] = state.Attributes[kind.mark]
					}
				})
			}
			wg.Wait()

			for id := 1; id <= count; id++ {
				if marks[id-1] != kind.marked(id) {
					t.Errorf("%s of the object %d = %q, want %q", kind.mark, id, marks[id-1], kind.marked(id))
				}
			}
			if got := api.routes(); !slices.Equal(got, []string{kind.list}) {
				t.Errorf("requests = %v, want one for the list", got)
			}
		})
	}
}

// TestRefreshReadsObjectsOfASubdomainByIDWhenTheListDoesNotShowThem pins that the list never
// decides that a redirect or an IP filter is gone: the read by ID does.
func TestRefreshReadsObjectsOfASubdomainByIDWhenTheListDoesNotShowThem(t *testing.T) {
	t.Parallel()

	for _, kind := range refreshListKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			api, client := refreshListClient(t, map[string]lifecycleAnswer{
				kind.list:      lifecyclePages(kind.rows(3)),
				kind.single(8): lifecycleData(kind.row(8)),
				kind.single(9): lifecycleGone,
			})

			if state := kind.refresh(t, client, 8); state == nil || state.Attributes[kind.mark] != kind.marked(8) {
				t.Errorf("state of the object the list does not show = %v, want the object", state)
			}
			if state := kind.refresh(t, client, 9); state != nil {
				t.Errorf("state of the object that is gone = %v, want none", state)
			}
			if got, want := api.routes(), []string{kind.list, kind.single(8), kind.single(9)}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestWritesOfObjectsOfASubdomainDropTheLists pins that a refresh after the write of a
// redirect or of an IP filter does not read the list from before the write.
func TestWritesOfObjectsOfASubdomainDropTheLists(t *testing.T) {
	t.Parallel()

	for _, kind := range refreshListKinds() {
		for _, tc := range []struct {
			name  string
			write func(t *testing.T, api *lifecycleAPI, client *myrasec.API)
		}{
			{
				name: "update",
				write: func(t *testing.T, _ *lifecycleAPI, client *myrasec.API) {
					state, diags := lifecycleApplyWritten(t, kind.resource(), client, kind.state(), kind.config)
					if diags.HasError() || state == nil || state.Attributes["comment"] != "changed" {
						t.Fatalf("state = %v, diagnostics = %v, want the changed comment", state, diags)
					}
				},
			},
			{
				name: "delete",
				write: func(t *testing.T, _ *lifecycleAPI, client *myrasec.API) {
					if _, diags := lifecycleApply(t, kind.resource(), client, kind.state(), nil); diags.HasError() {
						t.Fatal(diags)
					}
				},
			},
			{
				name: "create",
				write: func(t *testing.T, _ *lifecycleAPI, client *myrasec.API) {
					state, diags := lifecycleApplyWritten(t, kind.resource(), client, nil, kind.created)
					if diags.HasError() || state == nil || state.ID != "8" {
						t.Fatalf("state = %v, diagnostics = %v, want the object 8", state, diags)
					}
				},
			},
		} {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				answers := kind.written()
				answers[kind.list] = lifecyclePages(kind.rows(7))
				answers[kind.create] = lifecycleData(kind.row(8))
				answers[kind.single(8)] = lifecycleData(kind.row(8))
				api, client := refreshListLookupClient(t, answers)

				if state := kind.refresh(t, client, 7); state == nil || state.Attributes[kind.mark] != kind.marked(7) {
					t.Fatalf("state before the write = %v, want the object 7", state)
				}
				if got := requestsFor(api, kind.list); got != 1 {
					t.Fatalf("requests for the list before the write = %d, want 1", got)
				}

				tc.write(t, api, client)
				if lists := refreshListsOf(client); len(lists.lists) != 0 {
					t.Errorf("lists after the write = %d, want none", len(lists.lists))
				}

				lists := requestsFor(api, kind.list)
				if state := kind.refresh(t, client, 7); state == nil || state.Attributes[kind.mark] != kind.marked(7) {
					t.Errorf("state after the write = %v, want the object 7", state)
				}
				if got := requestsFor(api, kind.list) - lists; got != 1 {
					t.Errorf("requests for the list at the refresh after the write = %d, want 1", got)
				}
			})
		}
	}
}

// TestRedirectCreateReadsTheRedirectByID pins that the read after the create of a redirect
// does not ask the list: every create drops the lists, a list would cost a page for every
// created redirect. The stand-in fails a request for the list. The create of an IP filter
// reads nothing, it takes the filter from the answer to the create.
func TestRedirectCreateReadsTheRedirectByID(t *testing.T) {
	t.Parallel()

	kind := refreshListKinds()[0]
	api, client := refreshListLookupClient(t, map[string]lifecycleAnswer{
		kind.create:    lifecycleData(kind.row(8)),
		kind.single(8): lifecycleData(kind.row(8)),
	})

	state, diags := lifecycleApplyWritten(t, kind.resource(), client, nil, kind.created)
	if diags.HasError() || state == nil || state.ID != "8" {
		t.Fatalf("state = %v, diagnostics = %v, want the redirect 8", state, diags)
	}
	if got, want := lifecycleRoutesWithoutLookups(api), []string{kind.create, kind.single(8)}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// TestImportOfObjectsOfASubdomainReadsByID pins that the import of a redirect and of an IP
// filter does not ask the list.
func TestImportOfObjectsOfASubdomainReadsByID(t *testing.T) {
	t.Parallel()

	for _, kind := range refreshListKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			api, client := refreshListLookupClient(t, map[string]lifecycleAnswer{kind.single(7): lifecycleData(kind.row(7))})

			states, err := lifecycleImport(t, kind.resource(), client, redirectSubdomain+":7")
			if err != nil || len(states) != 1 || states[0].Attributes[kind.mark] != kind.marked(7) {
				t.Fatalf("imported = %v, error = %v, want the object 7", states, err)
			}
			if got := api.routes(); slices.Contains(got, kind.list) {
				t.Errorf("requests = %v, want none for the list", got)
			}
		})
	}
}
