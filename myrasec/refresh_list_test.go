package myrasec

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// refreshListClient is lifecycleClient with a client that caches answers, which is what lets
// a refresh take objects from a list. The client sends without a rate limit.
func refreshListClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	if answers == nil {
		answers = map[string]lifecycleAnswer{}
	}
	api := &lifecycleAPI{t: t, answers: answers}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)

	client, err := (Config{APIToken: "token", Language: "en", APIBaseURL: server.URL + "/%s", APICacheTTL: 30}).Client()
	if err != nil {
		t.Fatal(err)
	}
	client.SetRateLimit(0)
	return api, client
}

// dnsRecordListClient is refreshListClient with the lookup of the domains of dnsRecordClient.
func dnsRecordListClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	if answers == nil {
		answers = map[string]lifecycleAnswer{}
	}
	if _, ok := answers[lifecycleDomainList]; !ok {
		answers[lifecycleDomainList] = lifecycleDomains(dnsRecordForward.row(), dnsRecordReverse.row())
	}
	return refreshListClient(t, answers)
}

// dnsRecordRow is the record of the domain 1 with the passed ID the way the API returns it.
func dnsRecordRow(id int) map[string]any {
	return dnsRecordJSON(map[string]any{"id": id, "name": fmt.Sprintf("host-%d.example.com", id)})
}

// dnsRecordRows returns the records 1 to count.
func dnsRecordRows(count int) []map[string]any {
	rows := make([]map[string]any, count)
	for i := range rows {
		rows[i] = dnsRecordRow(i + 1)
	}
	return rows
}

// dnsRecordSingle is the route of the read of a record of the domain 1 by its ID.
func dnsRecordSingle(id int) string {
	return "GET /domain/1/dns-records/" + strconv.Itoa(id)
}

// dnsRecordStored is the state of a record before a refresh: what tells the read which
// record it is.
func dnsRecordStored(domain dnsRecordDomain, id int) *terraform.InstanceState {
	return &terraform.InstanceState{ID: strconv.Itoa(id), Attributes: map[string]string{
		"id": strconv.Itoa(id), "domain_id": strconv.Itoa(domain.id), "domain_name": domain.name,
	}}
}

// dnsRecordRefresh refreshes the record of the domain 1 with the passed ID.
func dnsRecordRefresh(t *testing.T, client *myrasec.API, id int) *terraform.InstanceState {
	t.Helper()
	state, diags := resourceMyrasecDNSRecord().RefreshWithoutUpgrade(context.Background(), dnsRecordStored(dnsRecordForward, id), client)
	if diags.HasError() {
		t.Fatalf("refresh of the record %d: %v", id, diags)
	}
	return state
}

// dnsRecordListPages returns the pages the requests for the DNS record list of the domain 1
// asked for, in their order.
func dnsRecordListPages(api *lifecycleAPI) []string {
	api.mu.Lock()
	defer api.mu.Unlock()

	pages := []string{}
	for _, request := range api.requests {
		if request.route == dnsRecordForward.list() {
			pages = append(pages, request.query.Get("page"))
		}
	}
	return pages
}

// TestDNSRecordRefreshTakesTheRecordFromTheList pins that a refresh reads the record from the
// list of its domain and that the state is the one the read by ID gives, for a record of
// every type.
func TestDNSRecordRefreshTakesTheRecordFromTheList(t *testing.T) {
	t.Parallel()

	for _, tc := range dnsRecordCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{tc.domain.list(): lifecyclePages([]map[string]any{tc.answer})})

			state, diags := resourceMyrasecDNSRecord().RefreshWithoutUpgrade(context.Background(), dnsRecordStored(tc.domain, 5), client)
			if diags.HasError() {
				t.Fatal(diags)
			}
			if state == nil || !maps.Equal(state.Attributes, tc.state) {
				t.Errorf("state = %v, want %v", state, tc.state)
			}
			if got := api.routes(); !slices.Equal(got, []string{tc.domain.list()}) {
				t.Errorf("requests = %v, want one for the list", got)
			}
			if query := api.last(tc.domain.list()).query; query.Get("page") != "1" || query.Get("pageSize") != strconv.Itoa(listPageSize) || query.Has("sort") {
				t.Errorf("query = %v, want the first page in the order of the endpoint", query)
			}
		})
	}
}

// TestDNSRecordRefreshOfManyRecordsSendsOneRequest pins what the list is for: the records of
// a domain that Terraform refreshes side by side share one request.
func TestDNSRecordRefreshOfManyRecordsSendsOneRequest(t *testing.T) {
	t.Parallel()

	const count = 40
	api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{dnsRecordForward.list(): lifecyclePages(dnsRecordRows(count))})

	names := make([]string, count)
	var wg sync.WaitGroup
	for id := 1; id <= count; id++ {
		wg.Go(func() {
			state, diags := resourceMyrasecDNSRecord().RefreshWithoutUpgrade(context.Background(), dnsRecordStored(dnsRecordForward, id), client)
			if !diags.HasError() && state != nil {
				names[id-1] = state.Attributes["name"]
			}
		})
	}
	wg.Wait()

	for id := 1; id <= count; id++ {
		if want := fmt.Sprintf("host-%d.example.com", id); names[id-1] != want {
			t.Errorf("name of the record %d = %q, want %q", id, names[id-1], want)
		}
	}
	if got := api.routes(); !slices.Equal(got, []string{dnsRecordForward.list()}) {
		t.Errorf("requests = %v, want one for the list", got)
	}
}

// TestDNSRecordRefreshRequestsAPageForEveryFourthMiss pins the price of the records the
// pages that are held do not show. Each one costs its read by ID. The first read of the
// domain and every refreshListMisses-th one of them after it cost a page on top. No read
// ever requests the rest of the list.
func TestDNSRecordRefreshRequestsAPageForEveryFourthMiss(t *testing.T) {
	t.Parallel()

	// Three pages. The records are read from the end, so each one is on the last page.
	const count = 2*listPageSize + 100
	const reads = 2*refreshListMisses + 1
	answers := map[string]lifecycleAnswer{dnsRecordForward.list(): lifecyclePages(dnsRecordRows(count))}
	for i := range reads {
		answers[dnsRecordSingle(count-i)] = lifecycleData(dnsRecordRow(count - i))
	}
	api, client := dnsRecordListClient(t, answers)

	pages := []string{}
	for i := range reads {
		id := count - i
		want := []string{dnsRecordSingle(id)}
		switch {
		case i == reads-1:
			// The third page shows the record
			pages = append(pages, "3")
			want = []string{dnsRecordForward.list()}
		case i%refreshListMisses == 0:
			pages = append(pages, strconv.Itoa(i/refreshListMisses+1))
			want = []string{dnsRecordForward.list(), dnsRecordSingle(id)}
		}

		before := len(api.routes())
		state := dnsRecordRefresh(t, client, id)
		if name := fmt.Sprintf("host-%d.example.com", id); state == nil || state.Attributes["name"] != name {
			t.Fatalf("state of the record %d = %v, want the name %q", id, state, name)
		}
		if got := api.routes()[before:]; !slices.Equal(got, want) {
			t.Errorf("requests of the read %d = %v, want %v", i+1, got, want)
		}
		if got := dnsRecordListPages(api); !slices.Equal(got, pages) {
			t.Errorf("pages after the read %d = %v, want %v", i+1, got, pages)
		}
	}

	// Every page is held
	before := len(api.routes())
	for _, id := range []int{1, listPageSize, listPageSize + 1, 2*listPageSize + 1, count - reads} {
		if state := dnsRecordRefresh(t, client, id); state == nil || state.Attributes["record_id"] != strconv.Itoa(id) {
			t.Errorf("state of the record %d = %v, want the record", id, state)
		}
	}
	if got := api.routes()[before:]; len(got) != 0 {
		t.Errorf("requests for records of the pages that are held = %v, want none", got)
	}
}

// TestDNSRecordRefreshReadsByIDWhatTheListDoesNotShow pins that the list never decides that
// a record is gone: the read by ID does.
func TestDNSRecordRefreshReadsByIDWhatTheListDoesNotShow(t *testing.T) {
	t.Parallel()

	api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{
		dnsRecordForward.list(): lifecyclePages(dnsRecordRows(3)),
		dnsRecordSingle(8):      lifecycleData(dnsRecordRow(8)),
		dnsRecordSingle(9):      lifecycleGone,
	})

	if state := dnsRecordRefresh(t, client, 8); state == nil || state.Attributes["name"] != "host-8.example.com" {
		t.Errorf("state of the record the list does not show = %v, want the record", state)
	}
	if state := dnsRecordRefresh(t, client, 9); state != nil {
		t.Errorf("state of the record that is gone = %v, want none", state)
	}
	// The list is complete, so neither read asks for another page
	if got, want := api.routes(), []string{dnsRecordForward.list(), dnsRecordSingle(8), dnsRecordSingle(9)}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// TestDNSRecordRefreshWithoutCacheReadsByID pins that a client without the response cache
// (api_cache_ttl = 0) reads every record by its ID. The stand-in fails a request for the
// list.
func TestDNSRecordRefreshWithoutCacheReadsByID(t *testing.T) {
	t.Parallel()

	api, client := dnsRecordClient(t, map[string]lifecycleAnswer{dnsRecordForward.single(): lifecycleData(dnsRecordJSON(nil))})

	state, diags := resourceMyrasecDNSRecord().RefreshWithoutUpgrade(context.Background(), dnsRecordStored(dnsRecordForward, 5), client)
	if diags.HasError() || state == nil || !maps.Equal(state.Attributes, dnsRecordState(nil).Attributes) {
		t.Fatalf("state = %v, diagnostics = %v, want the record", state, diags)
	}
	if got := api.routes(); !slices.Equal(got, []string{dnsRecordForward.single()}) {
		t.Errorf("requests = %v, want the read by ID", got)
	}
}

// TestDNSRecordListIsNotRequestedAgainAfterARefusal pins that a list the API refuses costs
// one request and not one per record: a user can be allowed to read records and not to list
// them.
func TestDNSRecordListIsNotRequestedAgainAfterARefusal(t *testing.T) {
	t.Parallel()

	api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{
		dnsRecordForward.list(): lifecycleRefusal(http.StatusForbidden, ""),
		dnsRecordSingle(1):      lifecycleData(dnsRecordRow(1)),
		dnsRecordSingle(2):      lifecycleData(dnsRecordRow(2)),
	})

	for id := 1; id <= 2; id++ {
		if state := dnsRecordRefresh(t, client, id); state == nil || state.Attributes["record_id"] != strconv.Itoa(id) {
			t.Errorf("state of the record %d = %v, want the record", id, state)
		}
	}
	if got, want := api.routes(), []string{dnsRecordForward.list(), dnsRecordSingle(1), dnsRecordSingle(2)}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// TestDNSRecordWritesDropTheLists pins that a refresh after a write of a DNS record or of a
// domain does not read the list from before the write.
func TestDNSRecordWritesDropTheLists(t *testing.T) {
	t.Parallel()

	const update = "PUT /domain/1/dns-records/5"
	record := dnsRecordCases()[0]
	changed := dnsRecordJSON(map[string]any{"ttl": 600})

	for _, tc := range []struct {
		name  string
		write func(t *testing.T, api *lifecycleAPI, client *myrasec.API)
		// ttl is the TTL the refresh after the write has to show, empty when the record is gone
		ttl string
	}{
		{
			name: "update of a DNS record",
			write: func(t *testing.T, api *lifecycleAPI, client *myrasec.API) {
				config := maps.Clone(record.config)
				config["ttl"] = 600
				api.mu.Lock()
				api.answers[update] = lifecycleData(changed)
				api.answers[dnsRecordForward.list()] = lifecyclePages([]map[string]any{changed})
				api.mu.Unlock()
				if _, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, dnsRecordState(nil), config); diags.HasError() {
					t.Fatal(diags)
				}
			},
			ttl: "600",
		},
		{
			name: "delete of a DNS record",
			write: func(t *testing.T, api *lifecycleAPI, client *myrasec.API) {
				api.mu.Lock()
				api.answers[dnsRecordForward.delete()] = lifecycleDeleted
				api.answers[dnsRecordForward.list()] = lifecyclePages(nil)
				api.answers[dnsRecordForward.single()] = lifecycleGone
				api.mu.Unlock()
				if _, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, dnsRecordState(nil), nil); diags.HasError() {
					t.Fatal(diags)
				}
			},
		},
		{
			name: "create of a DNS record",
			write: func(t *testing.T, api *lifecycleAPI, client *myrasec.API) {
				config := maps.Clone(record.config)
				config["name"] = "new"
				created := dnsRecordJSON(map[string]any{"id": 6, "name": "new.example.com"})
				api.mu.Lock()
				api.answers[dnsRecordForward.create()] = lifecycleData(created)
				api.answers[dnsRecordSingle(6)] = lifecycleData(created)
				api.answers[dnsRecordForward.list()] = lifecyclePages([]map[string]any{changed, created})
				api.mu.Unlock()
				if _, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, config); diags.HasError() {
					t.Fatal(diags)
				}
			},
			ttl: "600",
		},
		{
			name: "delete of a domain",
			write: func(t *testing.T, api *lifecycleAPI, client *myrasec.API) {
				api.mu.Lock()
				api.answers[domainDeleteRoute] = lifecycleDeleted
				api.answers[dnsRecordForward.list()] = lifecyclePages([]map[string]any{changed})
				api.mu.Unlock()
				if _, diags := lifecycleApply(t, resourceMyrasecDomain(), client, domainDeleteState(nil), nil); diags.HasError() {
					t.Fatal(diags)
				}
			},
			ttl: "600",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{dnsRecordForward.list(): lifecyclePages([]map[string]any{record.answer})})

			if state := dnsRecordRefresh(t, client, 5); state == nil || state.Attributes["ttl"] != "300" {
				t.Fatalf("state before the write = %v, want the TTL 300", state)
			}
			tc.write(t, api, client)
			if lists := refreshListsOf(client); len(lists.lists) != 0 {
				t.Errorf("lists after the write = %d, want none", len(lists.lists))
			}

			state := dnsRecordRefresh(t, client, 5)
			switch {
			case tc.ttl == "" && state != nil:
				t.Errorf("state after the write = %v, want none", state)
			case tc.ttl != "" && (state == nil || state.Attributes["ttl"] != tc.ttl):
				t.Errorf("state after the write = %v, want the TTL %s", state, tc.ttl)
			}
			if got := dnsRecordListPages(api); !slices.Equal(got, []string{"1", "1"}) {
				t.Errorf("pages = %v, want the first page before the write and again after it", got)
			}
		})
	}
}

// TestDNSRecordCreateReadsTheRecordByID pins that the read after a create does not ask the
// list: every create drops the lists, a list would cost a page for every created record.
func TestDNSRecordCreateReadsTheRecordByID(t *testing.T) {
	t.Parallel()

	record := dnsRecordCases()[0]
	api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{
		dnsRecordForward.create(): lifecycleData(record.answer),
		dnsRecordForward.single(): lifecycleData(record.answer),
	})

	state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, record.config)
	if diags.HasError() || state == nil || state.ID != "5" {
		t.Fatalf("state = %v, diagnostics = %v, want the record 5", state, diags)
	}
	if got, want := lifecycleRoutesWithoutLookups(api), []string{dnsRecordForward.create(), dnsRecordForward.single()}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// TestDNSRecordImportReadsTheRecordByID pins that an import does not ask the list.
func TestDNSRecordImportReadsTheRecordByID(t *testing.T) {
	t.Parallel()

	api, client := dnsRecordListClient(t, map[string]lifecycleAnswer{dnsRecordForward.single(): lifecycleData(dnsRecordJSON(nil))})

	states, err := lifecycleImport(t, resourceMyrasecDNSRecord(), client, "example.com:5")
	if err != nil || len(states) != 1 || !maps.Equal(states[0].Attributes, dnsRecordState(nil).Attributes) {
		t.Fatalf("imported = %v, error = %v, want the record", states, err)
	}
	if got := lifecycleRoutesWithoutLookups(api); slices.Contains(got, dnsRecordForward.list()) {
		t.Errorf("requests = %v, want none for the list", got)
	}
}

// TestDNSRecordPageOnItsWayIsNotKeptAfterAWrite pins that a page whose request was sent
// before a write is not used: it can show the records from before the write.
func TestDNSRecordPageOnItsWayIsNotKeptAfterAWrite(t *testing.T) {
	t.Parallel()

	requested, release := make(chan struct{}), make(chan struct{})
	_, client := dnsRecordListClient(t, map[string]lifecycleAnswer{
		dnsRecordForward.list(): func(w http.ResponseWriter, r lifecycleRequest) {
			lifecyclePages(dnsRecordRows(3))(w, r)
		},
	})
	// The stand-in holds its lock while it answers, so the request is held up in the transport
	client.SetHTTPClient(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		close(requested)
		<-release
		return http.DefaultTransport.RoundTrip(r)
	})})

	found := make(chan *myrasec.DNSRecord)
	go func() { found <- listedDNSRecord(context.Background(), client, 1, 2) }()

	<-requested
	forgetRefreshLists(client)
	close(release)

	if record := <-found; record != nil {
		t.Errorf("record = %v, want none from a page that was requested before the write", record)
	}
	lists := refreshListsOf(client)
	lists.mu.Lock()
	defer lists.mu.Unlock()
	for key, list := range lists.lists {
		if len(list.pages) != 0 {
			t.Errorf("the list %s holds %d pages, want none", key, len(list.pages))
		}
	}
}

// roundTripper is a function as a http.RoundTripper.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRefreshListPages pins which pages a list uses, which one it requests next and what
// a page that is not full does to the pages behind it.
func TestRefreshListPages(t *testing.T) {
	t.Parallel()

	const ttl = 30 * time.Second
	start := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	rows := func(first, count int) []myrasec.DNSRecord {
		records := make([]myrasec.DNSRecord, count)
		for i := range records {
			records[i] = myrasec.DNSRecord{ID: first + i}
		}
		return records
	}
	holds := func(list *refreshList, now time.Time, id int) bool {
		return listedIn[myrasec.DNSRecord](list, id, now, ttl) != nil
	}
	store := func(list *refreshList, page int, rows []myrasec.DNSRecord, loaded time.Time) {
		storeRefreshListPage(list, page, rows, func(row myrasec.DNSRecord) int { return row.ID }, loaded)
	}

	t.Run("an empty list asks for the first page", func(t *testing.T) {
		list := &refreshList{}
		if got := list.next(start, ttl); got != 1 {
			t.Errorf("next = %d, want 1", got)
		}
	})

	t.Run("a full page is followed by the next one, a page that is not full ends the list", func(t *testing.T) {
		list := &refreshList{}
		store(list, 1, rows(1, listPageSize), start)
		if got := list.next(start, ttl); got != 2 {
			t.Errorf("next after a full page = %d, want 2", got)
		}
		store(list, 2, rows(listPageSize+1, 10), start)
		if got := list.next(start, ttl); got != 0 {
			t.Errorf("next after a page that is not full = %d, want 0", got)
		}
		if !holds(list, start, 1) || !holds(list, start, listPageSize+10) || holds(list, start, listPageSize+11) {
			t.Error("the list does not hold exactly the records of its two pages")
		}
	})

	t.Run("a page is used for the TTL and then requested again", func(t *testing.T) {
		list := &refreshList{}
		store(list, 1, rows(1, listPageSize), start)
		store(list, 2, rows(listPageSize+1, 10), start.Add(20*time.Second))

		last := start.Add(ttl - time.Nanosecond)
		if !holds(list, last, 1) || list.next(last, ttl) != 0 {
			t.Error("the first page is not used up to the end of its TTL")
		}
		expired := start.Add(ttl)
		if holds(list, expired, 1) {
			t.Error("a record of a page as old as the TTL is still used")
		}
		if !holds(list, expired, listPageSize+1) {
			t.Error("a record of the younger page is not used")
		}
		if got := list.next(expired, ttl); got != 1 {
			t.Errorf("next = %d, want the page that is too old", got)
		}

		store(list, 1, rows(1, listPageSize), expired)
		if !holds(list, expired, 1) || list.next(expired, ttl) != 0 {
			t.Error("the page that was requested again is not used")
		}
	})

	t.Run("a page that is no longer full drops the pages behind it", func(t *testing.T) {
		list := &refreshList{}
		store(list, 1, rows(1, listPageSize), start)
		store(list, 2, rows(listPageSize+1, listPageSize), start)
		store(list, 3, rows(2*listPageSize+1, 5), start)

		store(list, 1, rows(1, 7), start.Add(ttl))
		if len(list.pages) != 1 || list.next(start.Add(ttl), ttl) != 0 {
			t.Errorf("pages = %d, want the one page that ends the list", len(list.pages))
		}
		if holds(list, start.Add(ttl), listPageSize+1) {
			t.Error("a record of a dropped page is still used")
		}
	})

	t.Run("a last page that became full is followed by the next one", func(t *testing.T) {
		list := &refreshList{}
		store(list, 1, rows(1, 10), start)
		store(list, 1, rows(1, listPageSize), start.Add(ttl))
		if got := list.next(start.Add(ttl), ttl); got != 2 {
			t.Errorf("next = %d, want 2", got)
		}
	})

	t.Run("a page that repeats the one before ends the list", func(t *testing.T) {
		list := &refreshList{}
		store(list, 1, rows(1, listPageSize), start)
		store(list, 2, rows(1, listPageSize), start)
		if got := list.next(start, ttl); got != 0 {
			t.Errorf("next = %d, want 0: the endpoint ignores the page parameter", got)
		}
	})

	t.Run("a record without an ID is not held", func(t *testing.T) {
		list := &refreshList{}
		store(list, 1, []myrasec.DNSRecord{{ID: 0}, {ID: 4}}, start)
		if holds(list, start, 0) || !holds(list, start, 4) {
			t.Error("the list does not hold exactly the record with an ID")
		}
	})
}

// TestUseRefreshLists pins which clients use the lists.
func TestUseRefreshLists(t *testing.T) {
	t.Parallel()

	_, cached := dnsRecordListClient(t, nil)
	if lists := refreshListsOf(cached); lists == nil || lists.ttl != 30*time.Second {
		t.Errorf("lists of a client with api_cache_ttl = 30: %+v, want lists with a TTL of 30 s", lists)
	}

	_, plain := dnsRecordClient(t, nil)
	if lists := refreshListsOf(plain); lists != nil {
		t.Errorf("lists of a client without the response cache: %+v, want none", lists)
	}
	if lists := refreshListsOf(nil); lists != nil {
		t.Errorf("lists without a client: %+v, want none", lists)
	}

	// Neither call does anything
	forgetRefreshLists(plain)
	forgetRefreshLists(nil)
	if record := listedDNSRecord(context.Background(), plain, 1, 5); record != nil {
		t.Errorf("record from the list of a client without lists = %v, want none", record)
	}
}
