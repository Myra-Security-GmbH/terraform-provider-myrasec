package myrasec

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// The dates of a record. The API writes the time zone offset of a date without the colon,
// the state holds the date in RFC3339.
const (
	dataSourceReadCreatedAPI  = "2026-10-01T08:00:00+0200"
	dataSourceReadCreated     = "2026-10-01T08:00:00+02:00"
	dataSourceReadModifiedAPI = "2026-10-02T09:30:00+0000"
	dataSourceReadModified    = "2026-10-02T09:30:00Z"
)

// dataSourceReadFailures are answers of the API a read has to report as an error: a 403
// with a message, a 403 without a body and a server error. The message is the one the API
// sends for an object that does not exist. A list below a domain, a tag or credentials
// gets it when that object is gone. For the other lists it stands for any refusal that
// comes with a message.
var dataSourceReadFailures = []apiErrorCase{
	{name: "missing object", status: http.StatusForbidden, message: "The entity does not exist."},
	{name: "denied without body", status: http.StatusForbidden},
	{name: "server error", status: http.StatusInternalServerError, message: "server error"},
}

// dataSourceReadLookupFailures are the answers a request before the list can get. The
// message of a missing object is not among them: the API answers a search for a name it
// does not know with an empty list.
var dataSourceReadLookupFailures = dataSourceReadFailures[1:]

// dataSourceReadDomainRoutes are the routes the API client finds a domain on
var dataSourceReadDomainRoutes = []string{"/domains", "/subdomains", "/domain/17/subdomains"}

// dataSourceReadDomainLookup is the lookup of the domain by its name.
var dataSourceReadDomainLookup = dataSourceReadLookup{
	requests: []string{"GET /domains?search=example.com"},
	byName:   true,
	summary:  "Error fetching domain for given domain name",
}

// dataSourceReadSubdomainLookup is the lookup of the domain by the name of its subdomain. It
// is left to the API client and starts with the search for the subdomain.
var dataSourceReadSubdomainLookup = dataSourceReadLookup{
	first:   "GET /subdomains?search=www.example.com",
	routes:  dataSourceReadDomainRoutes,
	byName:  true,
	summary: "Error fetching domain for given subdomain name",
}

// dataSourceReadAPI is a stand-in for the routes the data sources read. It serves GET
// requests only.
//
// For the lookups it knows the user 42 of the credentials, the domain example.com with the
// ID 17, its subdomain www.example.com and the tag 7, in the list of the tags and by its
// ID. It searches the domain like domainFound and the subdomain like subdomainFound. A
// read may only request the lookup routes that lookups names.
//
// A route in lists is served in pages when the request asks for a page and whole
// otherwise. Every request is recorded with its query. A request with another method, for
// an unknown route or for a lookup route the read may not use fails the test.
type dataSourceReadAPI struct {
	t *testing.T
	// lists holds the rows of the list routes by their path
	lists map[string][]map[string]any
	// lookups holds the paths of the lookup routes the read may request
	lookups []string
	// nothingFound lets the searches for the domain and the subdomain find nothing
	nothingFound bool
	// failure is the answer to every request for failPath and, with failFirst, to the first
	// request whatever it asks for
	failure   apiErrorCase
	failPath  string
	failFirst bool

	// The handler runs on the goroutine of the test server.
	mu       sync.Mutex
	requests []string
}

func (a *dataSourceReadAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()

	query := r.URL.Query()
	request := r.Method + " " + r.URL.Path
	if encoded := query.Encode(); encoded != "" {
		request += "?" + encoded
	}
	a.requests = append(a.requests, request)

	rows, listed := a.lists[r.URL.Path]
	if r.Method != http.MethodGet || (!listed && !slices.Contains(a.lookups, r.URL.Path)) {
		a.t.Errorf("unexpected request: %s", request)
		w.WriteHeader(http.StatusNotFound)
		return
	}

	if (a.failFirst && len(a.requests) == 1) || (a.failPath != "" && r.URL.Path == a.failPath) {
		if a.failure.message == "" {
			w.WriteHeader(a.failure.status)
			return
		}
		accessError(w, a.failure.status, a.failure.message)
		return
	}

	if listed {
		accessResponse(w, dataSourceReadPage(rows, query))
		return
	}

	found := []any{}
	switch r.URL.Path {
	case "/user/me":
		found = append(found, map[string]any{"id": 42, "login": "user@example.com"})
	case "/domains":
		domain := map[string]any{"id": 17, "name": "example.com"}
		if !a.nothingFound && domainFound(domain, query.Get("search")) {
			found = append(found, domain)
		}
	case "/subdomains", "/domain/17/subdomains":
		subdomain := subdomainRow(170, "www.example.com", "example.com", false)
		if !a.nothingFound && subdomainFound(subdomain, query.Get("search")) {
			found = append(found, subdomain)
		}
	case "/tags", "/tags/7":
		found = append(found, map[string]any{"id": 7, "name": "cache", "type": "CACHE", "assignments": []any{}})
	default:
		a.t.Errorf("the stand-in has no lookup route %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	accessResponse(w, found)
}

// sent returns the requests recorded so far
func (a *dataSourceReadAPI) sent() []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.requests)
}

// dataSourceReadPage returns the rows of the page the query asks for. A query without a
// page gets every row.
func dataSourceReadPage(rows []map[string]any, query url.Values) []map[string]any {
	if !query.Has("page") {
		return rows
	}

	page, _ := strconv.Atoi(query.Get("page"))
	size, _ := strconv.Atoi(query.Get("pageSize"))
	first := min((page-1)*size, len(rows))

	return rows[first:min(first+size, len(rows))]
}

// dataSourceReadListRequest returns the request for a list as the stand-in records it. A
// page above 0 adds the paging parameters.
func dataSourceReadListRequest(path string, query map[string]string, page int) string {
	return dataSourceReadOrderedListRequest(path, query, page, listPageSize, false)
}

// dataSourceReadOrderedListRequest is dataSourceReadListRequest for a list that can be read
// in the order of the endpoint itself, without the sort parameter
func dataSourceReadOrderedListRequest(path string, query map[string]string, page, pageSize int, endpointOrder bool) string {
	values := url.Values{}
	for name, value := range query {
		values.Set(name, value)
	}
	if page > 0 {
		values.Set("page", strconv.Itoa(page))
		values.Set("pageSize", strconv.Itoa(pageSize))
		// A page walk asks for the rows in the order of their ID, see listPageOrder.
		if !endpointOrder {
			values.Set("sort", listPageOrder)
		}
	}

	request := http.MethodGet + " " + path
	if encoded := values.Encode(); encoded != "" {
		request += "?" + encoded
	}

	return request
}

// dataSourceReadPath returns the path of a request as the stand-in records it
func dataSourceReadPath(request string) string {
	path, _, _ := strings.Cut(strings.TrimPrefix(request, http.MethodGet+" "), "?")
	return path
}

// dataSourceReadHash returns the SHA-256 of a content in hexadecimal digits, the form the
// state holds a content in.
func dataSourceReadHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// dataSourceReadFilter returns a configuration with the passed filter block
func dataSourceReadFilter(values map[string]any) map[string]any {
	return map[string]any{"filter": []any{values}}
}

// dataSourceReadRun reads the data source with the configuration against the stand-in. It
// returns the state, the diagnostics of the read and the requests the stand-in got.
func dataSourceReadRun(t *testing.T, resource *schema.Resource, config map[string]any, api *dataSourceReadAPI) (*schema.ResourceData, diag.Diagnostics, []string) {
	t.Helper()

	d := schema.TestResourceDataRaw(t, resource.Schema, config)
	diags := resource.ReadContext(context.Background(), d, domainTestClient(t, api))

	return d, diags, api.sent()
}

// dataSourceReadPlain turns a value of the state into plain lists and maps that
// reflect.DeepEqual can compare: a set becomes a list ordered by its values and a list
// without elements is never nil.
func dataSourceReadPlain(value any) any {
	switch v := value.(type) {
	case *schema.Set:
		list := dataSourceReadPlain(v.List()).([]any)
		sort.Slice(list, func(i, j int) bool { return fmt.Sprint(list[i]) < fmt.Sprint(list[j]) })
		return list
	case []any:
		list := make([]any, len(v))
		for i := range v {
			list[i] = dataSourceReadPlain(v[i])
		}
		return list
	case map[string]any:
		plain := make(map[string]any, len(v))
		for name, element := range v {
			plain[name] = dataSourceReadPlain(element)
		}
		return plain
	}

	return value
}

// dataSourceReadCheckRows compares the rows of a list in the state with the wanted rows,
// attribute by attribute. An attribute that only one of the two rows holds is a difference.
func dataSourceReadCheckRows(t *testing.T, d *schema.ResourceData, attribute string, want []map[string]any) {
	t.Helper()

	got := d.Get(attribute).([]any)
	if len(got) != len(want) {
		t.Errorf("%s holds %d rows, want %d", attribute, len(got), len(want))
		return
	}

	for i := range want {
		row, ok := dataSourceReadPlain(got[i]).(map[string]any)
		if !ok {
			t.Errorf("%s.%d = %#v, want an object", attribute, i, got[i])
			continue
		}
		wanted := dataSourceReadPlain(want[i]).(map[string]any)

		names := slices.Collect(maps.Keys(row))
		for name := range wanted {
			if _, held := row[name]; !held {
				names = append(names, name)
			}
		}
		slices.Sort(names)

		for _, name := range names {
			if !reflect.DeepEqual(row[name], wanted[name]) {
				t.Errorf("%s.%d.%s = %#v, want %#v", attribute, i, name, row[name], wanted[name])
			}
		}
	}
}

// dataSourceReadCheckRead checks a read that succeeded: no diagnostics, an ID and the
// wanted rows in the state.
func dataSourceReadCheckRead(t *testing.T, d *schema.ResourceData, diags diag.Diagnostics, attribute string, want []map[string]any) {
	t.Helper()

	if len(diags) != 0 {
		t.Errorf("diagnostics = %v, want none", diags)
	}
	if d.Id() == "" {
		t.Error("no ID was set")
	}
	dataSourceReadCheckRows(t, d, attribute, want)
}

// dataSourceReadCheckNoState checks the state after a failed read: no ID and no rows
func dataSourceReadCheckNoState(t *testing.T, d *schema.ResourceData, attribute string) {
	t.Helper()

	if d.Id() != "" {
		t.Errorf("ID = %q, want none after a failed read", d.Id())
	}
	if rows := d.Get(attribute).([]any); len(rows) != 0 {
		t.Errorf("%s = %v, want no rows after a failed read", attribute, rows)
	}
}

// dataSourceReadCheckFailure checks a read the API answered with the failure: one error
// that holds the message of the API, no ID and no rows in the state.
func dataSourceReadCheckFailure(t *testing.T, d *schema.ResourceData, diags diag.Diagnostics, attribute string, failure apiErrorCase) {
	t.Helper()

	detail := wantErrorDetail(failure.status, failure.message)
	if len(diags) != 1 || diags[0].Severity != diag.Error || !strings.Contains(diags[0].Detail, detail) {
		t.Errorf("diagnostics = %v, want one error that holds %q", diags, detail)
	}
	dataSourceReadCheckNoState(t, d, attribute)
}

// dataSourceReadLookup describes the requests a read sends before the list.
//
// A lookup is either compared as a whole (requests) or left to the API client (routes).
// How the client finds the user of the credentials or the domain of a subdomain is its own
// business: it may request the routes as often as it likes and in any order.
type dataSourceReadLookup struct {
	// requests holds the requests before the list in their order. With them the requests
	// of the read are compared as a whole.
	requests []string
	// routes holds the paths of the lookup routes the API client may request. With them
	// only first and the requests for the list are compared.
	routes []string
	// first is the first request of a lookup the API client does. It shows which lookup of
	// the client the provider chose. Empty leaves it out of the comparison.
	first string
	// byName marks the lookup of a domain by its name or by the name of its subdomain
	byName bool
	// summary is the summary of the error a failed lookup is reported with. Empty leaves
	// it out of the comparison.
	summary string
}

// dataSourceReadVariant is a further configuration of a data source that is read against
// the rows of its case.
type dataSourceReadVariant struct {
	name   string
	config map[string]any
	// query holds the parameters of the list for this configuration. It is never taken
	// from the case: most variants are there to leave a parameter out.
	query map[string]string
	// want holds the rows of the state when the provider itself filters the list. Without
	// it the state has to hold every row of the case.
	want []map[string]any
}

// dataSourceReadCase describes the read of one data source.
type dataSourceReadCase struct {
	// name starts with the name of the data source in the provider
	name     string
	resource func() *schema.Resource
	// config is the configuration, for most data sources the filter
	config map[string]any
	// lookup describes the requests the read sends before the list
	lookup dataSourceReadLookup
	// path is the route of the list, query holds the parameters the configuration is
	// translated into
	path  string
	query map[string]string
	// paged marks a list that is read page by page
	paged bool
	// endpointOrder marks a paged list that is read in the order of the endpoint itself:
	// its requests carry no sort parameter
	endpointOrder bool
	// attribute is the list in the state. idAttribute is the attribute of its rows that
	// holds the ID of the object, "id" when it is empty.
	attribute   string
	idAttribute string
	// rows holds the objects the API lists, want the row of the state for each of them
	rows []map[string]any
	want []map[string]any
	// variants holds further configurations that are read once
	variants []dataSourceReadVariant
	// withoutDates holds the forms of the first row that lack dates, see
	// TestDataSourceReadRowsWithoutDates
	withoutDates []dataSourceReadDateless
}

// hasLookup reports whether the read sends a request before the list
func (tc dataSourceReadCase) hasLookup() bool {
	return len(tc.lookup.requests) > 0 || len(tc.lookup.routes) > 0
}

// listRequests returns the requests for the list of a read that needs the passed number
// of pages
func (tc dataSourceReadCase) listRequests(query map[string]string, pages int) []string {
	if !tc.paged {
		return []string{dataSourceReadOrderedListRequest(tc.path, query, 0, 0, tc.endpointOrder)}
	}

	// A list of more than one page is walked a second time with smaller pages. The lists of
	// the cases are short enough to take as many of those.
	sizes := []int{listPageSize}
	if pages > 1 {
		sizes = append(sizes, secondWalkPageSize)
	}

	var requests []string
	for _, size := range sizes {
		for page := 1; page <= pages; page++ {
			requests = append(requests, dataSourceReadOrderedListRequest(tc.path, query, page, size, tc.endpointOrder))
		}
	}

	return requests
}

// onList returns those of the passed requests that ask for the list
func (tc dataSourceReadCase) onList(requests []string) []string {
	list := http.MethodGet + " " + tc.path

	return slices.DeleteFunc(slices.Clone(requests), func(request string) bool {
		return request != list && !strings.HasPrefix(request, list+"?")
	})
}

// checkRequests compares the recorded requests with those of a read whose list has the
// passed number of pages. After a lookup that is left to the API client only its first
// request and the requests for the list are compared.
func (tc dataSourceReadCase) checkRequests(t *testing.T, got []string, query map[string]string, pages int) {
	t.Helper()

	list := tc.listRequests(query, pages)
	if len(tc.lookup.routes) == 0 {
		if want := append(slices.Clone(tc.lookup.requests), list...); !slices.Equal(got, want) {
			t.Errorf("requests = %q, want %q", got, want)
		}
		return
	}

	if first := tc.lookup.first; first != "" && (len(got) == 0 || got[0] != first) {
		t.Errorf("requests = %q, want %q first", got, first)
	}
	if listed := tc.onList(got); !slices.Equal(listed, list) {
		t.Errorf("requests for the list = %q, want %q", listed, list)
	}
}

// firstLookup returns the first request of the lookup where it is compared
func (tc dataSourceReadCase) firstLookup() string {
	if len(tc.lookup.requests) > 0 {
		return tc.lookup.requests[0]
	}

	return tc.lookup.first
}

// checkLookupFailed checks a read whose lookup failed: one error with the summary of the
// lookup, where it is compared, no ID and no rows in the state. The list was not
// requested. Where the first request of the lookup is compared, it is the wanted one. How
// often the API client repeats a lookup is not compared.
func (tc dataSourceReadCase) checkLookupFailed(t *testing.T, d *schema.ResourceData, diags diag.Diagnostics, got []string) {
	t.Helper()

	if len(diags) != 1 || diags[0].Severity != diag.Error {
		t.Errorf("diagnostics = %v, want one error", diags)
	} else if summary := tc.lookup.summary; summary != "" && diags[0].Summary != summary {
		t.Errorf("summary of the error = %q, want %q", diags[0].Summary, summary)
	}
	dataSourceReadCheckNoState(t, d, tc.attribute)

	if first := tc.firstLookup(); first != "" && (len(got) == 0 || got[0] != first) {
		t.Errorf("requests = %q, want %q first", got, first)
	}
	if listed := tc.onList(got); len(listed) != 0 {
		t.Errorf("requests for the list = %q, want none", listed)
	}
}

// api returns a stand-in that lists the passed rows on the route of the case and serves
// the lookup routes of the case
func (tc dataSourceReadCase) api(t *testing.T, rows []map[string]any) *dataSourceReadAPI {
	api := &dataSourceReadAPI{t: t, lists: map[string][]map[string]any{tc.path: rows}, lookups: slices.Clone(tc.lookup.routes)}
	for _, request := range tc.lookup.requests {
		api.lookups = append(api.lookups, dataSourceReadPath(request))
	}

	return api
}

// dataSourceReadCases returns one case for every data source whose read is a list of
// objects. The waiting rooms have two cases: they are listed by the subdomain or by the
// domain.
func dataSourceReadCases() []dataSourceReadCase {
	const (
		createdAPI, created   = dataSourceReadCreatedAPI, dataSourceReadCreated
		modifiedAPI, modified = dataSourceReadModifiedAPI, dataSourceReadModified
	)
	filter := dataSourceReadFilter

	domainLookup, subdomainLookup := dataSourceReadDomainLookup, dataSourceReadSubdomainLookup

	// The rows without the dates of their record.
	dateless := []dataSourceReadDateless{
		dataSourceReadWithout("created"), dataSourceReadWithout("modified"), dataSourceReadWithout("created", "modified"),
	}

	waitingRooms := []map[string]any{
		{
			"id": 1701, "name": "checkout", "vhostId": 170, "subDomainName": "www.example.com", "maxConcurrent": 300,
			"sessionTimeout": 200, "waitRefresh": 30, "paths": []string{"/checkout", "/cart"}, "created": createdAPI, "modified": modifiedAPI,
		},
		{
			"id": 1702, "name": "sale", "vhostId": 171, "subDomainName": "www.example.com", "maxConcurrent": 50,
			"sessionTimeout": 120, "waitRefresh": 15, "paths": []string{"."}, "created": createdAPI, "modified": modifiedAPI,
		},
	}
	// The paths are a set, the comparison orders them by their value.
	waitingRoomsWant := []map[string]any{
		{
			"waitingroom_id": 1701, "name": "checkout", "vhost_id": 170, "subdomain_name": "www.example.com", "max_concurrent": 300,
			"session_timeout": 200, "wait_refresh": 30, "paths": []any{"/cart", "/checkout"}, "created": created, "modified": modified,
		},
		{
			"waitingroom_id": 1702, "name": "sale", "vhost_id": 171, "subdomain_name": "www.example.com", "max_concurrent": 50,
			"session_timeout": 120, "wait_refresh": 15, "paths": []any{"."}, "created": created, "modified": modified,
		},
	}

	wafActionsWant := []map[string]any{
		{"name": "Allow", "type": "allow", "available_phases": 1, "force_custom_values": false, "created": created, "modified": modified},
		{"name": "Block", "type": "block", "available_phases": 1, "force_custom_values": false, "created": "", "modified": ""},
		{"name": "Add header", "type": "add_header", "available_phases": 3, "force_custom_values": true, "created": "", "modified": ""},
	}

	wafConditionsWant := []map[string]any{
		{
			"id": 1601, "name": "custom_header", "matching_type": "IREGEX", "alias": "Custom header", "key": "X-Example", "value": "yes",
			"category": "HEADER", "available_phases": 3, "force_custom_values": true, "created": created, "modified": modified,
		},
		{
			"id": 1602, "name": "url", "matching_type": "PREFIX", "alias": "Path", "key": "", "value": "/shop",
			"category": "REQUEST", "available_phases": 1, "force_custom_values": false, "created": "", "modified": "",
		},
		{
			"id": 1603, "name": "host", "matching_type": "EXACT", "alias": "Host header", "key": "", "value": "www.example.com",
			"category": "HEADER", "available_phases": 1, "force_custom_values": false, "created": "", "modified": "",
		},
	}

	return []dataSourceReadCase{
		{
			name:     "myrasec_api_keys",
			resource: dataSourceMyrasecApiKeys,
			config:   filter(map[string]any{"name": "deploy"}),
			// The API client asks for the user of the credentials to build the route of the
			// list. When and how often it does so is not compared.
			lookup:       dataSourceReadLookup{routes: []string{"/user/me"}},
			path:         "/user/42/api-keys",
			query:        map[string]string{"search": "deploy"},
			paged:        true,
			attribute:    "keys",
			withoutDates: dateless,
			rows: []map[string]any{
				{"id": 101, "name": "deploy", "key": "key-of-deploy", "created": createdAPI, "modified": modifiedAPI},
				{"id": 102, "name": "deploy staging", "key": "key-of-staging", "created": createdAPI, "modified": modifiedAPI},
			},
			want: []map[string]any{
				{"id": 101, "name": "deploy", "key": "key-of-deploy", "created": created, "modified": modified},
				{"id": 102, "name": "deploy staging", "key": "key-of-staging", "created": created, "modified": modified},
			},
			variants: []dataSourceReadVariant{
				{name: "empty filter", config: filter(map[string]any{})},
			},
		},
		{
			name:         "myrasec_cache_settings",
			resource:     dataSourceMyrasecCacheSettings,
			config:       filter(map[string]any{"subdomain_name": "www.example.com", "path": "/assets"}),
			lookup:       subdomainLookup,
			path:         "/domain/17/www.example.com/cache-settings",
			query:        map[string]string{"search": "/assets"},
			paged:        true,
			attribute:    "settings",
			withoutDates: dateless,
			rows: []map[string]any{
				{
					"id": 201, "type": "prefix", "path": "/assets", "ttl": 3600, "notFoundTtl": 60, "sort": 1, "enabled": true,
					"enforce": false, "comment": "static files", "created": createdAPI, "modified": modifiedAPI,
				},
				{
					"id": 202, "type": "exact", "path": "/assets/app.js", "ttl": 300, "notFoundTtl": 30, "sort": 2, "enabled": false,
					"enforce": true, "created": createdAPI, "modified": modifiedAPI,
				},
				// The API sends "enabled" with every setting. This row has none: the provider
				// must not fail on it and reads it as not enabled.
				{
					"id": 203, "type": "suffix", "path": "/assets/fonts", "ttl": 86400, "notFoundTtl": 10, "sort": 3,
					"enforce": true, "created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 201, "type": "prefix", "path": "/assets", "ttl": 3600, "not_found_ttl": 60, "sort": 1, "enabled": true,
					"enforce": false, "comment": "static files", "created": created, "modified": modified,
				},
				{
					"id": 202, "type": "exact", "path": "/assets/app.js", "ttl": 300, "not_found_ttl": 30, "sort": 2, "enabled": false,
					"enforce": true, "comment": "", "created": created, "modified": modified,
				},
				{
					"id": 203, "type": "suffix", "path": "/assets/fonts", "ttl": 86400, "not_found_ttl": 10, "sort": 3, "enabled": false,
					"enforce": true, "comment": "", "created": created, "modified": modified,
				},
			},
			variants: []dataSourceReadVariant{
				{name: "without a path", config: filter(map[string]any{"subdomain_name": "www.example.com"})},
			},
		},
		{
			name:      "myrasec_error_pages",
			resource:  dataSourceMyrasecErrorPages,
			config:    filter(map[string]any{"domain_name": "example.com"}),
			lookup:    domainLookup,
			path:      "/domain/17/errorpages",
			paged:     true,
			attribute: "error_pages",
			rows: []map[string]any{
				{
					"id": 301, "errorCode": 404, "subDomainName": "www.example.com", "content": "<html>not found</html>",
					"created": createdAPI, "modified": modifiedAPI,
				},
				// A page without dates has empty dates in the state.
				{"id": 302, "errorCode": 502, "subDomainName": "shop.example.com", "content": "<html>bad gateway</html>"},
			},
			want: []map[string]any{
				{"id": 301, "error_code": 404, "subdomain_name": "www.example.com", "created": created, "modified": modified},
				{"id": 302, "error_code": 502, "subdomain_name": "shop.example.com", "created": "", "modified": ""},
			},
		},
		{
			name:         "myrasec_ip_filters",
			resource:     dataSourceMyrasecIPFilters,
			config:       filter(map[string]any{"subdomain_name": "www.example.com", "search": "192.0.2", "type": "BLACKLIST"}),
			lookup:       subdomainLookup,
			path:         "/domain/17/ip-filters/www.example.com",
			query:        map[string]string{"search": "192.0.2", "type": "BLACKLIST"},
			paged:        true,
			attribute:    "ipfilters",
			withoutDates: dateless,
			rows: []map[string]any{
				{
					"id": 401, "type": "BLACKLIST", "value": "192.0.2.10/32", "enabled": true, "comment": "scanner",
					"expireDate": "2027-01-01T00:00:00+0100", "subDomainName": "www.example.com", "created": createdAPI, "modified": modifiedAPI,
				},
				// A filter that does not expire has an empty date in the state.
				{
					"id": 402, "type": "BLACKLIST", "value": "192.0.2.128/25", "enabled": false,
					"subDomainName": "www.example.com", "created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 401, "type": "BLACKLIST", "value": "192.0.2.10/32", "enabled": true, "comment": "scanner",
					"expire_date": "2027-01-01T00:00:00+01:00", "created": created, "modified": modified,
				},
				{
					"id": 402, "type": "BLACKLIST", "value": "192.0.2.128/25", "enabled": false, "comment": "",
					"expire_date": "", "created": created, "modified": modified,
				},
			},
			variants: []dataSourceReadVariant{
				{name: "only the subdomain", config: filter(map[string]any{"subdomain_name": "www.example.com"})},
			},
		},
		{
			name:     "myrasec_ip_ranges",
			resource: dataSourceMyrasecIPRanges,
			config:   filter(map[string]any{"search": "198.51.100", "type": "ipv4"}),
			path:     "/ip-ranges",
			// The data source lists the enabled ranges only.
			query:        map[string]string{"enabled": "true", "search": "198.51.100", "ipVersion": "ipv4"},
			paged:        true,
			attribute:    "ipranges",
			withoutDates: dateless,
			rows: []map[string]any{
				{
					"id": 501, "network": "198.51.100.0/25", "enabled": true, "comment": "edge", "validFrom": "2026-01-01T00:00:00+0100",
					"validTo": "2027-01-01T00:00:00+0100", "created": createdAPI, "modified": modifiedAPI,
				},
				// A range without an end has an empty date in the state.
				{
					"id": 502, "network": "198.51.100.128/25", "enabled": true, "validFrom": "2026-06-01T00:00:00+0200",
					"validTo": nil, "created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 501, "network": "198.51.100.0/25", "enabled": true, "comment": "edge", "valid_from": "2026-01-01T00:00:00+01:00",
					"valid_to": "2027-01-01T00:00:00+01:00", "created": created, "modified": modified,
				},
				{
					"id": 502, "network": "198.51.100.128/25", "enabled": true, "comment": "", "valid_from": "2026-06-01T00:00:00+02:00",
					"valid_to": "", "created": created, "modified": modified,
				},
			},
			variants: []dataSourceReadVariant{
				{name: "without a filter", config: map[string]any{}, query: map[string]string{"enabled": "true"}},
			},
		},
		{
			name:      "myrasec_maintenance_templates",
			resource:  dataSourceMyrasecMaintenanceTemplates,
			config:    filter(map[string]any{"domain_name": "example.com"}),
			lookup:    domainLookup,
			path:      "/domain/17/maintenance-templates",
			paged:     true,
			attribute: "maintenance_templates",
			rows: []map[string]any{
				{"id": 601, "name": "planned work", "content": "<html>planned work</html>", "created": createdAPI, "modified": modifiedAPI},
				{"id": 602, "name": "outage", "content": "<html>outage</html>"},
			},
			want: []map[string]any{
				{
					"id": 601, "name": "planned work", "content_hash": dataSourceReadHash("<html>planned work</html>"),
					"created": created, "modified": modified,
				},
				{"id": 602, "name": "outage", "content_hash": dataSourceReadHash("<html>outage</html>"), "created": "", "modified": ""},
			},
		},
		{
			name:     "myrasec_maintenances",
			resource: dataSourceMyrasecMaintenances,
			config:   filter(map[string]any{"subdomain_name": "www.example.com"}),
			// The provider looks for a domain with exactly the name of the filter first.
			// There is none for the name of a subdomain: the lookup of its domain follows
			// and is left to the API client. See TestDataSourceReadMaintenancesLookup.
			lookup: dataSourceReadLookup{
				first:   dataSourceReadListRequest("/domains", map[string]string{"search": "www.example.com"}, 1),
				routes:  dataSourceReadDomainRoutes,
				byName:  true,
				summary: "Error fetching domain for given subdomain name",
			},
			path:      "/domain/17/www.example.com/maintenances",
			paged:     true,
			attribute: "maintenances",
			// A maintenance without its dates is no row of the API. The provider must not
			// fail on it all the same.
			withoutDates: []dataSourceReadDateless{
				dataSourceReadWithout("start"), dataSourceReadWithout("end"), dataSourceReadWithout("start", "end"),
			},
			rows: []map[string]any{
				{
					"id": 701, "start": "2026-12-24T22:00:00+0100", "end": "2026-12-25T02:00:00+0100", "active": true,
					"content": "<html>back soon</html>", "fqdn": "www.example.com", "created": createdAPI, "modified": modifiedAPI,
				},
				// The API sends the name without the trailing dot. This row has one to tell
				// the name of the row from the name in the filter: the state holds the
				// name as the API sent it.
				{
					"id": 702, "start": "2027-01-10T01:00:00+0000", "end": "2027-01-10T03:00:00+0000", "active": false,
					"content": "<html>update</html>", "fqdn": "www.example.com.",
				},
			},
			want: []map[string]any{
				{
					"id": 701, "start": "2026-12-24T22:00:00+01:00", "end": "2026-12-25T02:00:00+01:00", "active": true,
					"content_hash": dataSourceReadHash("<html>back soon</html>"), "subdomain_name": "www.example.com",
					"created": created, "modified": modified,
				},
				{
					"id": 702, "start": "2027-01-10T01:00:00Z", "end": "2027-01-10T03:00:00Z", "active": false,
					"content_hash": dataSourceReadHash("<html>update</html>"), "subdomain_name": "www.example.com.",
					"created": "", "modified": "",
				},
			},
		},
		{
			name:         "myrasec_redirects",
			resource:     dataSourceMyrasecRedirects,
			config:       filter(map[string]any{"subdomain_name": "www.example.com", "search": "/old"}),
			lookup:       subdomainLookup,
			path:         "/domain/17/redirects/www.example.com",
			query:        map[string]string{"search": "/old"},
			paged:        true,
			attribute:    "redirects",
			withoutDates: dateless,
			rows: []map[string]any{
				{
					"id": 801, "type": "permanent", "matchingType": "exact", "subDomainName": "www.example.com.", "source": "/old",
					"destination": "/new", "comment": "moved", "sort": 1, "enabled": true, "created": createdAPI, "modified": modifiedAPI,
				},
				{
					"id": 802, "type": "redirect", "matchingType": "prefix", "subDomainName": "www.example.com.", "source": "/old/shop",
					"destination": "https://shop.example.com/", "sort": 2, "enabled": false, "created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 801, "type": "permanent", "matching_type": "exact", "subdomain_name": "www.example.com.", "source": "/old",
					"destination": "/new", "comment": "moved", "sort": 1, "enabled": true, "created": created, "modified": modified,
				},
				{
					"id": 802, "type": "redirect", "matching_type": "prefix", "subdomain_name": "www.example.com.", "source": "/old/shop",
					"destination": "https://shop.example.com/", "comment": "", "sort": 2, "enabled": false, "created": created, "modified": modified,
				},
			},
			variants: []dataSourceReadVariant{
				{name: "without a search", config: filter(map[string]any{"subdomain_name": "www.example.com"})},
			},
		},
		{
			name:      "myrasec_ssl_certificate_requests",
			resource:  dataSourceMyrasecSSLCertificateRequests,
			config:    filter(map[string]any{"domain_name": "example.com", "status": []any{"OPEN", "FAILED"}, "search": "www"}),
			path:      "/ssl/requests",
			query:     map[string]string{"domain": "example.com", "status": "OPEN,FAILED", "search": "www"},
			paged:     true,
			attribute: "requests",
			rows: []map[string]any{
				{
					"id": 901, "provider": "SECTIGO", "algorithm": "RSA4096", "status": "FAILED", "failureReason": "VALIDATION_FAILED",
					"customerActionable": true, "multiDomain": false,
					"subjectAlternativeNames":  []any{map[string]any{"id": 911, "name": "www.example.com"}, map[string]any{"id": 912, "name": "*.example.com"}},
					"assignments":              []any{map[string]any{"id": 921, "subDomainName": "www.example.com"}, map[string]any{"id": 922, "subDomainName": "shop.example.com"}},
					"sslProviderCredentialsId": 9, "renewalInterval": 60, "signatureAlgorithm": "SHA384", "includeCrossSignedRoots": true,
					"created": createdAPI, "modified": modifiedAPI,
				},
				// A request that is not assigned to a subdomain yet.
				{
					"id": 902, "provider": "LETS_ENCRYPT", "algorithm": "ECDSA256", "status": "OPEN", "multiDomain": true,
					"subjectAlternativeNames": []any{map[string]any{"id": 913, "name": "www.example.org"}}, "assignments": []any{},
					"includeCrossSignedRoots": true, "created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 901, "certificate_provider": "SECTIGO", "algorithm": "RSA4096", "status": "FAILED", "failure_reason": "VALIDATION_FAILED",
					"customer_actionable": true, "multi_domain": false,
					"subject_alternative_names":   []any{"www.example.com", "*.example.com"},
					"subdomains":                  []any{"www.example.com", "shop.example.com"},
					"ssl_provider_credentials_id": 9, "renewal_interval": 60, "signature_algorithm": "SHA384", "include_cross_signed_roots": true,
					"created": created, "modified": modified,
				},
				{
					"id": 902, "certificate_provider": "LETS_ENCRYPT", "algorithm": "ECDSA256", "status": "OPEN", "failure_reason": "",
					"customer_actionable": false, "multi_domain": true,
					"subject_alternative_names":   []any{"www.example.org"},
					"subdomains":                  []any{},
					"ssl_provider_credentials_id": 0, "renewal_interval": 0, "signature_algorithm": "", "include_cross_signed_roots": true,
					"created": created, "modified": modified,
				},
			},
			variants: []dataSourceReadVariant{
				// Without a status the data source asks for every status.
				{name: "empty filter", config: filter(map[string]any{}), query: map[string]string{"status": "OPEN,WAITING_FOR_CNAME,CREATED,FAILED"}},
			},
		},
		{
			name:     "myrasec_ssl_certificates",
			resource: dataSourceMyrasecSSLCertificates,
			config:   filter(map[string]any{"domain_name": "example.com"}),
			lookup:   domainLookup,
			path:     "/domain/17/ssl/certificates",
			paged:    true,
			// The certificates keep the order of the endpoint.
			endpointOrder: true,
			attribute:     "certificates",
			// The second row of the case is a certificate without both dates.
			withoutDates: dateless[:2],
			rows: []map[string]any{
				{
					"id": 1001, "subject": "CN=www.example.com", "algorithm": "RSA-SHA256", "validFrom": "2026-09-01T00:00:00+0000",
					"validTo": "2027-09-01T00:00:00+0000", "fingerprint": "11:22:33:44:55:66:77:88:99:00", "serialNumber": "0A1B",
					"subjectAlternatives": []string{"www.example.com", "example.com"}, "wildcard": false, "extendedValidation": true,
					"subdomains": []string{"www.example.com", "example.com"}, "sslConfigurationName": "modern",
					"intermediates": []any{map[string]any{
						"subject": "CN=Example Intermediate CA", "algorithm": "RSA-SHA384", "validFrom": "2024-01-01T00:00:00+0100",
						"validTo": "2030-01-01T00:00:00+0100", "fingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33", "serialNumber": "0C",
						"issuer": "CN=Example Root CA",
					}},
					"created": createdAPI, "modified": modifiedAPI,
				},
				// A certificate without dates of its record, without subdomains and without
				// intermediate certificates.
				{
					"id": 1002, "subject": "CN=*.example.org", "algorithm": "ECDSA-SHA256", "validFrom": "2026-03-01T00:00:00+0100",
					"validTo": "2026-06-01T00:00:00+0200", "fingerprint": "00:99:88:77:66:55:44:33:22:11", "serialNumber": "0D",
					"subjectAlternatives": []string{"*.example.org"}, "wildcard": true, "extendedValidation": false,
				},
			},
			want: []map[string]any{
				{
					"domain_name": "example.com", "id": 1001, "subject": "CN=www.example.com", "algorithm": "RSA-SHA256",
					"valid_from": "2026-09-01T00:00:00Z", "valid_to": "2027-09-01T00:00:00Z", "fingerprint": "11:22:33:44:55:66:77:88:99:00",
					"serial_number": "0A1B", "subject_alternatives": []any{"www.example.com", "example.com"}, "wildcard": false,
					"extended_validation": true, "subdomains": []any{"www.example.com", "example.com"}, "configuration_name": "modern",
					"intermediates": []any{map[string]any{
						"subject": "CN=Example Intermediate CA", "algorithm": "RSA-SHA384", "valid_from": "2024-01-01T00:00:00+01:00",
						"valid_to": "2030-01-01T00:00:00+01:00", "fingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33", "serial_number": "0C",
						"issuer": "CN=Example Root CA",
					}},
					"created": created, "modified": modified,
				},
				{
					"domain_name": "example.com", "id": 1002, "subject": "CN=*.example.org", "algorithm": "ECDSA-SHA256",
					"valid_from": "2026-03-01T00:00:00+01:00", "valid_to": "2026-06-01T00:00:00+02:00", "fingerprint": "00:99:88:77:66:55:44:33:22:11",
					"serial_number": "0D", "subject_alternatives": []any{"*.example.org"}, "wildcard": true,
					"extended_validation": false, "subdomains": []any{}, "configuration_name": "",
					"intermediates": []any{}, "created": "", "modified": "",
				},
			},
		},
		{
			name:      "myrasec_ssl_configurations",
			resource:  dataSourceMyrasecSSLConfigurations,
			config:    map[string]any{},
			path:      "/ssl-configurations",
			attribute: "configurations",
			rows: []map[string]any{
				{"id": 1101, "name": "default", "ciphers": "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256", "protocols": "TLSv1.2 TLSv1.3"},
				{"id": 1102, "name": "modern", "ciphers": "TLS_AES_256_GCM_SHA384", "protocols": "TLSv1.3"},
			},
			want: []map[string]any{
				{"name": "default", "ciphers": "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256", "protocols": "TLSv1.2 TLSv1.3"},
				{"name": "modern", "ciphers": "TLS_AES_256_GCM_SHA384", "protocols": "TLSv1.3"},
			},
		},
		{
			name:      "myrasec_ssl_provider_certificates",
			resource:  dataSourceMyrasecSSLProviderCertificates,
			config:    filter(map[string]any{"credentials_id": 9, "search": "example.com"}),
			path:      "/ssl/providers/9/certificates",
			query:     map[string]string{"search": "example.com"},
			paged:     true,
			attribute: "certificates",
			rows: []map[string]any{
				{
					"id": 1201, "subject": "CN=www.example.com", "subjectAlternatives": []string{"www.example.com", "example.com"},
					"algorithm": "RSA-SHA256", "validFrom": "2026-09-01T00:00:00+0000", "validTo": "2027-09-01T00:00:00+0000",
					"fingerprint": "11:22:33:44:55:66:77:88:99:00", "serialNumber": "0A1B", "wildcard": false, "extendedValidation": true,
					"managed": true, "multidomain": false, "sslConfigurationName": "modern", "requestId": 901, "domainId": 17,
					"subdomains": []string{"www.example.com", "example.com"}, "created": createdAPI, "modified": modifiedAPI,
				},
				// Certificates without dates of their record that no subdomain uses.
				{
					"id": 1202, "subject": "CN=*.example.com", "subjectAlternatives": []string{"*.example.com"},
					"algorithm": "ECDSA-SHA256", "validFrom": "2026-03-01T00:00:00+0100", "validTo": "2026-06-01T00:00:00+0200",
					"fingerprint": "00:99:88:77:66:55:44:33:22:11", "serialNumber": "0D", "wildcard": true, "extendedValidation": false,
					"managed": true, "multidomain": false,
				},
				{
					"id": 1203, "subject": "CN=shop.example.com", "subjectAlternatives": []string{"shop.example.com", "shop.example.org"},
					"algorithm": "RSA-SHA384", "validFrom": "2026-05-01T00:00:00+0200", "validTo": "2027-05-01T00:00:00+0200",
					"fingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33", "serialNumber": "0E", "wildcard": false, "extendedValidation": false,
					"managed": false, "multidomain": true,
				},
			},
			want: []map[string]any{
				{
					"id": 1201, "subject": "CN=www.example.com", "subject_alternatives": []any{"www.example.com", "example.com"},
					"algorithm": "RSA-SHA256", "valid_from": "2026-09-01T00:00:00Z", "valid_to": "2027-09-01T00:00:00Z",
					"fingerprint": "11:22:33:44:55:66:77:88:99:00", "serial_number": "0A1B", "wildcard": false, "extended_validation": true,
					"managed": true, "multidomain": false, "configuration_name": "modern", "request_id": 901, "domain_id": 17,
					"subdomains": []any{"www.example.com", "example.com"}, "created": created, "modified": modified,
				},
				{
					"id": 1202, "subject": "CN=*.example.com", "subject_alternatives": []any{"*.example.com"},
					"algorithm": "ECDSA-SHA256", "valid_from": "2026-03-01T00:00:00+01:00", "valid_to": "2026-06-01T00:00:00+02:00",
					"fingerprint": "00:99:88:77:66:55:44:33:22:11", "serial_number": "0D", "wildcard": true, "extended_validation": false,
					"managed": true, "multidomain": false, "configuration_name": "", "request_id": 0, "domain_id": 0,
					"subdomains": []any{}, "created": "", "modified": "",
				},
				{
					"id": 1203, "subject": "CN=shop.example.com", "subject_alternatives": []any{"shop.example.com", "shop.example.org"},
					"algorithm": "RSA-SHA384", "valid_from": "2026-05-01T00:00:00+02:00", "valid_to": "2027-05-01T00:00:00+02:00",
					"fingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33", "serial_number": "0E", "wildcard": false, "extended_validation": false,
					"managed": false, "multidomain": true, "configuration_name": "", "request_id": 0, "domain_id": 0,
					"subdomains": []any{}, "created": "", "modified": "",
				},
			},
			variants: []dataSourceReadVariant{
				{name: "without a search", config: filter(map[string]any{"credentials_id": 9})},
			},
		},
		{
			name:      "myrasec_ssl_provider_credentials",
			resource:  dataSourceMyrasecSSLProviderCredentials,
			config:    filter(map[string]any{"certificate_provider": "SECTIGO", "search": "production"}),
			path:      "/ssl/providers",
			query:     map[string]string{"provider": "SECTIGO", "search": "production"},
			paged:     true,
			attribute: "credentials",
			rows: []map[string]any{
				{
					"id": 1301, "name": "production", "provider": "SECTIGO", "email": "pki@example.com",
					"endpoint": "https://acme.example.net/v2/OV", "eabKid": "kid-1301", "comment": "main account",
					"created": createdAPI, "modified": modifiedAPI,
				},
				{
					"id": 1302, "name": "production signing", "provider": "DTRUST",
					"cert":    "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
					"created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 1301, "name": "production", "certificate_provider": "SECTIGO", "cert": "", "email": "pki@example.com",
					"endpoint": "https://acme.example.net/v2/OV", "eab_kid": "kid-1301", "comment": "main account",
					"created": created, "modified": modified,
				},
				{
					"id": 1302, "name": "production signing", "certificate_provider": "DTRUST",
					"cert":  "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
					"email": "", "endpoint": "", "eab_kid": "", "comment": "", "created": created, "modified": modified,
				},
			},
			variants: []dataSourceReadVariant{
				{name: "empty filter", config: filter(map[string]any{})},
			},
		},
		{
			name:     "myrasec_tag_cache_settings",
			resource: dataSourceMyrasecTagCacheSettings,
			config:   filter(map[string]any{}),
			// Without a tag in the filter the settings of every tag are listed.
			lookup:       dataSourceReadLookup{requests: []string{dataSourceReadListRequest("/tags", nil, 1)}},
			path:         "/tag/7/cache-settings",
			paged:        true,
			attribute:    "settings",
			withoutDates: dateless,
			rows: []map[string]any{
				{
					"id": 1401, "type": "prefix", "path": "/media", "ttl": 86400, "notFoundTtl": 120, "sort": 3, "enabled": true,
					"enforce": false, "comment": "media files", "created": createdAPI, "modified": modifiedAPI,
				},
				{
					"id": 1402, "type": "suffix", "path": ".css", "ttl": 600, "notFoundTtl": 20, "sort": 4, "enabled": false,
					"enforce": true, "created": createdAPI, "modified": modifiedAPI,
				},
				// The API sends "enabled" with every setting. This row has none: the provider
				// must not fail on it and reads it as not enabled.
				{
					"id": 1403, "type": "exact", "path": "/robots.txt", "ttl": 900, "notFoundTtl": 45, "sort": 5,
					"enforce": true, "created": createdAPI, "modified": modifiedAPI,
				},
			},
			want: []map[string]any{
				{
					"id": 1401, "tag_id": 7, "type": "prefix", "path": "/media", "ttl": 86400, "not_found_ttl": 120, "sort": 3,
					"enabled": true, "enforce": false, "comment": "media files", "created": created, "modified": modified,
				},
				{
					"id": 1402, "tag_id": 7, "type": "suffix", "path": ".css", "ttl": 600, "not_found_ttl": 20, "sort": 4,
					"enabled": false, "enforce": true, "comment": "", "created": created, "modified": modified,
				},
				{
					"id": 1403, "tag_id": 7, "type": "exact", "path": "/robots.txt", "ttl": 900, "not_found_ttl": 45, "sort": 5,
					"enabled": false, "enforce": true, "comment": "", "created": created, "modified": modified,
				},
			},
		},
		{
			name:         "myrasec_waf_actions",
			resource:     dataSourceMyrasecWAFActions,
			config:       filter(map[string]any{}),
			path:         "/waf/actions",
			attribute:    "waf_actions",
			withoutDates: dateless,
			// The API sends "forceCustomValues" as a number. Only the first row carries dates.
			rows: []map[string]any{
				{"name": "Allow", "type": "allow", "availablePhases": 1, "forceCustomValues": 0, "created": createdAPI, "modified": modifiedAPI},
				{"name": "Block", "type": "block", "availablePhases": 1, "forceCustomValues": 0},
				{"name": "Add header", "type": "add_header", "availablePhases": 3, "forceCustomValues": 2},
			},
			want: wafActionsWant,
			variants: []dataSourceReadVariant{
				// The provider filters the list by the type itself.
				{name: "one type", config: filter(map[string]any{"type": "add_header"}), want: wafActionsWant[2:]},
			},
		},
		{
			name:         "myrasec_waf_conditions",
			resource:     dataSourceMyrasecWAFConditions,
			config:       filter(map[string]any{}),
			path:         "/waf/conditions",
			attribute:    "waf_conditions",
			withoutDates: dateless,
			// Only the first row carries dates.
			rows: []map[string]any{
				{
					"id": 1601, "name": "custom_header", "matchingType": "IREGEX", "alias": "Custom header", "key": "X-Example", "value": "yes",
					"category": "HEADER", "availablePhases": 3, "forceCustomValues": true, "created": createdAPI, "modified": modifiedAPI,
				},
				{
					"id": 1602, "name": "url", "matchingType": "PREFIX", "alias": "Path", "key": "", "value": "/shop",
					"category": "REQUEST", "availablePhases": 1, "forceCustomValues": false,
				},
				{
					"id": 1603, "name": "host", "matchingType": "EXACT", "alias": "Host header", "key": "", "value": "www.example.com",
					"category": "HEADER", "availablePhases": 1, "forceCustomValues": false,
				},
			},
			want: wafConditionsWant,
			variants: []dataSourceReadVariant{
				// The provider filters the list by the name itself.
				{name: "one name", config: filter(map[string]any{"name": "url"}), want: wafConditionsWant[1:2]},
			},
		},
		{
			name:     "myrasec_waitingrooms of a subdomain",
			resource: dataSourceMyrasecWaitingRooms,
			config:   filter(map[string]any{"subdomain_name": "www.example.com"}),
			path:     "/waiting-rooms",
			query:    map[string]string{"subDomainName": "www.example.com"},
			paged:    true,
			// The waiting rooms keep the order of the endpoint.
			endpointOrder: true,
			attribute:     "waitingrooms",
			idAttribute:   "waitingroom_id",
			withoutDates:  dateless,
			rows:          waitingRooms,
			want:          waitingRoomsWant,
		},
		{
			name:     "myrasec_waitingrooms of a domain",
			resource: dataSourceMyrasecWaitingRooms,
			config:   filter(map[string]any{"domain_id": 17}),
			path:     "/waiting-rooms",
			query:    map[string]string{"domainId": "17"},
			paged:    true,
			// The waiting rooms keep the order of the endpoint.
			endpointOrder: true,
			attribute:     "waitingrooms",
			idAttribute:   "waitingroom_id",
			rows:          waitingRooms,
			want:          waitingRoomsWant,
		},
	}
}

// TestDataSourceRead covers the read of the data sources that list objects of the API.
//
// The read of every data source is checked for the requests it sends and for the state it
// leaves. The requests are the lookup before the list and the list itself with the
// parameters the configuration is translated into. The state holds an ID and every
// attribute of every listed object. A paged list is also read with a second page.
//
// A list the API refuses, a refused lookup and a lookup that finds nothing must end in
// one error. For a refusal it holds the message of the API. The state has no ID and no
// rows then and the list is not requested after a failed lookup.
func TestDataSourceRead(t *testing.T) {
	t.Parallel()

	for _, tc := range dataSourceReadCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			t.Run("read", func(t *testing.T) {
				t.Parallel()

				d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, tc.api(t, tc.rows))
				dataSourceReadCheckRead(t, d, diags, tc.attribute, tc.want)
				tc.checkRequests(t, requests, tc.query, 1)
			})

			for _, variant := range tc.variants {
				t.Run(variant.name, func(t *testing.T) {
					t.Parallel()

					want := variant.want
					if want == nil {
						want = tc.want
					}

					d, diags, requests := dataSourceReadRun(t, tc.resource(), variant.config, tc.api(t, tc.rows))
					dataSourceReadCheckRead(t, d, diags, tc.attribute, want)
					tc.checkRequests(t, requests, variant.query, 1)
				})
			}

			if tc.paged {
				t.Run("second page", func(t *testing.T) {
					t.Parallel()

					idAttribute := tc.idAttribute
					if idAttribute == "" {
						idAttribute = "id"
					}

					// A full page of other objects comes before the rows of the case.
					rows := make([]map[string]any, 0, listPageSize+len(tc.rows))
					want := make([]map[string]any, 0, listPageSize+len(tc.want))
					for i := range listPageSize {
						row := maps.Clone(tc.rows[0])
						row["id"] = 100000 + i
						rows = append(rows, row)

						wanted := maps.Clone(tc.want[0])
						wanted[idAttribute] = 100000 + i
						want = append(want, wanted)
					}
					rows = append(rows, tc.rows...)
					want = append(want, tc.want...)
					// A list of more than one page ends up in the order of the IDs.
					if !tc.endpointOrder {
						slices.SortStableFunc(want, func(a, b map[string]any) int { return cmp.Compare(a[idAttribute].(int), b[idAttribute].(int)) })
					}

					d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, tc.api(t, rows))
					dataSourceReadCheckRead(t, d, diags, tc.attribute, want)
					tc.checkRequests(t, requests, tc.query, 2)
				})
			}

			for _, failure := range dataSourceReadFailures {
				t.Run("the list fails/"+failure.name, func(t *testing.T) {
					t.Parallel()

					api := tc.api(t, tc.rows)
					api.failPath = tc.path
					api.failure = failure

					d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, api)
					dataSourceReadCheckFailure(t, d, diags, tc.attribute, failure)
					tc.checkRequests(t, requests, tc.query, 1)
				})
			}

			// A read without a lookup has no request before the list that can fail.
			if !tc.hasLookup() {
				return
			}

			for _, failure := range dataSourceReadLookupFailures {
				t.Run("the lookup fails/"+failure.name, func(t *testing.T) {
					t.Parallel()

					// Only the first request fails: a read that went on after it would find
					// the domain and the list.
					api := tc.api(t, tc.rows)
					api.failFirst = true
					api.failure = failure

					d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, api)
					dataSourceReadCheckFailure(t, d, diags, tc.attribute, failure)
					tc.checkLookupFailed(t, d, diags, requests)
				})
			}

			if tc.lookup.byName {
				// The API knows neither the domain nor the subdomain of the filter. The API
				// client may search on each of the domain routes then.
				t.Run("the lookup finds nothing", func(t *testing.T) {
					t.Parallel()

					api := tc.api(t, tc.rows)
					api.lookups = dataSourceReadDomainRoutes
					api.nothingFound = true

					d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, api)
					tc.checkLookupFailed(t, d, diags, requests)
				})
			}
		})
	}
}

// TestDataSourceReadMaintenancesLookup covers what the table of TestDataSourceRead cannot
// express for the lookup of the maintenances. The provider looks for a domain with
// exactly the name of the filter first. Only when there is none it asks the API client
// for the domain of a subdomain with that name.
func TestDataSourceReadMaintenancesLookup(t *testing.T) {
	t.Parallel()

	tc := dataSourceReadCaseOf(t, dataSourceReadCases(), "myrasec_maintenances")

	// The name of the domain itself is found in the domain list. It need not be in a
	// subdomain list: the stand-in does not serve those routes here.
	t.Run("the domain itself", func(t *testing.T) {
		t.Parallel()

		const path = "/domain/17/example.com/maintenances"
		row, want := maps.Clone(tc.rows[0]), maps.Clone(tc.want[0])
		row["fqdn"], want["subdomain_name"] = "example.com", "example.com"

		api := &dataSourceReadAPI{t: t, lists: map[string][]map[string]any{path: {row}}, lookups: []string{"/domains"}}
		config := dataSourceReadFilter(map[string]any{"subdomain_name": "example.com"})
		d, diags, requests := dataSourceReadRun(t, tc.resource(), config, api)
		dataSourceReadCheckRead(t, d, diags, tc.attribute, []map[string]any{want})

		wantRequests := []string{
			dataSourceReadListRequest("/domains", map[string]string{"search": "example.com"}, 1),
			dataSourceReadListRequest(path, nil, 1),
		}
		if !slices.Equal(requests, wantRequests) {
			t.Errorf("requests = %q, want %q", requests, wantRequests)
		}
	})

	// The search for the subdomain belongs to the lookup of the API client that follows
	// when no domain has the name. Its failure is reported with the message of the API.
	for _, failure := range dataSourceReadLookupFailures {
		t.Run("the search for the subdomain fails/"+failure.name, func(t *testing.T) {
			t.Parallel()

			api := tc.api(t, tc.rows)
			api.failPath = "/subdomains"
			api.failure = failure

			d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, api)
			dataSourceReadCheckFailure(t, d, diags, tc.attribute, failure)
			tc.checkLookupFailed(t, d, diags, requests)
		})
	}
}

// TestDataSourceReadTagCacheSettings covers what the table of TestDataSourceRead cannot
// express for the cache settings of the tags: the settings of several tags in one result,
// the search by the path and the filter by the tag.
//
// The path searches the settings and never the tags. With a tag in the filter the list of
// the tags is not requested at all: the stand-in of these cases does not know that route.
func TestDataSourceReadTagCacheSettings(t *testing.T) {
	t.Parallel()

	setting := func(id int, path string) map[string]any {
		return map[string]any{
			"id": id, "type": "prefix", "path": path, "ttl": 3600, "notFoundTtl": 60, "sort": 1, "enabled": true, "enforce": true,
			"comment": "static files", "created": dataSourceReadCreatedAPI, "modified": dataSourceReadModifiedAPI,
		}
	}
	wanted := func(id, tagID int, path string) map[string]any {
		return map[string]any{
			"id": id, "tag_id": tagID, "type": "prefix", "path": path, "ttl": 3600, "not_found_ttl": 60, "sort": 1, "enabled": true,
			"enforce": true, "comment": "static files", "created": dataSourceReadCreated, "modified": dataSourceReadModified,
		}
	}
	settings := map[string][]map[string]any{
		"/tag/7/cache-settings": {setting(1401, "/media")},
		"/tag/8/cache-settings": {setting(1402, "/assets"), setting(1403, "/assets/fonts")},
	}
	withTags := maps.Clone(settings)
	withTags["/tags"] = []map[string]any{
		{"id": 7, "name": "cache", "type": "CACHE", "assignments": []any{}},
		{"id": 8, "name": "media", "type": "CACHE", "assignments": []any{}},
	}
	// everyTag returns the requests of a read without a tag in the filter
	everyTag := func(query map[string]string) []string {
		return []string{
			dataSourceReadListRequest("/tags", nil, 1),
			dataSourceReadListRequest("/tag/7/cache-settings", query, 1),
			dataSourceReadListRequest("/tag/8/cache-settings", query, 1),
		}
	}
	everySetting := []map[string]any{wanted(1401, 7, "/media"), wanted(1402, 8, "/assets"), wanted(1403, 8, "/assets/fonts")}

	for _, tc := range []struct {
		name   string
		filter map[string]any
		lists  map[string][]map[string]any
		// requests holds the requests of the read
		requests []string
		want     []map[string]any
	}{
		{
			name:     "every tag",
			filter:   map[string]any{},
			lists:    withTags,
			requests: everyTag(nil),
			want:     everySetting,
		},
		{
			// The stand-in does not search: every setting is listed whatever the path is.
			name:     "a path",
			filter:   map[string]any{"path": "/assets"},
			lists:    withTags,
			requests: everyTag(map[string]string{"search": "/assets"}),
			want:     everySetting,
		},
		{
			name:     "one tag",
			filter:   map[string]any{"tag_id": 8},
			lists:    settings,
			requests: []string{dataSourceReadListRequest("/tag/8/cache-settings", nil, 1)},
			want:     everySetting[1:],
		},
		{
			name:     "one tag and a path",
			filter:   map[string]any{"tag_id": 8, "path": "/assets"},
			lists:    settings,
			requests: []string{dataSourceReadListRequest("/tag/8/cache-settings", map[string]string{"search": "/assets"}, 1)},
			want:     everySetting[1:],
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			t.Run("read", func(t *testing.T) {
				t.Parallel()

				api := &dataSourceReadAPI{t: t, lists: tc.lists}
				d, diags, requests := dataSourceReadRun(t, dataSourceMyrasecTagCacheSettings(), dataSourceReadFilter(tc.filter), api)
				dataSourceReadCheckRead(t, d, diags, "settings", tc.want)
				if !slices.Equal(requests, tc.requests) {
					t.Errorf("requests = %q, want %q", requests, tc.requests)
				}
			})

			// The settings of tag 8 are the last list of every case: the requests are the
			// same and the settings read before must not reach the state.
			for _, failure := range dataSourceReadFailures {
				t.Run("the list of tag 8 fails/"+failure.name, func(t *testing.T) {
					t.Parallel()

					api := &dataSourceReadAPI{t: t, lists: tc.lists, failPath: "/tag/8/cache-settings", failure: failure}
					d, diags, requests := dataSourceReadRun(t, dataSourceMyrasecTagCacheSettings(), dataSourceReadFilter(tc.filter), api)
					dataSourceReadCheckFailure(t, d, diags, "settings", failure)
					if !slices.Equal(requests, tc.requests) {
						t.Errorf("requests = %q, want %q", requests, tc.requests)
					}
				})
			}
		})
	}
}

// TestDataSourceReadSSLCertificateRequestDomainChecks covers the data source that checks
// domains for a certificate request. It sends the domains in lower case and without the
// trailing dot. The API answers with an object that is keyed by the domain and leaves out
// a domain whose lookup failed. The state holds the checks ordered by the domain.
func TestDataSourceReadSSLCertificateRequestDomainChecks(t *testing.T) {
	t.Parallel()

	const path = "/ssl/requests/check-domains"
	config := map[string]any{"domains": []any{"WWW.Example.com.", "*.example.org", "shop.example.com", "api.example.net.", "gone.example.net"}}

	t.Run("read", func(t *testing.T) {
		t.Parallel()

		sent := []any{"www.example.com", "*.example.org", "shop.example.com", "api.example.net", "gone.example.net"}

		// The handler runs on the goroutine of the test server.
		var mu sync.Mutex
		calls := 0
		client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()

			calls++
			if r.Method != http.MethodPost || r.URL.Path != path || r.URL.RawQuery != "" {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if body := accessRequest(t, r); !reflect.DeepEqual(body, map[string]any{"domains": sent}) {
				t.Errorf("request body = %v, want the domains %v", body, sent)
			}
			accessResponse(w, []any{map[string]any{"domains": map[string]any{
				"www.example.com":  map[string]any{"exists": true, "isMyraNS": true, "challengeName": nil, "expectedCName": nil},
				"shop.example.com": map[string]any{"exists": false, "isMyraNS": false, "challengeName": nil, "expectedCName": nil},
				"api.example.net":  map[string]any{"exists": true, "isMyraNS": true, "challengeName": nil, "expectedCName": nil},
				"*.example.org": map[string]any{
					"exists": true, "isMyraNS": false, "challengeName": "_acme-challenge.example.org.",
					"expectedCName": "_acme-challenge.example.org.validation.example.net.",
				},
			}}})
		}))

		resource := dataSourceMyrasecSSLCertificateRequestDomainChecks()
		d := schema.TestResourceDataRaw(t, resource.Schema, config)
		diags := resource.ReadContext(context.Background(), d, client)

		mu.Lock()
		defer mu.Unlock()

		if len(diags) != 0 {
			t.Errorf("diagnostics = %v, want none", diags)
		}
		if calls != 1 {
			t.Errorf("the API got %d requests, want 1", calls)
		}
		// The ID is the hash of the domains as they were sent, in the order of the
		// configuration and joined by commas.
		if want := dataSourceReadHash("www.example.com,*.example.org,shop.example.com,api.example.net,gone.example.net"); d.Id() != want {
			t.Errorf("ID = %q, want %q", d.Id(), want)
		}
		dataSourceReadCheckRows(t, d, "checks", []map[string]any{
			{
				"domain": "*.example.org", "exists": true, "is_myra_ns": false, "challenge_name": "_acme-challenge.example.org.",
				"expected_cname": "_acme-challenge.example.org.validation.example.net.",
			},
			{"domain": "api.example.net", "exists": true, "is_myra_ns": true, "challenge_name": "", "expected_cname": ""},
			{"domain": "shop.example.com", "exists": false, "is_myra_ns": false, "challenge_name": "", "expected_cname": ""},
			{"domain": "www.example.com", "exists": true, "is_myra_ns": true, "challenge_name": "", "expected_cname": ""},
		})
	})

	for _, failure := range dataSourceReadFailures {
		t.Run("the check fails/"+failure.name, func(t *testing.T) {
			t.Parallel()

			client := domainTestClient(t, apiErrorHandler(t, http.MethodPost, path, failure.status, failure.message))
			resource := dataSourceMyrasecSSLCertificateRequestDomainChecks()
			d := schema.TestResourceDataRaw(t, resource.Schema, config)
			diags := resource.ReadContext(context.Background(), d, client)
			dataSourceReadCheckFailure(t, d, diags, "checks", failure)
		})
	}
}

// TestDataSourceReadWaitingRoomsWithoutParameter covers a filter that names neither a
// subdomain nor a domain: the read fails with one error before it sends a request.
func TestDataSourceReadWaitingRoomsWithoutParameter(t *testing.T) {
	t.Parallel()

	api := &dataSourceReadAPI{t: t}
	d, diags, requests := dataSourceReadRun(t, dataSourceMyrasecWaitingRooms(), dataSourceReadFilter(map[string]any{}), api)

	if len(diags) != 1 || diags[0].Severity != diag.Error {
		t.Errorf("diagnostics = %v, want one error", diags)
	}
	if len(requests) != 0 {
		t.Errorf("requests = %q, want none", requests)
	}
	dataSourceReadCheckNoState(t, d, "waitingrooms")
}
