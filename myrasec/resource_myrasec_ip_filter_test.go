package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func ipFilterJSON(expireDate any) map[string]any {
	return map[string]any{
		"id": 1, "value": "192.0.2.1", "type": "BLACKLIST", "enabled": true, "subDomainName": "ALL-1",
		"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z", "expireDate": expireDate,
	}
}

func ipFilterResourceData(t *testing.T) *schema.ResourceData {
	t.Helper()
	d := resourceMyrasecIPFilter().TestResourceData()
	d.SetId("1")
	for k, v := range map[string]any{"subdomain_name": "ALL-1", "domain_id": 1, "value": "192.0.2.1", "type": "BLACKLIST"} {
		if err := d.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// TestIPFilterReadErrorPreservesState pins the read behaviour on API errors: a filter that
// no longer exists is dropped from the state, every other error keeps the state and fails
// the run instead of planning a recreation.
func TestIPFilterReadErrorPreservesState(t *testing.T) {
	cases := append(slices.Clone(readErrorCases), apiErrorCase{name: "unavailable", status: http.StatusServiceUnavailable, message: "try again later"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := domainTestClient(t, apiErrorHandler(t, http.MethodGet, "/domain/1/ip-filters/ALL-1/1", tc.status, tc.message))
			d := ipFilterResourceData(t)
			diags := resourceMyrasecIPFilterRead(context.Background(), d, client)
			if tc.removed {
				if diags.HasError() || d.Id() != "" {
					t.Fatalf("missing filter was not dropped: id=%q diags=%v", d.Id(), diags)
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diags[0].Detail, wantErrorDetail(tc.status, tc.message)) {
				t.Fatalf("API error was lost: %v", diags)
			}
			if d.Id() != "1" || d.Get("value") != "192.0.2.1" {
				t.Errorf("state was cleared after the API error: id=%q value=%q", d.Id(), d.Get("value"))
			}
		})
	}
}

func TestIPFilterReadExpireDate(t *testing.T) {
	for _, tc := range []struct {
		name       string
		expireDate any
		want       string
	}{
		{name: "unset", expireDate: nil, want: ""},
		{name: "set", expireDate: "2027-01-01T00:00:00+0100", want: "2027-01-01T00:00:00+01:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{ipFilterJSON(tc.expireDate)}})
			}))
			d := ipFilterResourceData(t)
			if err := d.Set("expire_date", "2020-01-01T00:00:00Z"); err != nil {
				t.Fatal(err)
			}
			if diags := resourceMyrasecIPFilterRead(context.Background(), d, client); diags.HasError() {
				t.Fatal(diags)
			}
			if got := d.Get("expire_date"); got != tc.want {
				t.Errorf("expire_date = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestIPFilterImport covers the final read of an import: its error must fail the import
// instead of producing a resource with an empty ID.
func TestIPFilterImport(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readFail bool
	}{
		{name: "success"},
		{name: "final read fails", readFail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filterCalls := 0
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/domains/1":
					_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{map[string]any{"id": 1, "name": "example.com", "created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z"}}})
				case "/domain/1/ip-filters/ALL-1/1":
					filterCalls++
					if filterCalls > 1 && tc.readFail {
						w.WriteHeader(http.StatusForbidden)
						_, _ = w.Write([]byte(`{"error":true,"violationList":[{"message":"read denied"}]}`))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{ipFilterJSON(nil)}})
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			r := resourceMyrasecIPFilter()
			d := r.TestResourceData()
			d.SetId("ALL-1:1")

			result, err := r.Importer.StateContext(context.Background(), d, client)
			if tc.readFail {
				if err == nil || !strings.Contains(err.Error(), "read denied") {
					t.Fatalf("read error was lost: result=%v err=%v", result, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(result) != 1 || result[0].Id() != "1" || result[0].Get("value") != "192.0.2.1" {
				t.Errorf("unexpected import result: %v", result)
			}
		})
	}
}

// TestIPFilterCreateFallsBackOnTheExistingFilter covers a create the API refuses. The provider
// then looks for a filter of the same subdomain with the same type, value and enabled flag
// and takes it over with a warning. Without such a filter the create must report the refusal
// of the API together with the failed lookup.
func TestIPFilterCreateFallsBackOnTheExistingFilter(t *testing.T) {
	const filtersPath = "/domain/1/ip-filters/www.example.com"
	const refusal = "This IP filter already exists."
	const notFound = "unable to find existing IP filter for automatic import"

	listed := func(id int, value, filterType string, enabled bool) map[string]any {
		return map[string]any{
			"id": id, "value": value, "type": filterType, "enabled": enabled, "subDomainName": "www.example.com",
			"comment": "set by hand", "created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z",
		}
	}

	// otherPage is a full page of filters that do not equal the configured one.
	otherPage := make([]any, listPageSize)
	for i := range otherPage {
		otherPage[i] = listed(100+i, "192.0.2.0/25", "BLACKLIST", true)
	}

	for _, tc := range []struct {
		name string
		// value is the configured value, the default is 192.0.2.0/24
		value string
		// listed are the filters the API lists for the subdomain, nil lets the list fail
		listed []any
		// wantSearch is the address the list has to search for
		wantSearch string
		// wantLists is the number of list requests, the default is one
		wantLists int
		wantID    string
		// wantDetail are the texts the error has to hold
		wantDetail []string
	}{
		{
			name:       "an equal filter exists",
			listed:     []any{listed(8, "192.0.2.0/25", "BLACKLIST", true), listed(7, "192.0.2.0/24", "BLACKLIST", true)},
			wantSearch: "192.0.2.0",
			wantID:     "7",
		},
		{
			name:       "the equal filter is on the second page",
			listed:     append(slices.Clone(otherPage), listed(7, "192.0.2.0/24", "BLACKLIST", true)),
			wantSearch: "192.0.2.0",
			wantLists:  2,
			wantID:     "7",
		},
		{
			name:       "the configuration spells the address in upper case",
			value:      "2001:DB8::/32",
			listed:     []any{listed(7, "2001:db8::/32", "BLACKLIST", true)},
			wantSearch: "2001:db8::",
			wantID:     "7",
		},
		{
			name:       "the existing filter has another network",
			listed:     []any{listed(8, "192.0.2.0/25", "BLACKLIST", true)},
			wantSearch: "192.0.2.0",
			wantDetail: []string{refusal, notFound},
		},
		{
			name:       "the existing filter has another type",
			listed:     []any{listed(7, "192.0.2.0/24", "WHITELIST", true)},
			wantSearch: "192.0.2.0",
			wantDetail: []string{refusal, notFound},
		},
		{
			name:       "the existing filter is disabled",
			listed:     []any{listed(7, "192.0.2.0/24", "BLACKLIST", false)},
			wantSearch: "192.0.2.0",
			wantDetail: []string{refusal, notFound},
		},
		{
			name:       "no filter is listed",
			listed:     []any{},
			wantSearch: "192.0.2.0",
			wantDetail: []string{refusal, notFound},
		},
		{name: "the list fails", wantSearch: "192.0.2.0", wantDetail: []string{refusal, "list denied"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The handler runs on the goroutine of the test server.
			var mu sync.Mutex
			var requests []string
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				requests = append(requests, r.Method+" "+r.URL.Path)
				if r.URL.Path != filtersPath {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}

				switch r.Method {
				case http.MethodPost:
					accessError(w, http.StatusBadRequest, refusal)
				case http.MethodGet:
					if got := r.URL.Query().Get("type"); got != "BLACKLIST" {
						t.Errorf("list filters by type %q, want BLACKLIST", got)
					}
					if got := r.URL.Query().Get("search"); got != tc.wantSearch {
						t.Errorf("list searches for %q, want %q", got, tc.wantSearch)
					}
					if tc.listed == nil {
						accessError(w, http.StatusForbidden, "list denied")
						return
					}
					// The list is paged like the one of the API, which answers 50 rows
					// when the request names no page size.
					size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
					if size <= 0 {
						size = 50
					}
					page, _ := strconv.Atoi(r.URL.Query().Get("page"))
					start := min((max(page, 1)-1)*size, len(tc.listed))
					rows := tc.listed[start:min(start+size, len(tc.listed))]
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": rows})
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))

			value := tc.value
			if value == "" {
				value = "192.0.2.0/24"
			}

			r := resourceMyrasecIPFilter()
			d := r.TestResourceData()
			// enabled is set like its default: the test data does not apply the defaults of the schema.
			for k, v := range map[string]any{"subdomain_name": "www.example.com", "domain_id": 1, "value": value, "type": "BLACKLIST", "enabled": true, "comment": "configured"} {
				if err := d.Set(k, v); err != nil {
					t.Fatal(err)
				}
			}

			diags := r.CreateContext(context.Background(), d, client)

			mu.Lock()
			defer mu.Unlock()

			want := append([]string{"POST " + filtersPath}, slices.Repeat([]string{"GET " + filtersPath}, max(tc.wantLists, 1))...)
			if !slices.Equal(requests, want) {
				t.Errorf("requests = %v, want %v", requests, want)
			}
			if d.Id() != tc.wantID {
				t.Errorf("ID = %q, want %q", d.Id(), tc.wantID)
			}

			if len(tc.wantDetail) == 0 {
				if diags.HasError() {
					t.Fatalf("the create failed: %v", diags)
				}
				// The takeover is reported: it names the refusal and the filter it took over.
				if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Existing IP filter taken over" {
					t.Fatalf("diagnostics = %v, want the warning of the takeover", diags)
				}
				for _, want := range []string{refusal, "ID 7"} {
					if !strings.Contains(diags[0].Detail, want) {
						t.Errorf("warning %q does not hold %q", diags[0].Detail, want)
					}
				}
				// The state follows the filter on the server, not the configuration.
				if got := d.Get("comment"); got != "set by hand" {
					t.Errorf("comment = %q, want the one of the existing filter", got)
				}
				if got := d.Get("subdomain_name"); got != "www.example.com" {
					t.Errorf("subdomain_name = %q, want www.example.com", got)
				}
				return
			}

			if len(diags) != 1 || !diags.HasError() || diags[0].Summary != "Error creating IP filter" {
				t.Fatalf("diagnostics = %v, want one error of the create", diags)
			}
			for _, want := range tc.wantDetail {
				if !strings.Contains(diags[0].Detail, want) {
					t.Errorf("error %q does not hold %q", diags[0].Detail, want)
				}
			}
		})
	}
}
