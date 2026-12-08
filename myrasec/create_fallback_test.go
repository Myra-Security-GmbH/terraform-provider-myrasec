package myrasec

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// TestCreateFallback covers the create of the resources that look for an equal object after a
// failed create and take it over without a diagnostic. The API accepts only one object with
// the compared attributes, so the lookup finds at most one. That object can be older than the
// create (set by hand or by another resource) and is taken over all the same.
//
// A create that failed without such an object must end in one error that holds the reason of
// the failed create and the failed lookup. It must not set an ID.
//
// The IP filter and the domain have a fallback of their own with their own tests. The tag
// information has none, see TestTagInformationCreate.
func TestCreateFallback(t *testing.T) {
	const stamp = "2026-10-01T00:00:00Z"
	const refusal = "create refused"
	const lookupFailed = "for automatic import"

	cacheSetting := func(id int, settingType, path string) map[string]any {
		return map[string]any{"id": id, "type": settingType, "path": path, "ttl": 60, "notFoundTtl": 10, "created": stamp, "modified": stamp}
	}
	redirect := func(id int, source, destination string) map[string]any {
		return map[string]any{
			"id": id, "type": "permanent", "matchingType": "exact", "subDomainName": "www.example.com.",
			"source": source, "destination": destination, "created": stamp, "modified": stamp,
		}
	}

	resources := []struct {
		name     string
		resource func() *schema.Resource
		// path is the route of the create and of the list
		path string
		// config is the configuration of the resource. The cache setting and the redirect get
		// a sort: without a configured one they read their siblings before the create, see
		// lifecycleSortCases.
		config map[string]any
		// equal is the object on the server that equals the configuration. Every one of
		// others differs from it in one of the compared attributes and must not be taken over.
		equal  map[string]any
		others []map[string]any
		// summary is the summary of the error of a failed create
		summary string
	}{
		{
			name:     "myrasec_cache_setting",
			resource: resourceMyrasecCacheSetting,
			path:     "/domain/1/www.example.com/cache-settings",
			config:   map[string]any{"subdomain_name": "www.example.com", "domain_id": 1, "type": "exact", "path": "/index.html", "ttl": 60, "not_found_ttl": 10, "sort": 5},
			equal:    cacheSetting(7, "exact", "/index.html"),
			others:   []map[string]any{cacheSetting(8, "prefix", "/index.html"), cacheSetting(9, "exact", "/index.html.gz")},
			summary:  "Error creating cache setting",
		},
		{
			name:     "myrasec_tag_cache_setting",
			resource: resourceMyrasecTagCacheSetting,
			path:     "/tag/1/cache-settings",
			config:   map[string]any{"tag_id": 1, "type": "exact", "path": "/index.html", "ttl": 60, "not_found_ttl": 10},
			equal:    cacheSetting(7, "exact", "/index.html"),
			others:   []map[string]any{cacheSetting(8, "prefix", "/index.html"), cacheSetting(9, "exact", "/index.html.gz")},
			summary:  "Error creating tag cache setting",
		},
		{
			name:     "myrasec_redirect",
			resource: resourceMyrasecRedirect,
			path:     "/domain/1/redirects/www.example.com",
			config: map[string]any{
				"subdomain_name": "www.example.com", "domain_id": 1, "type": "permanent", "matching_type": "exact",
				"source": "/old", "destination": "/new", "sort": 5,
			},
			equal:   redirect(7, "/old", "/new"),
			others:  []map[string]any{redirect(8, "/old", "/newer"), redirect(9, "/older", "/new")},
			summary: "Error creating redirect",
		},
	}

	for _, res := range resources {
		rows := func(objects ...map[string]any) []any {
			list := make([]any, len(objects))
			for i, object := range objects {
				list[i] = object
			}
			return list
		}

		// fullPage is a page of objects that do not equal the configuration.
		fullPage := make([]map[string]any, listPageSize)
		for i := range fullPage {
			fullPage[i] = maps.Clone(res.others[0])
			fullPage[i]["id"] = 100 + i
		}

		// run creates the resource against a stand-in of the API. The stand-in refuses the
		// create. With created it lets the create succeed with the equal object. It lists
		// listed (nil lets the list fail), paged like the API.
		run := func(t *testing.T, created bool, listed []any) (d *schema.ResourceData, diags diag.Diagnostics, requests []string) {
			t.Helper()

			// The handler runs on the goroutine of the test server.
			var mu sync.Mutex
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				requests = append(requests, r.Method)
				switch {
				case r.Method == http.MethodPost && r.URL.Path == res.path && !created:
					accessError(w, http.StatusBadRequest, refusal)
				case r.Method == http.MethodPost && r.URL.Path == res.path:
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "targetObject": []any{res.equal}})
				case r.Method == http.MethodGet && r.URL.Path == res.path && listed == nil:
					accessError(w, http.StatusForbidden, "list denied")
				case r.Method == http.MethodGet && r.URL.Path == res.path:
					// The API answers 50 rows when the request names no page size.
					size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
					if size <= 0 {
						size = 50
					}
					page, _ := strconv.Atoi(r.URL.Query().Get("page"))
					start := min((max(page, 1)-1)*size, len(listed))
					accessResponse(w, listed[start:min(start+size, len(listed))])
				case r.Method == http.MethodGet && r.URL.Path == res.path+"/7":
					// The redirect is read by its ID after the create.
					accessResponse(w, []any{res.equal})
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))

			r := res.resource()
			d = r.TestResourceData()
			// The create tells a configured sort from none by the configuration as it is
			// written. The ID of the domain is no part of it, the state knows it from a read.
			if _, sorted := res.config["sort"]; sorted {
				written := maps.Clone(res.config)
				delete(written, "domain_id")
				d = r.Data(&terraform.InstanceState{RawConfig: lifecycleRawConfig(t, r, written)})
			}
			for k, v := range res.config {
				if err := d.Set(k, v); err != nil {
					t.Fatal(err)
				}
			}

			diags = r.CreateContext(context.Background(), d, client)

			// The stand-in is done with the last request before the requests are read.
			mu.Lock()
			defer mu.Unlock()
			return d, diags, slices.Clone(requests)
		}

		// wantLookup checks that the create is followed by lists list requests and, with
		// exact, by nothing else. A resource that reads the object after the takeover lists
		// again.
		wantLookup := func(t *testing.T, requests []string, lists int, exact bool) {
			t.Helper()
			want := append([]string{http.MethodPost}, slices.Repeat([]string{http.MethodGet}, lists)...)
			if len(requests) < len(want) || !slices.Equal(requests[:len(want)], want) || (exact && len(requests) != len(want)) {
				t.Errorf("requests = %v, want %v", requests, want)
			}
		}

		t.Run(res.name+"/the create succeeds", func(t *testing.T) {
			d, diags, requests := run(t, true, rows(res.equal))
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if d.Id() != "7" {
				t.Errorf("ID = %q, want the one of the created object", d.Id())
			}
			if len(requests) == 0 || requests[0] != http.MethodPost {
				t.Errorf("requests = %v, want the create first", requests)
			}
		})

		for _, tc := range []struct {
			name string
			// listed are the objects the API lists, nil lets the list fail
			listed []any
			// lists is the number of list requests of the lookup
			lists int
			found bool
			// lookup is the text of the failed lookup
			lookup string
		}{
			{name: "an equal object exists", listed: rows(append(slices.Clone(res.others), res.equal)...), lists: 1, found: true},
			{name: "the equal object is on the second page", listed: rows(append(slices.Clone(fullPage), res.equal)...), lists: 2, found: true},
			{name: "no equal object exists", listed: rows(res.others...), lists: 1, lookup: lookupFailed},
			{name: "nothing is listed", listed: []any{}, lists: 1, lookup: lookupFailed},
			{name: "the list fails", lists: 1, lookup: "list denied"},
		} {
			t.Run(res.name+"/"+tc.name, func(t *testing.T) {
				d, diags, requests := run(t, false, tc.listed)
				wantLookup(t, requests, tc.lists, !tc.found)

				if !tc.found {
					if d.Id() != "" {
						t.Errorf("ID = %q, want none", d.Id())
					}
					if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != res.summary {
						t.Fatalf("diagnostics = %v, want one error with the summary %q", diags, res.summary)
					}
					for _, want := range []string{refusal, tc.lookup} {
						if !strings.Contains(diags[0].Detail, want) {
							t.Errorf("error %q does not hold %q", diags[0].Detail, want)
						}
					}
					return
				}

				if diags.HasError() {
					t.Fatalf("the create failed: %v", diags)
				}
				if d.Id() != "7" {
					t.Errorf("ID = %q, want the one of the equal object", d.Id())
				}
				// These resources take the object over without a diagnostic.
				if len(diags) != 0 {
					t.Errorf("diagnostics = %v, want none", diags)
				}
			})
		}
	}
}
