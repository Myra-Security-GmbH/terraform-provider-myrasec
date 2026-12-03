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
)

// createDropped stands for a create that gets no answer: the connection is closed.
const createDropped = -1

// TestCreateFallback covers the create of the resources that look for an equal object after a
// failed create and take it over.
//
// A create that failed without such an object must end in one error that holds the reason of
// the failed create and the failed lookup. It must not set an ID.
//
// The tag information takes an object over only after a create with an unknown outcome (a
// server error or no answer): the API accepts a second information with the same key, so a
// create it refuses never stands for an existing one and is not followed by a lookup.
func TestCreateFallback(t *testing.T) {
	const stamp = "2026-10-01T00:00:00Z"
	const lookupFailed = "for automatic import"

	cacheSetting := func(id int, settingType, path string) map[string]any {
		return map[string]any{"id": id, "type": settingType, "path": path, "ttl": 60, "notFoundTtl": 10, "created": stamp, "modified": stamp}
	}
	tagInformation := func(id int, key, value, comment string) map[string]any {
		return map[string]any{"id": id, "key": key, "value": value, "comment": comment, "created": stamp, "modified": stamp}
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
		// config is the configuration of the resource
		config map[string]any
		// equal is the object on the server that equals the configuration. Every one of
		// others differs from it in one of the compared attributes and must not be taken over.
		equal  map[string]any
		others []map[string]any
		// summary is the summary of the error of a failed create
		summary string
		// takeover is the summary of the warning a takeover is reported with, empty for the
		// resources that take over without one
		takeover string
		// statuses are the answers of the failed create that are tried
		statuses []int
		// onlyUnknownOutcome marks the resource that does not look for an equal object after
		// a create the API refused
		onlyUnknownOutcome bool
	}{
		{
			name:     "myrasec_cache_setting",
			resource: resourceMyrasecCacheSetting,
			path:     "/domain/1/www.example.com/cache-settings",
			config:   map[string]any{"subdomain_name": "www.example.com", "domain_id": 1, "type": "exact", "path": "/index.html", "ttl": 60, "not_found_ttl": 10},
			equal:    cacheSetting(7, "exact", "/index.html"),
			others:   []map[string]any{cacheSetting(8, "prefix", "/index.html"), cacheSetting(9, "exact", "/index.html.gz")},
			summary:  "Error creating cache setting",
			statuses: []int{http.StatusBadRequest},
		},
		{
			name:     "myrasec_tag_cache_setting",
			resource: resourceMyrasecTagCacheSetting,
			path:     "/tag/1/cache-settings",
			config:   map[string]any{"tag_id": 1, "type": "exact", "path": "/index.html", "ttl": 60, "not_found_ttl": 10},
			equal:    cacheSetting(7, "exact", "/index.html"),
			others:   []map[string]any{cacheSetting(8, "prefix", "/index.html"), cacheSetting(9, "exact", "/index.html.gz")},
			summary:  "Error creating tag cache setting",
			statuses: []int{http.StatusBadRequest},
		},
		{
			name:     "myrasec_redirect",
			resource: resourceMyrasecRedirect,
			path:     "/domain/1/redirects/www.example.com",
			config: map[string]any{
				"subdomain_name": "www.example.com", "domain_id": 1, "type": "permanent", "matching_type": "exact",
				"source": "/old", "destination": "/new",
			},
			equal:    redirect(7, "/old", "/new"),
			others:   []map[string]any{redirect(8, "/old", "/newer"), redirect(9, "/older", "/new")},
			summary:  "Error creating redirect",
			statuses: []int{http.StatusBadRequest},
		},
		{
			name:     "myrasec_tag_information",
			resource: resourceMyrasecTagInformation,
			path:     "/tags/1/information",
			config:   map[string]any{"tag_id": 1, "key": "environment", "value": "production", "comment": "set by the team"},
			equal:    tagInformation(7, "environment", "production", "set by the team"),
			others: []map[string]any{
				tagInformation(8, "environment", "staging", "set by the team"),
				tagInformation(9, "environment", "production", ""),
				tagInformation(10, "environment-name", "production", "set by the team"),
			},
			summary:            "Error creating tag information",
			takeover:           "Existing tag information taken over",
			statuses:           []int{http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError, createDropped},
			onlyUnknownOutcome: true,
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

		// run creates the resource against a stand-in of the API. The stand-in answers the
		// create with status (0 lets it succeed with the equal object) and lists listed (nil
		// lets the list fail), paged like the API.
		run := func(t *testing.T, status int, listed []any) (d *schema.ResourceData, diags diag.Diagnostics, requests []string) {
			t.Helper()

			// The handler runs on the goroutine of the test server.
			var mu sync.Mutex
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				requests = append(requests, r.Method)
				switch {
				case r.Method == http.MethodPost && r.URL.Path == res.path && status == createDropped:
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack: %v", err)
						return
					}
					conn.Close()
				case r.Method == http.MethodPost && r.URL.Path == res.path && status != 0:
					accessError(w, status, "create failed")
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
			d, diags, requests := run(t, 0, rows(res.equal))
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

		for _, status := range res.statuses {
			// reason is the text of the failed create in the diagnostics.
			name, reason := "the create answers "+strconv.Itoa(status), "create failed"
			if status == createDropped {
				name, reason = "the create gets no answer", `Post "`
			}

			if res.onlyUnknownOutcome && status > 0 && status < http.StatusInternalServerError {
				t.Run(res.name+"/"+name+"/an equal object exists", func(t *testing.T) {
					d, diags, requests := run(t, status, rows(res.equal))
					if !slices.Equal(requests, []string{http.MethodPost}) {
						t.Errorf("requests = %v, want the create only", requests)
					}
					if d.Id() != "" {
						t.Errorf("ID = %q, want none", d.Id())
					}
					if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != res.summary {
						t.Fatalf("diagnostics = %v, want one error with the summary %q", diags, res.summary)
					}
					if detail := diags[0].Detail; !strings.Contains(detail, reason) || strings.Contains(detail, "Automatic import") {
						t.Errorf("error %q, want the reason of the failed create without a lookup", detail)
					}
				})
				continue
			}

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
				t.Run(res.name+"/"+name+"/"+tc.name, func(t *testing.T) {
					d, diags, requests := run(t, status, tc.listed)
					wantLookup(t, requests, tc.lists, !tc.found)

					if !tc.found {
						if d.Id() != "" {
							t.Errorf("ID = %q, want none", d.Id())
						}
						if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != res.summary {
							t.Fatalf("diagnostics = %v, want one error with the summary %q", diags, res.summary)
						}
						for _, want := range []string{reason, tc.lookup} {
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
					if res.takeover == "" {
						if len(diags) != 0 {
							t.Errorf("diagnostics = %v, want none", diags)
						}
						return
					}
					// The takeover is reported: it names the failed create and the object.
					if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != res.takeover {
						t.Fatalf("diagnostics = %v, want the warning %q", diags, res.takeover)
					}
					for _, want := range []string{reason, "ID 7"} {
						if !strings.Contains(diags[0].Detail, want) {
							t.Errorf("warning %q does not hold %q", diags[0].Detail, want)
						}
					}
				})
			}
		}
	}
}
