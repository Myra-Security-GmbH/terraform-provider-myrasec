package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func tagInformationResourceData(t *testing.T) *schema.ResourceData {
	t.Helper()
	d := resourceMyrasecTagInformation().TestResourceData()
	d.SetId("1")
	for k, v := range map[string]any{"tag_id": 1, "key": "environment", "value": "production"} {
		if err := d.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// TestTagInformationReadErrorPreservesState pins the read behaviour of a resource that is
// looked up in a list: an entry missing from the list or a tag that no longer exists is
// dropped from the state, every other error keeps the state and fails the run.
func TestTagInformationReadErrorPreservesState(t *testing.T) {
	t.Run("missing from the list", func(t *testing.T) {
		client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/tags/1/information" {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
			accessResponse(w, []any{map[string]any{"id": 2, "key": "team", "value": "web"}})
		}))
		d := tagInformationResourceData(t)
		diags := resourceMyrasecTagInformationRead(context.Background(), d, client)
		if diags.HasError() || d.Id() != "" {
			t.Fatalf("missing tag information was not dropped: id=%q diags=%v", d.Id(), diags)
		}
	})
	for _, tc := range readErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			client := domainTestClient(t, apiErrorHandler(t, http.MethodGet, "/tags/1/information", tc.status, tc.message))
			d := tagInformationResourceData(t)
			diags := resourceMyrasecTagInformationRead(context.Background(), d, client)
			if tc.removed {
				if diags.HasError() || d.Id() != "" {
					t.Fatalf("missing tag information was not dropped: id=%q diags=%v", d.Id(), diags)
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diags[0].Detail, wantErrorDetail(tc.status, tc.message)) {
				t.Fatalf("API error was lost: %v", diags)
			}
			if d.Id() != "1" || d.Get("value") != "production" {
				t.Errorf("state was cleared after the API error: id=%q value=%q", d.Id(), d.Get("value"))
			}
		})
	}
}

func TestTagInformationReadSetsState(t *testing.T) {
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "page": 1, "pageSize": listPageSize, "count": 1, "data": []any{
			map[string]any{"id": 1, "key": "environment", "value": "staging", "comment": "renamed", "created": "2026-10-01T00:00:00Z", "modified": "2026-10-02T00:00:00Z"},
		}})
	}))
	d := tagInformationResourceData(t)
	if diags := resourceMyrasecTagInformationRead(context.Background(), d, client); diags.HasError() {
		t.Fatal(diags)
	}
	if d.Get("value") != "staging" || d.Get("comment") != "renamed" || d.Get("information_id") != 1 {
		t.Errorf("state not set from the API: value=%q comment=%q id=%v", d.Get("value"), d.Get("comment"), d.Get("information_id"))
	}
}

// TestTagInformationUpdateReportsError pins that a failed update reports the API error
// instead of dereferencing the missing result.
func TestTagInformationUpdateReportsError(t *testing.T) {
	for _, tc := range updateErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			client := domainTestClient(t, apiErrorHandler(t, http.MethodPut, "/tags/1/information/1", tc.status, tc.message))
			d := tagInformationResourceData(t)
			diags := resourceMyrasecTagInformationUpdate(context.Background(), d, client)
			if !diags.HasError() || !strings.Contains(diags[0].Detail, wantErrorDetail(tc.status, tc.message)) {
				t.Fatalf("API error was lost: %v", diags)
			}
		})
	}
}

// TestTagInformationCreate covers the create. A failed create is reported as it is and never
// followed by a lookup of an equal information: the API accepts several information with the
// same key, value and comment on one tag, so an equal one cannot be told apart from the one
// the create asked for.
//
// In every case the tag already has an information (ID 7) that equals the configuration. It
// belongs to someone else and must never end up in the state.
func TestTagInformationCreate(t *testing.T) {
	const path = "/tags/1/information"
	const stamp = "2026-10-01T00:00:00Z"
	// stored stands for a create the API carries out without an answer: the connection is
	// closed after the information is stored.
	const stored = -1

	row := func(id int) map[string]any {
		return map[string]any{"id": id, "key": "environment", "value": "production", "comment": "set by the team", "created": stamp, "modified": stamp}
	}

	for _, tc := range []struct {
		name string
		// status is the answer of the create: 0 lets it succeed, stored see above
		status int
		// wantReason is the text of the failed create in the error
		wantReason string
		// wantHint tells whether the error names the unknown outcome of the create
		wantHint bool
	}{
		{name: "the create succeeds"},
		{name: "the API refuses the create", status: http.StatusBadRequest, wantReason: "create failed"},
		{name: "the token may read the tag only", status: http.StatusForbidden, wantReason: "create failed"},
		{name: "the API answers with a server error", status: http.StatusInternalServerError, wantReason: "create failed", wantHint: true},
		{name: "the answer of a stored create is lost", status: stored, wantReason: `Post "`, wantHint: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The handler runs on the goroutine of the test server.
			var mu sync.Mutex
			var requests []string
			// listed is what the tag holds: the information of someone else and, once a
			// create is carried out, the new one (ID 8).
			listed := []any{row(7)}
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				requests = append(requests, r.Method)
				switch {
				case r.Method == http.MethodPost && r.URL.Path == path && tc.status == stored:
					listed = append(listed, row(8))
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack: %v", err)
						return
					}
					conn.Close()
				case r.Method == http.MethodPost && r.URL.Path == path && tc.status != 0:
					accessError(w, tc.status, "create failed")
				case r.Method == http.MethodPost && r.URL.Path == path:
					listed = append(listed, row(8))
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "targetObject": []any{row(8)}})
				case r.Method == http.MethodGet && r.URL.Path == path:
					// A lookup would find the information of someone else first.
					accessResponse(w, listed)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))

			r := resourceMyrasecTagInformation()
			d := r.TestResourceData()
			for k, v := range map[string]any{"tag_id": 1, "key": "environment", "value": "production", "comment": "set by the team"} {
				if err := d.Set(k, v); err != nil {
					t.Fatal(err)
				}
			}

			diags := r.CreateContext(context.Background(), d, client)

			// The stand-in is done with the last request before the requests are read.
			mu.Lock()
			defer mu.Unlock()

			if !slices.Equal(requests, []string{http.MethodPost}) {
				t.Errorf("requests = %v, want the create only", requests)
			}

			if tc.status == 0 {
				if len(diags) != 0 {
					t.Fatalf("diagnostics = %v, want none", diags)
				}
				if d.Id() != "8" {
					t.Errorf("ID = %q, want the one of the created information", d.Id())
				}
				return
			}

			if d.Id() != "" {
				t.Errorf("ID = %q, want none", d.Id())
			}
			if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != "Error creating tag information" {
				t.Fatalf("diagnostics = %v, want one error of the create", diags)
			}
			if !strings.Contains(diags[0].Detail, tc.wantReason) {
				t.Errorf("error %q does not hold %q", diags[0].Detail, tc.wantReason)
			}
			if got := strings.Contains(diags[0].Detail, tagInformationCreateUnknown); got != tc.wantHint {
				t.Errorf("error %q, hint on the unknown outcome = %t, want %t", diags[0].Detail, got, tc.wantHint)
			}
		})
	}
}
