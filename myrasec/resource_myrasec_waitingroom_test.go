package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	waitingroomSubdomain = "www.example.com"
	waitingroomContent   = "<html><body>Please wait</body></html>"
)

// waitingroomJSON is the waiting room 7 the way the API returns a single waiting room. The
// API writes the offset of a date without the colon.
func waitingroomJSON(overrides map[string]any) map[string]any {
	room := map[string]any{
		"id": 7, "name": "checkout", "vhostId": 42, "subDomainName": waitingroomSubdomain,
		"maxConcurrent": 100, "sessionTimeout": 60, "waitRefresh": 30,
		"paths": []any{"/cart", "/checkout"}, "content": waitingroomContent,
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(room, overrides)
	return room
}

// waitingroomWritten is the waiting room 7 the way the API answers a create or an update and
// the way it lists a waiting room: without the content.
func waitingroomWritten(overrides map[string]any) map[string]any {
	room := waitingroomJSON(overrides)
	delete(room, "content")
	return room
}

// waitingroomBody renders the body of a write for a comparison. The paths are a set, their
// order in the body says nothing.
func waitingroomBody(t *testing.T, body map[string]any) string {
	t.Helper()
	body = maps.Clone(body)
	if paths, ok := body["paths"].([]any); ok {
		sorted := slices.Clone(paths)
		slices.SortFunc(sorted, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
		body["paths"] = sorted
	}
	return lifecycleText(t, body)
}

// waitingroomState is the state a read of waitingroomJSON writes: the dates in RFC3339 and
// the hash of the content in place of the content. Without paths it holds the two paths of
// waitingroomJSON.
func waitingroomState(overrides map[string]string, paths ...string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "waitingroom_id": "7", "vhost_id": "42", "name": "checkout", "subdomain_name": waitingroomSubdomain,
		"max_concurrent": "100", "session_timeout": "60", "wait_refresh": "30",
		"content": "", "content_hash": createContentHash(waitingroomContent),
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	if len(paths) == 0 {
		paths = []string{"/cart", "/checkout"}
	}
	hash := schema.HashSchema(&schema.Schema{Type: schema.TypeString})
	attributes["paths.#"] = strconv.Itoa(len(paths))
	for _, path := range paths {
		attributes["paths."+strconv.Itoa(hash(path))] = path
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// waitingroomConfig is the configuration that matches waitingroomJSON.
func waitingroomConfig(overrides map[string]any) map[string]any {
	config := map[string]any{
		"subdomain_name": waitingroomSubdomain, "name": "checkout", "content": waitingroomContent,
		"paths": []any{"/cart", "/checkout"}, "max_concurrent": 100, "session_timeout": 60, "wait_refresh": 30,
	}
	maps.Copy(config, overrides)
	return config
}

// TestWaitingRoomCreate pins the create: the subdomain is looked up for its ID, the
// configuration is sent and the state is read back from the API.
func TestWaitingRoomCreate(t *testing.T) {
	t.Parallel()

	vhost := map[string]any{"id": 42, "label": waitingroomSubdomain, "value": waitingroomSubdomain + ".", "domainName": "example.com"}
	// sent is the body of a create: a new waiting room has no ID and no dates yet.
	sent := func(overrides map[string]any) map[string]any {
		body := waitingroomJSON(overrides)
		for _, unset := range []string{"id", "created", "modified"} {
			delete(body, unset)
		}
		return body
	}

	for _, tc := range []struct {
		name string
		// unset are the attributes the configuration leaves out
		unset []string
		// room overwrites attributes of the waiting room the API holds after the create
		// and state those of the state
		room  map[string]any
		state map[string]string
	}{
		{name: "sends the configuration and reads the waiting room back"},
		{
			name:  "sends the defaults of the schema for the limits",
			unset: []string{"max_concurrent", "session_timeout", "wait_refresh"},
			room:  map[string]any{"maxConcurrent": 1000, "sessionTimeout": 50, "waitRefresh": 60},
			state: map[string]string{"max_concurrent": "1000", "session_timeout": "50", "wait_refresh": "60"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				"GET /subdomains":     lifecycleData(vhost),
				"POST /waiting-room":  lifecycleData(waitingroomWritten(tc.room)),
				"GET /waiting-room/7": lifecycleData(waitingroomJSON(tc.room)),
			})

			config := waitingroomConfig(nil)
			for _, name := range tc.unset {
				delete(config, name)
			}
			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, nil, config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{"GET /subdomains", "POST /waiting-room", "GET /waiting-room/7"}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if lookup := api.last("GET /subdomains").query; lookup.Get("search") != waitingroomSubdomain || lookup.Get("filterType") != "exact" {
				t.Errorf("subdomain lookup = %v, want an exact search for %s", lookup, waitingroomSubdomain)
			}
			if got, want := waitingroomBody(t, api.last("POST /waiting-room").body), waitingroomBody(t, sent(tc.room)); got != want {
				t.Errorf("create body = %s, want %s", got, want)
			}
			if want := waitingroomState(tc.state); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state = %v, want %v", state, want.Attributes)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value should not be blank."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				"GET /subdomains":    lifecycleData(vhost),
				"POST /waiting-room": lifecycleRefusal(tc.status, tc.message),
			})

			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, nil, waitingroomConfig(nil))
			lifecycleWantError(t, diags, "Error creating waiting room setting", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := api.routes(), []string{"GET /subdomains", "POST /waiting-room"}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// A create has to end with a waiting room that has an ID and that the API knows.
	// Otherwise Terraform would end the apply without a resource and without a reason.
	for _, tc := range []struct {
		name string
		// created is the answer to the create and read the answer to the read after it
		created lifecycleAnswer
		read    lifecycleAnswer
		summary string
		// requests are the requests that follow the lookup of the subdomain
		requests []string
		// kept is the ID the state holds next to the error, empty for no state
		kept string
	}{
		{
			name:     "the answer to the create holds no ID",
			created:  lifecycleData(map[string]any{"name": "checkout"}),
			summary:  "API returned a waiting room without a positive ID",
			requests: []string{"POST /waiting-room"},
		},
		{
			// The request created the waiting room, so the create keeps its ID next to the
			// error: Terraform then holds the resource as tainted and the next apply replaces
			// it instead of creating a second one.
			name:     "the created waiting room is not found at the read",
			created:  lifecycleData(waitingroomWritten(nil)),
			read:     lifecycleRefusal(http.StatusForbidden, "The entity does not exist."),
			summary:  "created waiting room 7 could not be found during read-back",
			requests: []string{"POST /waiting-room", "GET /waiting-room/7"},
			kept:     "7",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			answers := map[string]lifecycleAnswer{"GET /subdomains": lifecycleData(vhost), "POST /waiting-room": tc.created}
			if tc.read != nil {
				answers["GET /waiting-room/7"] = tc.read
			}
			api, client := lifecycleClient(t, answers)

			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, nil, waitingroomConfig(nil))
			lifecycleWantError(t, diags, tc.summary, "")
			if (tc.kept == "" && state != nil) || (tc.kept != "" && (state == nil || state.ID != tc.kept)) {
				t.Errorf("state = %v, want the ID %q", state, tc.kept)
			}
			if got, want := api.routes(), append([]string{"GET /subdomains"}, tc.requests...); !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	t.Run("the read after the create is refused", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			"GET /subdomains":     lifecycleData(vhost),
			"POST /waiting-room":  lifecycleData(waitingroomWritten(nil)),
			"GET /waiting-room/7": lifecycleRefusal(http.StatusInternalServerError, "server error"),
			// The domain exists, so the server error is no sign of a deleted domain
			"GET /domains": lifecycleData(map[string]any{"id": 1, "name": "example.com"}),
		})

		// The waiting room exists, so it stays in the state with its ID.
		state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, nil, waitingroomConfig(nil))
		lifecycleWantError(t, diags, "Error fetching waiting room", "server error")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the created waiting room 7", state)
		}
	})

	// The waiting room is created for the ID of the subdomain. Without exactly one
	// subdomain of that name there is nothing to create it for. A lookup the API refuses
	// is reported with the error of the API.
	for _, tc := range []struct {
		name   string
		answer lifecycleAnswer
		detail string
	}{
		{name: "no subdomain has the name", answer: lifecycleData(), detail: "expected exactly one vhost"},
		{name: "two subdomains have the name", answer: lifecycleData(vhost, map[string]any{"id": 43, "label": waitingroomSubdomain}), detail: "expected exactly one vhost"},
		{name: "the lookup is refused", answer: lifecycleRefusal(http.StatusForbidden, "list denied"), detail: "list denied"},
	} {
		t.Run("subdomain lookup/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /subdomains": tc.answer})

			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, nil, waitingroomConfig(nil))
			lifecycleWantError(t, diags, "Error building waiting room setting", tc.detail)
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := api.routes(), []string{"GET /subdomains"}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestWaitingRoomRead pins the refresh: every attribute is taken from the API, a waiting
// room that no longer exists is dropped from the state and every other error keeps the
// state and fails the run.
func TestWaitingRoomRead(t *testing.T) {
	t.Parallel()

	// stale differs from the waiting room of the API in every attribute but the ID.
	stale := func() *terraform.InstanceState {
		return waitingroomState(map[string]string{
			"waitingroom_id": "1", "vhost_id": "1", "name": "old", "subdomain_name": "old.example.com",
			"max_concurrent": "1", "session_timeout": "2", "wait_refresh": "3",
			"content": "stale", "content_hash": "stale",
			"created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
		}, "/old")
	}

	t.Run("refreshes every attribute", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /waiting-room/7": lifecycleData(waitingroomJSON(nil))})

		state, diags := resourceMyrasecWaitingRoom().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := waitingroomState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
		if got, want := api.routes(), []string{"GET /waiting-room/7"}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	t.Run("reads an answer without dates", func(t *testing.T) {
		t.Parallel()
		room := waitingroomJSON(nil)
		delete(room, "created")
		delete(room, "modified")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /waiting-room/7": lifecycleData(room)})

		state, diags := resourceMyrasecWaitingRoom().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := waitingroomState(map[string]string{"created": "", "modified": ""}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	// The domain of the subdomain in the state (old.example.com) still exists, so a server error
	// is no sign of a deleted domain
	domainListed := lifecycleData(map[string]any{"id": 1, "name": "example.com"})
	for _, tc := range readErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /waiting-room/7": lifecycleRefusal(tc.status, tc.message), "GET /domains": domainListed})

			state, diags := resourceMyrasecWaitingRoom().RefreshWithoutUpgrade(context.Background(), stale(), client)
			if tc.removed {
				if diags.HasError() || state != nil {
					t.Fatalf("missing waiting room was not dropped: state=%v diags=%v", state, diags)
				}
				return
			}
			lifecycleWantError(t, diags, "Error fetching waiting room", wantErrorDetail(tc.status, tc.message))
			if want := stale(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state after the API error = %v, want the unchanged %v", state, want.Attributes)
			}
			// Only a server error makes the read look for the domain
			if looked := slices.Contains(api.routes(), "GET /domains"); looked != (tc.status >= http.StatusInternalServerError) {
				t.Errorf("requests = %v: the domain lookup after HTTP %d is %v", api.routes(), tc.status, looked)
			}
		})
	}

	// The API answers the read of a waiting room whose domain was deleted with a server error.
	// Only when no domain covers the subdomain of the state (old.example.com) any more the
	// waiting room counts as gone. The search of the domain list also finds names that only
	// contain the searched one, those do not count.
	for _, tc := range []struct {
		name    string
		domains lifecycleAnswer
		state   map[string]string
		removed bool
	}{
		{name: "server error and the domain is gone", domains: lifecycleData(), removed: true},
		{name: "server error and only similar domains are listed", domains: lifecycleData(map[string]any{"id": 2, "name": "myexample.com"}, map[string]any{"id": 3, "name": "example.com.au"}), removed: true},
		{name: "server error and the domain is listed in another case", domains: lifecycleData(map[string]any{"id": 1, "name": "EXAMPLE.COM"})},
		{name: "server error and the subdomain itself is a domain", domains: lifecycleData(map[string]any{"id": 1, "name": "old.example.com"})},
		{name: "server error and the domain list fails", domains: lifecycleRefusal(http.StatusForbidden, "list denied")},
		{name: "server error on a general domain", state: map[string]string{"subdomain_name": "ALL-1."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			answers := map[string]lifecycleAnswer{"GET /waiting-room/7": lifecycleRefusal(http.StatusInternalServerError, "An internal error occurred.")}
			if tc.domains != nil {
				answers["GET /domains"] = tc.domains
			}
			api, client := lifecycleClient(t, answers)
			prior := stale()
			for key, value := range tc.state {
				prior.Attributes[key] = value
			}

			state, diags := resourceMyrasecWaitingRoom().RefreshWithoutUpgrade(context.Background(), prior, client)
			if tc.removed {
				if diags.HasError() || state != nil {
					t.Fatalf("the waiting room of a deleted domain was not dropped: state=%v diags=%v", state, diags)
				}
				if len(diags) != 1 || diags[0].Severity != diag.Warning || !strings.Contains(diags[0].Summary, "Unable to find waiting room") {
					t.Errorf("diagnostics = %v, want one warning about the dropped waiting room", diags)
				}
				return
			}
			lifecycleWantError(t, diags, "Error fetching waiting room", "500")
			if state == nil || !maps.Equal(state.Attributes, prior.Attributes) {
				t.Errorf("state after the API error = %v, want the unchanged %v", state, prior.Attributes)
			}
			if tc.domains == nil && slices.Contains(api.routes(), "GET /domains") {
				t.Errorf("requests = %v, want no domain lookup", api.routes())
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := resourceMyrasecWaitingRoom().RefreshWithoutUpgrade(context.Background(), waitingroomState(map[string]string{"id": "seven"}), client)
		lifecycleWantError(t, diags, "Error parsing waiting room setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestWaitingRoomUpdate pins the update: the planned waiting room is sent to the route of
// its ID with the dates of the state. The state holds only the hash of the content, so an
// update that leaves the content alone reads the content the API holds and sends it back.
// The answer to an update carries no content, the state takes the hash of the one sent.
func TestWaitingRoomUpdate(t *testing.T) {
	t.Parallel()

	const (
		read, write    = "GET /waiting-room/7", "PUT /waiting-room/7"
		changedContent = "<html><body>Back soon</body></html>"
		stale          = "The record has been edited in the meantime."
	)
	// stored are the answers of an API that holds the waiting room 7. Like the API it takes
	// the modified date of an update for the version the update is based on and refuses
	// another one than its own. It takes over the body of an update it accepts and answers
	// it without the content.
	stored := func(overrides map[string]any) map[string]lifecycleAnswer {
		room := waitingroomJSON(overrides)
		return map[string]lifecycleAnswer{
			read: func(w http.ResponseWriter, r lifecycleRequest) { lifecycleData(room)(w, r) },
			write: func(w http.ResponseWriter, r lifecycleRequest) {
				if r.body["modified"] != room["modified"] {
					accessError(w, http.StatusBadRequest, stale)
					return
				}
				maps.Copy(room, r.body)
				room["modified"] = "2026-10-03T09:00:00+0200"
				answer := maps.Clone(room)
				delete(answer, "content")
				lifecycleData(answer)(w, r)
			},
		}
	}
	// changed is the configuration that changes every attribute an update can change.
	changed := func() map[string]any {
		return waitingroomConfig(map[string]any{
			"name": "renamed", "max_concurrent": 200, "session_timeout": 120, "wait_refresh": 15,
			"paths": []any{"/pay"}, "content": changedContent,
		})
	}
	// renamed is the configuration that changes the name and leaves the content alone.
	renamed := func() map[string]any { return waitingroomConfig(map[string]any{"name": "renamed"}) }
	// withoutContent is renamed without a content.
	withoutContent := func() map[string]any {
		config := renamed()
		delete(config, "content")
		return config
	}

	for _, tc := range []struct {
		name   string
		config map[string]any
		// requests are the requests of the update
		requests []string
		// body overwrites attributes of the stored waiting room in the body of the update
		// and state those of the state. paths are the paths of the state.
		body  map[string]any
		state map[string]string
		paths []string
	}{
		{
			name:     "sends the configured content without a read of the stored one",
			config:   changed(),
			requests: []string{write},
			body: map[string]any{
				"name": "renamed", "maxConcurrent": 200, "sessionTimeout": 120, "waitRefresh": 15,
				"paths": []any{"/pay"}, "content": changedContent,
			},
			state: map[string]string{
				"name": "renamed", "max_concurrent": "200", "session_timeout": "120", "wait_refresh": "15",
				"content_hash": createContentHash(changedContent),
			},
			paths: []string{"/pay"},
		},
		{
			name:     "sends the stored content when the content is left alone",
			config:   renamed(),
			requests: []string{read, write},
			body:     map[string]any{"name": "renamed"},
			state:    map[string]string{"name": "renamed"},
		},
		{
			name:     "sends the stored content for a configuration without content",
			config:   withoutContent(),
			requests: []string{read, write},
			body:     map[string]any{"name": "renamed"},
			state:    map[string]string{"name": "renamed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, stored(nil))

			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(nil), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got := api.routes(); !slices.Equal(got, tc.requests) {
				t.Fatalf("requests = %v, want %v", got, tc.requests)
			}
			if got, want := waitingroomBody(t, api.last(write).body), waitingroomBody(t, waitingroomJSON(tc.body)); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			want := waitingroomState(map[string]string{"modified": "2026-10-03T09:00:00+02:00"}, tc.paths...)
			maps.Copy(want.Attributes, tc.state)
			if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Fatalf("state = %v, want %v", state, want.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecWaitingRoom(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	// The waiting room was changed after the last refresh, so the API holds a newer version
	// than the state. The read of the stored content must not renew the version of the
	// update: the update carries the modified date of the state and the API refuses it.
	t.Run("sends the version of the state after the read of the stored content", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, stored(map[string]any{"modified": "2026-10-02T12:00:00+0200"}))

		_, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(nil), renamed())
		lifecycleWantError(t, diags, "Error updating waiting room setting", stale)
		if got, want := api.routes(), []string{read, write}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v", got, want)
		}
		if modified := api.last(write).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
			t.Errorf("update body: modified = %v, want the one of the state", modified)
		}
	})

	t.Run("takes the ID of the resource for a state without waitingroom_id", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, stored(nil))

		prior := waitingroomState(nil)
		delete(prior.Attributes, "waitingroom_id")
		state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, prior, changed())
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if id := api.last(write).body["id"]; id != 7.0 {
			t.Errorf("update body: id = %v, want 7", id)
		}
		if state == nil || state.Attributes["waitingroom_id"] != "7" {
			t.Errorf("state = %v, want the waitingroom_id 7", state)
		}
	})

	for _, tc := range updateErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{write: lifecycleRefusal(tc.status, tc.message)})

			_, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(nil), changed())
			lifecycleWantError(t, diags, "Error updating waiting room setting", wantErrorDetail(tc.status, tc.message))
			if got, want := api.routes(), []string{write}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// Without the stored content there is nothing to send for an update that leaves the
	// content alone. A waiting room that is gone asks for a new plan, nothing is written.
	for _, tc := range readErrorCases {
		t.Run("the stored content cannot be read/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{read: lifecycleRefusal(tc.status, tc.message)})

			_, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(nil), renamed())
			if tc.removed {
				lifecycleWantError(t, diags, "waiting room 7 no longer exists, run terraform plan again", "")
			} else {
				lifecycleWantError(t, diags, "Error fetching waiting room", wantErrorDetail(tc.status, tc.message))
			}
			if got, want := api.routes(), []string{read}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// A state the update cannot read ends before a request is sent.
	for _, tc := range []struct {
		name    string
		state   map[string]string
		summary string
	}{
		{name: "ID is not a number", state: map[string]string{"id": "seven"}, summary: "Error parsing waiting room ID"},
		{name: "created is not a date", state: map[string]string{"created": "yesterday"}, summary: "Error building waiting room setting"},
		{name: "modified is not a date", state: map[string]string{"modified": "yesterday"}, summary: "Error building waiting room setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, nil)

			_, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(tc.state), changed())
			lifecycleWantError(t, diags, tc.summary, "")
			if got := api.routes(); len(got) != 0 {
				t.Errorf("requests = %v, want none", got)
			}
		})
	}
}

// TestWaitingRoomDelete pins the destroy: the delete goes to the route of the ID of the
// waiting room. The API takes the waiting room from the route, so the destroy needs no
// other value of the state and the body is not asserted. A waiting room that is gone already
// counts as deleted.
func TestWaitingRoomDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
	}{
		{name: "deletes the waiting room by its ID"},
		{name: "does not need the dates of the state", state: map[string]string{"created": "yesterday", "modified": "yesterday"}},
		{name: "does not look up the subdomain for a state without vhost_id", without: "vhost_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{"DELETE /waiting-room/7": lifecycleData()})

			prior := waitingroomState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{"DELETE /waiting-room/7"}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the waiting room is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{"DELETE /waiting-room/7": lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing waiting room failed: state=%v diags=%v", state, diags)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{"DELETE /waiting-room/7": lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting waiting room setting", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the waiting room 7", state)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecWaitingRoom(), client, waitingroomState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing waiting room ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestWaitingRoomImport pins the import by subdomain and ID: the waiting room is looked up
// in the list of the subdomain and then read by its ID.
func TestWaitingRoomImport(t *testing.T) {
	t.Parallel()

	const list, single = "GET /waiting-rooms", "GET /waiting-room/7"
	// others is a full page of waiting rooms of the subdomain that are not the imported one.
	others := make([]map[string]any, listPageSize)
	for i := range others {
		others[i] = waitingroomWritten(map[string]any{"id": 100 + i})
	}

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecWaitingRoom(), client, id)
		return api, states, err
	}

	for _, tc := range []struct {
		name string
		rows []map[string]any
		want []string
	}{
		{name: "subdomain and ID", rows: []map[string]any{waitingroomWritten(map[string]any{"id": 6}), waitingroomWritten(nil)}, want: []string{list, single}},
		{name: "the waiting room is on the second page", rows: append(slices.Clone(others), waitingroomWritten(nil)), want: []string{list, list, single}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, waitingroomSubdomain+":7", map[string]lifecycleAnswer{
				list:   lifecyclePages(tc.rows),
				single: lifecycleData(waitingroomJSON(nil)),
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := api.routes(); !slices.Equal(got, tc.want) {
				t.Errorf("requests = %v, want %v", got, tc.want)
			}
			if query := api.last(list).query; query.Get("subDomainName") != waitingroomSubdomain || query.Get("pageSize") != strconv.Itoa(listPageSize) || query.Get("page") != strconv.Itoa(len(tc.want)-1) {
				t.Errorf("last list request = %v, want page %d of the waiting rooms of %s", query, len(tc.want)-1, waitingroomSubdomain)
			}
			if want := waitingroomState(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
				t.Errorf("imported = %v, want %v", states, want.Attributes)
			}
		})
	}

	for _, id := range []string{"", "7", waitingroomSubdomain, ":7", waitingroomSubdomain + ":", waitingroomSubdomain + ":seven", waitingroomSubdomain + ":7:8", waitingroomSubdomain + ":7.5"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing waiting room ID") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		answers map[string]lifecycleAnswer
		want    string
	}{
		{
			name:    "the subdomain has no such waiting room",
			answers: map[string]lifecycleAnswer{list: lifecycleData(waitingroomWritten(map[string]any{"id": 6}))},
			want:    "unable to find waiting room for subdomain [" + waitingroomSubdomain + "] with ID = [7]",
		},
		{
			name:    "the subdomain has no waiting room",
			answers: map[string]lifecycleAnswer{list: lifecycleData()},
			want:    "unable to find waiting room",
		},
		{
			name:    "the list is refused",
			answers: map[string]lifecycleAnswer{list: lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
		{
			name: "the read is refused",
			answers: map[string]lifecycleAnswer{
				list:   lifecycleData(waitingroomWritten(nil)),
				single: lifecycleRefusal(http.StatusInternalServerError, "server error"),
				// The domain exists, so the server error is no sign of a deleted domain
				"GET /domains": lifecycleData(map[string]any{"id": 1, "name": "example.com"}),
			},
			want: "server error",
		},
		{
			name: "the waiting room is gone at the read",
			answers: map[string]lifecycleAnswer{
				list:   lifecycleData(waitingroomWritten(nil)),
				single: lifecycleRefusal(http.StatusForbidden, "The entity does not exist."),
			},
			want: "the imported resource does not exist",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, waitingroomSubdomain+":7", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// TestWaitingRoomPlan pins what the plan takes for a change. The state holds only the hash
// of the content, so the configured content is compared by its hash. The API may write the
// subdomain with a trailing dot. Another subdomain replaces the waiting room.
func TestWaitingRoomPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
		// changed are the attributes the plan changes
		changed []string
		// replaced is the attribute that forces a new waiting room
		replaced string
	}{
		{name: "same content", config: waitingroomConfig(nil)},
		{name: "other content", config: waitingroomConfig(map[string]any{"content": "<html><body>Back soon</body></html>"}), changed: []string{"content"}},
		{name: "subdomain with a trailing dot", config: waitingroomConfig(map[string]any{"subdomain_name": waitingroomSubdomain + "."})},
		{name: "other name", config: waitingroomConfig(map[string]any{"name": "renamed"}), changed: []string{"name"}},
		{name: "other subdomain", config: waitingroomConfig(map[string]any{"subdomain_name": "shop.example.com"}), replaced: "subdomain_name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changed, replacing := lifecyclePlan(t, resourceMyrasecWaitingRoom(), waitingroomState(nil), tc.config)
			if tc.replaced != "" {
				if !slices.Contains(replacing, tc.replaced) {
					t.Errorf("plan replaces because of %v, want a new waiting room because of %s", replacing, tc.replaced)
				}
				return
			}
			if len(replacing) != 0 || !slices.Equal(changed, tc.changed) {
				t.Errorf("plan changes %v and replaces because of %v, want the changes %v", changed, replacing, tc.changed)
			}
		})
	}
}
