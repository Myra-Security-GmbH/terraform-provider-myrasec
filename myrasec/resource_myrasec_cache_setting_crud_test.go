package myrasec

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	cacheSettingSubdomain = "www.example.com"

	cacheSettingList   = "GET /domain/1/www.example.com/cache-settings"
	cacheSettingWrite  = "PUT /domain/1/www.example.com/cache-settings/7"
	cacheSettingDelete = "DELETE /domain/1/www.example.com/cache-settings/7"
)

// cacheSettingJSON is the cache setting 7 the way the API answers it. The API writes the
// offset of a date without the colon. The answer does not name the subdomain.
func cacheSettingJSON(overrides map[string]any) map[string]any {
	setting := map[string]any{
		"id": 7, "path": "/assets", "type": "prefix", "ttl": 3600, "notFoundTtl": 60,
		"enforce": false, "sort": 5, "enabled": true, "comment": "static files",
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(setting, overrides)
	return setting
}

// cacheSettingState is the state a read of cacheSettingJSON writes: the dates in RFC3339,
// the subdomain and the ID of its domain.
func cacheSettingState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "setting_id": "7", "subdomain_name": cacheSettingSubdomain, "domain_id": "1",
		"path": "/assets", "type": "prefix", "ttl": "3600", "not_found_ttl": "60",
		"enforce": "false", "sort": "5", "enabled": "true", "comment": "static files",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

func cacheSettingConfig(overrides map[string]any) map[string]any {
	config := map[string]any{
		"subdomain_name": cacheSettingSubdomain, "path": "/assets", "type": "prefix", "ttl": 3600, "not_found_ttl": 60,
		"sort": 5, "comment": "static files",
	}
	maps.Copy(config, overrides)
	return config
}

// cacheSettingDomainLookup adds the answers to the lookup of the domain 1 of the subdomain.
func cacheSettingDomainLookup(answers map[string]lifecycleAnswer) map[string]lifecycleAnswer {
	vhost := map[string]any{"id": 42, "label": cacheSettingSubdomain, "value": cacheSettingSubdomain + ".", "domainName": "example.com"}
	answers["GET /subdomains"] = lifecycleData(vhost)
	answers["GET /domains"] = lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"})
	answers["GET /domain/1/subdomains"] = lifecycleData(vhost)
	return answers
}

// cacheSettingStored are the answers of an API that holds the cache setting 7. Like the API
// it takes the modified date of an update for the version the update is based on and refuses
// another one than its own. An update it accepts replaces the values of the setting: a body
// without a comment removes the comment and one without a sort sets the sort to 0.
func cacheSettingStored(overrides map[string]any) map[string]lifecycleAnswer {
	setting := cacheSettingJSON(overrides)
	return map[string]lifecycleAnswer{
		cacheSettingWrite: func(w http.ResponseWriter, r lifecycleRequest) {
			if r.body["modified"] != setting["modified"] {
				accessError(w, http.StatusBadRequest, staleMessage)
				return
			}
			for _, name := range []string{"type", "path", "ttl", "notFoundTtl", "enforce", "enabled"} {
				setting[name] = r.body[name]
			}
			delete(setting, "comment")
			if comment, ok := r.body["comment"]; ok {
				setting["comment"] = comment
			}
			setting["sort"] = 0
			if sort, ok := r.body["sort"]; ok {
				setting["sort"] = sort
			}
			setting["modified"] = "2026-10-03T09:00:00+0200"
			lifecycleData(setting)(w, r)
		},
	}
}

// cacheSettingBody renders what the API reads from the body of an update. It keeps the date
// of the creation. A body without a comment or a sort is one with the empty value.
func cacheSettingBody(t *testing.T, body map[string]any) string {
	t.Helper()
	read := map[string]any{"comment": "", "sort": 0}
	maps.Copy(read, body)
	delete(read, "created")
	return lifecycleText(t, read)
}

// TestCacheSettingCreate pins that the state of a new cache setting comes from the answer to
// the create and that a create fails on an answer without the ID of the new cache setting:
// nothing could be read or kept for it. A general domain name stands for all subdomains of
// the domain whose ID it holds, so no domain has to be looked up.
func TestCacheSettingCreate(t *testing.T) {
	t.Parallel()

	const create = "POST /domain/1/ALL-1/cache-settings"

	t.Run("stores the cache setting of the answer", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{create: lifecycleData(cacheSettingJSON(nil))})

		state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, nil, cacheSettingConfig(map[string]any{"subdomain_name": "ALL-1"}))
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := cacheSettingState(map[string]string{"subdomain_name": "ALL-1"}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
		if got, want := api.routes(), []string{create}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	for name, id := range map[string]int{"no ID": 0, "a negative ID": -1} {
		t.Run("the answer to the create holds "+name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{create: lifecycleData(cacheSettingJSON(map[string]any{"id": id}))})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, nil, cacheSettingConfig(map[string]any{"subdomain_name": "ALL-1"}))
			lifecycleWantError(t, diags, "API returned a cache setting without a positive ID", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := api.routes(), []string{create}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// After a refused create the provider takes over an equal cache setting it finds and
	// reads it. A read that does not find it then must not end the create without a state
	// and without an error.
	for name, read := range map[string]lifecycleAnswer{
		"is not listed":  lifecycleData(cacheSettingJSON(map[string]any{"id": 6, "path": "/other"})),
		"does not exist": lifecycleGone,
	} {
		t.Run("the cache setting taken over after a refused create "+name+" at the read", func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				create: lifecycleRefusal(http.StatusBadRequest, "create refused"),
				// The lookup of the equal cache setting searches for its path, the read does not.
				"GET /domain/1/ALL-1/cache-settings": func(w http.ResponseWriter, r lifecycleRequest) {
					if r.query.Get("search") != "" {
						lifecycleData(cacheSettingJSON(nil))(w, r)
						return
					}
					read(w, r)
				},
			})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, nil, cacheSettingConfig(map[string]any{"subdomain_name": "ALL-1"}))
			lifecycleWantError(t, diags, "existing cache setting 7 could not be found during read-back", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
		})
	}

	// A read that fails after the take-over is reported without a state as well. With an ID
	// Terraform would keep the cache setting as tainted and the next apply would delete an
	// object this run did not create. The text of a lost connection depends on the moment it
	// is lost and is not compared.
	for name, failure := range map[string]struct {
		answer lifecycleAnswer
		detail string
	}{
		"is answered with a server error": {answer: lifecycleRefusal(http.StatusInternalServerError, "server error"), detail: "server error"},
		"loses the connection":            {answer: lifecycleLostConnection},
	} {
		t.Run("the read of the cache setting taken over after a refused create "+name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				create: lifecycleRefusal(http.StatusBadRequest, "create refused"),
				// The lookup of the equal cache setting searches for its path, the read does not.
				"GET /domain/1/ALL-1/cache-settings": func(w http.ResponseWriter, r lifecycleRequest) {
					if r.query.Get("search") != "" {
						lifecycleData(cacheSettingJSON(nil))(w, r)
						return
					}
					failure.answer(w, r)
				},
			})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, nil, cacheSettingConfig(map[string]any{"subdomain_name": "ALL-1"}))
			lifecycleWantError(t, diags, "Error loading cache settings", failure.detail)
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
		})
	}
}

// TestCacheSettingRead pins the refresh. The cache setting is looked up in the list of the
// subdomain. The state takes every attribute of it and its ID in setting_id. A cache setting
// that is not listed is dropped from the state with a warning, like one whose list the API
// answers "does not exist" for. Every other API error keeps the state and fails the run.
func TestCacheSettingRead(t *testing.T) {
	t.Parallel()

	// stale differs from the cache setting of the API in every attribute it returns and holds
	// no setting_id.
	stale := func() *terraform.InstanceState {
		state := cacheSettingState(map[string]string{
			"path": "/stale", "type": "exact", "ttl": "1", "not_found_ttl": "1",
			"enforce": "true", "sort": "1", "enabled": "false", "comment": "stale",
			"created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
		})
		delete(state.Attributes, "setting_id")
		return state
	}
	other := cacheSettingJSON(map[string]any{"id": 6, "path": "/other", "comment": "other"})

	t.Run("refreshes every attribute", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{cacheSettingList: lifecycleData(other, cacheSettingJSON(nil))})

		state, diags := resourceMyrasecCacheSetting().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := cacheSettingState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("reads a cache setting without dates", func(t *testing.T) {
		t.Parallel()
		setting := cacheSettingJSON(nil)
		delete(setting, "created")
		delete(setting, "modified")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{cacheSettingList: lifecycleData(setting)})

		state, diags := resourceMyrasecCacheSetting().RefreshWithoutUpgrade(context.Background(), cacheSettingState(nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := cacheSettingState(map[string]string{"created": "", "modified": ""}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("drops a cache setting that is not listed", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{cacheSettingList: lifecycleData(other)})

		state, diags := resourceMyrasecCacheSetting().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find cache setting" || state != nil {
			t.Fatalf("missing cache setting was not dropped with a warning: state=%v diags=%v", state, diags)
		}
	})

	// The list answers "does not exist" for a subdomain or a domain that is gone.
	lifecycleGoneRead(t, resourceMyrasecCacheSetting, lifecycleClient, stale, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{cacheSettingList: lifecycleData(cacheSettingJSON(nil))}
	}, lifecycleReadRequest{name: "list", route: cacheSettingList, summary: "Error loading cache settings"})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := resourceMyrasecCacheSetting().RefreshWithoutUpgrade(context.Background(), cacheSettingState(map[string]string{"id": "seven"}), client)
		lifecycleWantError(t, diags, "Error parsing cache setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestCacheSettingUpdate pins the update: it goes to the route of the cache setting with the
// ID and the modified date of the state, which the API takes for the version the update is
// based on. The state takes the cache setting of the answer.
func TestCacheSettingUpdate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// prior overwrites attributes of the state before the update
		prior  map[string]string
		config map[string]any
		// body overwrites values of the stored setting in the body of the update and state
		// those of the state after it
		body  map[string]any
		state map[string]string
	}{
		{
			name: "sends every changed attribute",
			config: cacheSettingConfig(map[string]any{
				"path": ".css", "type": "suffix", "ttl": 600, "not_found_ttl": 30,
				"sort": 9, "enabled": false, "enforce": true, "comment": "styles",
			}),
			body: map[string]any{
				"path": ".css", "type": "suffix", "ttl": 600, "notFoundTtl": 30,
				"sort": 9, "enabled": false, "enforce": true, "comment": "styles",
			},
			state: map[string]string{
				"path": ".css", "type": "suffix", "ttl": "600", "not_found_ttl": "30",
				"sort": "9", "enabled": "false", "enforce": "true", "comment": "styles",
			},
		},
		{
			// The sort has no default. Without a configured one the update reads the value the
			// API holds first, see lifecycleSortCases.
			name:   "sends the defaults for the attributes the configuration leaves out",
			prior:  map[string]string{"enabled": "false", "enforce": "true"},
			config: map[string]any{"subdomain_name": cacheSettingSubdomain, "path": "/assets", "type": "prefix", "ttl": 3600, "not_found_ttl": 60, "sort": 5},
			body:   map[string]any{"comment": "", "enabled": true, "enforce": false},
			state:  map[string]string{"comment": "", "enabled": "true", "enforce": "false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, cacheSettingStored(map[string]any{
				"enabled": tc.prior["enabled"] != "false", "enforce": tc.prior["enforce"] == "true",
			}))

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(tc.prior), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{cacheSettingWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := cacheSettingBody(t, api.last(cacheSettingWrite).body), cacheSettingBody(t, cacheSettingJSON(tc.body)); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			want := cacheSettingState(map[string]string{"modified": "2026-10-03T09:00:00+02:00"})
			maps.Copy(want.Attributes, tc.state)
			if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Fatalf("state = %v, want %v", state, want.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecCacheSetting(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	changed := cacheSettingConfig(map[string]any{"ttl": 600})

	// The cache setting was changed after the last refresh, so the API holds a newer version
	// than the state and refuses the update.
	t.Run("the cache setting was changed in the meantime", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, cacheSettingStored(map[string]any{"modified": "2026-10-02T12:00:00+0200"}))

		state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(nil), changed)
		lifecycleWantError(t, diags, "Error updating cache setting", staleMessage)
		if modified := api.last(cacheSettingWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
			t.Errorf("update body: modified = %v, want the one of the state", modified)
		}
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v after a refused update, want the cache setting 7", state)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value is not valid."},
		{name: "forbidden", status: http.StatusForbidden, message: "update denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the update/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{cacheSettingWrite: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(nil), changed)
			lifecycleWantError(t, diags, "Error updating cache setting", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the cache setting 7", state)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(map[string]string{"modified": "yesterday"}), changed)
		lifecycleWantError(t, diags, "Error building cache setting", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(map[string]string{"id": "seven"}), changed)
		lifecycleWantError(t, diags, "Error parsing cache setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestCacheSettingReplace pins that a cache setting does not move to another subdomain: the
// plan replaces it.
func TestCacheSettingReplace(t *testing.T) {
	t.Parallel()

	changed, replacing := lifecyclePlan(t, resourceMyrasecCacheSetting(), cacheSettingState(nil), cacheSettingConfig(map[string]any{"subdomain_name": "shop.example.com"}))
	if !slices.Contains(changed, "subdomain_name") || !slices.Equal(replacing, []string{"subdomain_name"}) {
		t.Errorf("plan changes %v and replaces because of %v, want a new cache setting because of the subdomain", changed, replacing)
	}
}

// TestCacheSettingDelete pins the destroy: the delete goes to the route of the cache
// setting, which names the domain, the subdomain and the ID, so the destroy needs no other
// value of the state. A cache setting that is gone already is deleted, every other refusal
// keeps the cache setting in the state.
func TestCacheSettingDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
	}{
		{name: "deletes the cache setting by its route"},
		{name: "takes the ID of the resource for a state without setting_id", without: "setting_id"},
		{name: "does not need the dates of the state", state: map[string]string{"created": "yesterday", "modified": "yesterday"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{cacheSettingDelete: lifecycleData()})

			prior := cacheSettingState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{cacheSettingDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the cache setting is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				cacheSettingDelete: lifecycleRefusal(tc.status, tc.message),
				cacheSettingList:   lifecycleData(),
			})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing cache setting failed: state=%v diags=%v", state, diags)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the delete/"+tc.name, func(t *testing.T) {
			t.Parallel()
			// The cache setting still exists: a lookup after the refusal finds it.
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				cacheSettingDelete: lifecycleRefusal(tc.status, tc.message),
				cacheSettingList:   lifecycleData(cacheSettingJSON(nil)),
			})

			state, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting cache setting", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the cache setting 7", state)
			}
			if got := api.routes(); !slices.Contains(got, cacheSettingDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, cacheSettingState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing cache setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestCacheSettingDomainLookupFails covers a state without the ID of the domain: the domain
// of the subdomain is looked up first. When that fails nothing else is sent and the state
// stays.
func TestCacheSettingDomainLookupFails(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		run  func(t *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics)
	}{
		{name: "read", run: func(_ *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics) {
			return resourceMyrasecCacheSetting().RefreshWithoutUpgrade(context.Background(), state, client)
		}},
		{name: "update", run: func(t *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics) {
			return lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, state, cacheSettingConfig(map[string]any{"ttl": 600}))
		}},
		{name: "delete", run: func(t *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics) {
			return lifecycleApplyWritten(t, resourceMyrasecCacheSetting(), client, state, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

			prior := cacheSettingState(nil)
			delete(prior.Attributes, "domain_id")
			state, diags := tc.run(t, client, prior)
			lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v, want the cache setting 7", state)
			}
		})
	}
}

// TestCacheSettingImport pins the import. The ID names the subdomain and the ID of the cache
// setting. The domain of the subdomain is looked up and the cache setting is taken from the
// list of the subdomain.
func TestCacheSettingImport(t *testing.T) {
	t.Parallel()

	other := cacheSettingJSON(map[string]any{"id": 6, "path": "/other", "comment": "other"})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecCacheSetting(), client, id)
		return api, states, err
	}

	t.Run("takes the listed cache setting with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, cacheSettingSubdomain+":7", cacheSettingDomainLookup(map[string]lifecycleAnswer{cacheSettingList: lifecycleData(other, cacheSettingJSON(nil))}))
		if err != nil {
			t.Fatal(err)
		}
		if want := cacheSettingState(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	t.Run("finds the cache setting on the second page of the list", func(t *testing.T) {
		t.Parallel()
		rows := make([]map[string]any, listPageSize, listPageSize+1)
		for i := range rows {
			rows[i] = cacheSettingJSON(map[string]any{"id": 100 + i, "path": "/other"})
		}
		_, states, err := run(t, cacheSettingSubdomain+":7", cacheSettingDomainLookup(map[string]lifecycleAnswer{cacheSettingList: lifecyclePages(append(rows, cacheSettingJSON(nil)))}))
		if err != nil {
			t.Fatal(err)
		}
		if len(states) != 1 || states[0].Attributes["path"] != "/assets" {
			t.Errorf("imported = %v, want the cache setting 7", states)
		}
	})

	// A general domain name stands for all subdomains of the domain whose ID it holds.
	t.Run("takes the cache setting of a general domain name", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "ALL-1:7", map[string]lifecycleAnswer{
			"GET /domains/1":                     lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"}),
			"GET /domain/1/ALL-1/cache-settings": lifecycleData(cacheSettingJSON(nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := cacheSettingState(map[string]string{"subdomain_name": "ALL-1"}); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	for _, id := range []string{"", "7", cacheSettingSubdomain, ":7", cacheSettingSubdomain + ":", cacheSettingSubdomain + ":seven", cacheSettingSubdomain + ":7:8"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing cache setting ID") {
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
			name:    "no subdomain with the name",
			answers: map[string]lifecycleAnswer{"GET /subdomains": lifecycleData()},
			want:    "Error fetching domain for given subdomain name",
		},
		{
			name:    "the lookup of the domain is refused",
			answers: map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
		{
			name:    "no cache setting with the ID",
			answers: cacheSettingDomainLookup(map[string]lifecycleAnswer{cacheSettingList: lifecycleData(other)}),
			want:    "unable to find cache setting for subdomain [www.example.com] with ID = [7]",
		},
		{
			name:    "the list of the cache settings is refused",
			answers: cacheSettingDomainLookup(map[string]lifecycleAnswer{cacheSettingList: lifecycleRefusal(http.StatusForbidden, "read denied")}),
			want:    "read denied",
		},
		{
			name:    "the list of the cache settings does not exist",
			answers: cacheSettingDomainLookup(map[string]lifecycleAnswer{cacheSettingList: lifecycleGone}),
			want:    "unable to find cache setting for subdomain [www.example.com] with ID = [7]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, cacheSettingSubdomain+":7", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// cacheSettingSortFixture describes the cache settings of a subdomain of a domain for the
// sort cases. The API takes 0 for a write without a sort and the client leaves a 0 out.
func cacheSettingSortFixture(domain int, subdomain string, client func(*testing.T, map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API)) lifecycleSortFixture {
	path := fmt.Sprintf("/domain/%d/%s/cache-settings", domain, subdomain)
	return lifecycleSortFixture{
		resource: "myrasec_cache_setting", what: "cache setting", first: 0, absent: 0,
		list: "GET " + path, create: "POST " + path, item: path + "/%d", removal: path + "/%d",
		context: subdomainSortContext("cache_setting", domain, subdomain),
		client:  client,
		config: func(n int) map[string]any {
			return map[string]any{"subdomain_name": subdomain, "path": fmt.Sprintf("/assets-%d", n), "type": "prefix", "ttl": 3600, "not_found_ttl": 60}
		},
		stored: func(id int, body map[string]any) map[string]any {
			setting := cacheSettingJSON(map[string]any{"path": fmt.Sprintf("/other-%d", id)})
			delete(setting, "comment")
			maps.Copy(setting, body)
			delete(setting, "sort")
			return setting
		},
		change: "comment", value: "changed",
		equal: func(n int) map[string]any {
			return map[string]any{"path": fmt.Sprintf("/assets-%d", n), "type": "prefix", "ttl": 3600, "notFoundTtl": 60}
		},
	}
}

// TestCacheSettingSort pins the sort of a cache setting among the cache settings of its
// subdomain, see lifecycleSortCases. A general domain name stands for all subdomains of its
// domain and holds the ID of the domain, so no domain is looked up for it.
func TestCacheSettingSort(t *testing.T) {
	t.Parallel()

	lifecycleSortCases(t, func(domain int) lifecycleSortFixture {
		return cacheSettingSortFixture(domain, fmt.Sprintf("ALL-%d", domain), lifecycleClient)
	})
	lifecycleSortSubdomainCases(t, cacheSettingSortFixture(1, cacheSettingSubdomain, lifecycleLookupClient))
}
