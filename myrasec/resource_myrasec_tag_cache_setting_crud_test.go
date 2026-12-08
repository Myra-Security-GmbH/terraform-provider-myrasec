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
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	tagCacheSettingList   = "GET /tag/3/cache-settings"
	tagCacheSettingWrite  = "PUT /tag/3/cache-settings/7"
	tagCacheSettingDelete = "DELETE /tag/3/cache-settings/7"
)

// tagCacheSettingJSON is the cache setting 7 of the tag 3 the way the API answers it. The
// API writes the offset of a date without the colon. The answer does not name the tag.
func tagCacheSettingJSON(overrides map[string]any) map[string]any {
	setting := map[string]any{
		"id": 7, "path": "/assets", "type": "prefix", "ttl": 3600, "notFoundTtl": 60,
		"enforce": true, "sort": 5, "enabled": false, "comment": "static files",
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(setting, overrides)
	return setting
}

// tagCacheSettingState is the state a read of tagCacheSettingJSON writes: the dates in
// RFC3339 and the ID of the tag.
func tagCacheSettingState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "setting_id": "7", "tag_id": "3",
		"path": "/assets", "type": "prefix", "ttl": "3600", "not_found_ttl": "60",
		"enforce": "true", "sort": "5", "enabled": "false", "comment": "static files",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// TestTagCacheSettingCreate pins that the state of a new cache setting comes from the list
// of the tag and what a create does with an answer it cannot keep a cache setting for.
func TestTagCacheSettingCreate(t *testing.T) {
	t.Parallel()

	const create = "POST /tag/3/cache-settings"
	config := map[string]any{"tag_id": 3, "path": "/assets", "type": "prefix", "ttl": 3600, "not_found_ttl": 60, "sort": 5}

	t.Run("stores the listed cache setting of the answer", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			create:              lifecycleData(tagCacheSettingJSON(nil)),
			tagCacheSettingList: lifecycleData(tagCacheSettingJSON(map[string]any{"id": 6, "path": "/other"}), tagCacheSettingJSON(nil)),
		})

		state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, nil, config)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := tagCacheSettingState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	// Without the ID of the new cache setting nothing can be read or kept, so the create
	// fails.
	for name, id := range map[string]int{"no ID": 0, "a negative ID": -1} {
		t.Run("the answer to the create holds "+name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{create: lifecycleData(tagCacheSettingJSON(map[string]any{"id": id}))})

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, nil, config)
			lifecycleWantError(t, diags, "API returned a tag cache setting without a positive ID", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := api.routes(), []string{create}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The request created the cache setting, so the create keeps its ID next to the error: Terraform
	// then holds the resource as tainted and the next apply replaces it instead of creating a
	// second one. A cache
	// setting the provider took over after a refused create is not its own: there the create
	// keeps no ID, a tainted resource would delete it at the next apply.
	for name, read := range map[string]lifecycleAnswer{
		"is not listed":  lifecycleData(tagCacheSettingJSON(map[string]any{"id": 6, "path": "/other"})),
		"does not exist": lifecycleGone,
	} {
		t.Run("the new cache setting "+name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{create: lifecycleData(tagCacheSettingJSON(nil)), tagCacheSettingList: read})

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, nil, config)
			lifecycleWantError(t, diags, "created tag cache setting 7 could not be found during read-back", "")
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v, want the cache setting 7 kept for the next run", state)
			}
		})

		// After a refused create the provider takes over an equal cache setting it finds and
		// reads it.
		t.Run("the cache setting taken over after a refused create "+name+" at the read", func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				create: lifecycleRefusal(http.StatusBadRequest, "create refused"),
				// The lookup of the equal cache setting searches for its path, the read does not.
				tagCacheSettingList: func(w http.ResponseWriter, r lifecycleRequest) {
					if r.query.Get("search") != "" {
						lifecycleData(tagCacheSettingJSON(nil))(w, r)
						return
					}
					read(w, r)
				},
			})

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, nil, config)
			lifecycleWantError(t, diags, "existing tag cache setting 7 could not be found during read-back", "")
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
				tagCacheSettingList: func(w http.ResponseWriter, r lifecycleRequest) {
					if r.query.Get("search") != "" {
						lifecycleData(tagCacheSettingJSON(nil))(w, r)
						return
					}
					failure.answer(w, r)
				},
			})

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, nil, config)
			lifecycleWantError(t, diags, "Error loading tag cache settings", failure.detail)
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
		})
	}
}

// TestTagCacheSettingRead pins the refresh. The cache setting is looked up in the list of
// the tag. The state takes every attribute of it and its ID in setting_id. A cache setting
// that is not listed is dropped from the state with a warning, like one whose list the API
// answers "does not exist" for. Every other API error keeps the state and fails the run.
func TestTagCacheSettingRead(t *testing.T) {
	t.Parallel()

	// stale differs from the cache setting of the API in every attribute it returns and holds
	// no setting_id.
	stale := func() *terraform.InstanceState {
		state := tagCacheSettingState(map[string]string{
			"path": "/stale", "type": "exact", "ttl": "1", "not_found_ttl": "1",
			"enforce": "false", "sort": "1", "enabled": "true", "comment": "stale",
			"created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
		})
		delete(state.Attributes, "setting_id")
		return state
	}
	other := tagCacheSettingJSON(map[string]any{"id": 6, "path": "/other", "comment": "other"})

	t.Run("refreshes every attribute", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCacheSettingList: lifecycleData(other, tagCacheSettingJSON(nil))})

		state, diags := resourceMyrasecTagCacheSetting().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := tagCacheSettingState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("reads a cache setting without dates", func(t *testing.T) {
		t.Parallel()
		setting := tagCacheSettingJSON(nil)
		delete(setting, "created")
		delete(setting, "modified")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCacheSettingList: lifecycleData(setting)})

		state, diags := resourceMyrasecTagCacheSetting().RefreshWithoutUpgrade(context.Background(), tagCacheSettingState(nil), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := tagCacheSettingState(map[string]string{"created": "", "modified": ""}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("drops a cache setting that is not listed", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCacheSettingList: lifecycleData(other)})

		state, diags := resourceMyrasecTagCacheSetting().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find tag cache setting" || state != nil {
			t.Fatalf("missing cache setting was not dropped with a warning: state=%v diags=%v", state, diags)
		}
	})

	// The list answers "does not exist" for a tag that is gone.
	lifecycleGoneRead(t, resourceMyrasecTagCacheSetting, lifecycleClient, stale, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{tagCacheSettingList: lifecycleData(tagCacheSettingJSON(nil))}
	}, lifecycleReadRequest{name: "list", route: tagCacheSettingList, summary: "Error loading tag cache settings"})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := resourceMyrasecTagCacheSetting().RefreshWithoutUpgrade(context.Background(), tagCacheSettingState(map[string]string{"id": "seven"}), client)
		lifecycleWantError(t, diags, "Error parsing tag cache setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	// The route of the list names the tag, so a state without it cannot be refreshed.
	t.Run("the state holds no tag", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		prior := tagCacheSettingState(nil)
		delete(prior.Attributes, "tag_id")
		_, diags := resourceMyrasecTagCacheSetting().RefreshWithoutUpgrade(context.Background(), prior, client)
		lifecycleWantError(t, diags, "Error parsing resource information", "[tag_id] is not set")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// tagCacheSettingStored are the answers of an API that holds the cache setting 7. Like the
// API it takes the modified date of an update for the version the update is based on and
// refuses another one than its own. An update it accepts replaces the values of the setting:
// a body without a comment removes the comment and one without a sort sets the sort to 0.
func tagCacheSettingStored(overrides map[string]any) map[string]lifecycleAnswer {
	setting := tagCacheSettingJSON(overrides)
	return map[string]lifecycleAnswer{
		tagCacheSettingWrite: func(w http.ResponseWriter, r lifecycleRequest) {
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

// tagCacheSettingBody renders what the API reads from the body of an update like
// cacheSettingBody does for the cache setting of a subdomain.
func tagCacheSettingBody(t *testing.T, body map[string]any) string {
	t.Helper()
	return cacheSettingBody(t, body)
}

// TestTagCacheSettingUpdate pins the update: it goes to the route of the cache setting with
// the ID and the modified date of the state, which the API takes for the version the update
// is based on. The state takes the cache setting of the answer.
func TestTagCacheSettingUpdate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
		// body overwrites values of the stored setting in the body of the update and state
		// those of the state after it
		body  map[string]any
		state map[string]string
	}{
		{
			name: "sends every changed attribute",
			config: map[string]any{
				"tag_id": 3, "path": ".css", "type": "suffix", "ttl": 600, "not_found_ttl": 30,
				"sort": 9, "enabled": true, "enforce": false, "comment": "styles",
			},
			body: map[string]any{
				"path": ".css", "type": "suffix", "ttl": 600, "notFoundTtl": 30,
				"sort": 9, "enabled": true, "enforce": false, "comment": "styles",
			},
			state: map[string]string{
				"path": ".css", "type": "suffix", "ttl": "600", "not_found_ttl": "30",
				"sort": "9", "enabled": "true", "enforce": "false", "comment": "styles",
			},
		},
		{
			name:   "sends the defaults for the attributes the configuration leaves out",
			config: map[string]any{"tag_id": 3, "path": "/assets", "type": "prefix", "ttl": 3600, "not_found_ttl": 60, "sort": 5},
			body:   map[string]any{"comment": "", "enabled": true, "enforce": false},
			state:  map[string]string{"comment": "", "enabled": "true", "enforce": "false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, tagCacheSettingStored(nil))

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(nil), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{tagCacheSettingWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := tagCacheSettingBody(t, api.last(tagCacheSettingWrite).body), tagCacheSettingBody(t, tagCacheSettingJSON(tc.body)); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			want := tagCacheSettingState(map[string]string{"modified": "2026-10-03T09:00:00+02:00"})
			maps.Copy(want.Attributes, tc.state)
			if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Fatalf("state = %v, want %v", state, want.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTagCacheSetting(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	changed := map[string]any{"tag_id": 3, "path": "/assets", "type": "prefix", "ttl": 600, "not_found_ttl": 60, "sort": 5}

	// The cache setting was changed after the last refresh, so the API holds a newer version
	// than the state and refuses the update.
	t.Run("the cache setting was changed in the meantime", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, tagCacheSettingStored(map[string]any{"modified": "2026-10-02T12:00:00+0200"}))

		state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(nil), changed)
		lifecycleWantError(t, diags, "Error updating tag cache setting", staleMessage)
		if modified := api.last(tagCacheSettingWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
			t.Errorf("update body: modified = %v, want the one of the state", modified)
		}
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v after a refused update, want the cache setting 7", state)
		}
	})

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(map[string]string{"modified": "yesterday"}), changed)
		lifecycleWantError(t, diags, "Error building cache setting", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(map[string]string{"id": "seven"}), changed)
		lifecycleWantError(t, diags, "Error parsing tag cache setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagCacheSettingDelete pins the destroy: the delete goes to the route of the cache
// setting, which names the tag and the ID, so the destroy needs no other value of the state.
// A cache setting that is gone already is deleted, every other refusal keeps the cache
// setting in the state.
func TestTagCacheSettingDelete(t *testing.T) {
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
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagCacheSettingDelete: lifecycleData()})

			prior := tagCacheSettingState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{tagCacheSettingDelete}; !slices.Equal(got, want) {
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
				tagCacheSettingDelete: lifecycleRefusal(tc.status, tc.message),
				tagCacheSettingList:   lifecycleData(),
			})

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(nil), nil)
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
				tagCacheSettingDelete: lifecycleRefusal(tc.status, tc.message),
				tagCacheSettingList:   lifecycleData(tagCacheSettingJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting tag cache setting", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the cache setting 7", state)
			}
			if got := api.routes(); !slices.Contains(got, tagCacheSettingDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	// The route of the delete names the tag, so a state without it cannot be destroyed.
	t.Run("the state holds no tag", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		prior := tagCacheSettingState(nil)
		delete(prior.Attributes, "tag_id")
		state, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, prior, nil)
		lifecycleWantError(t, diags, "Error parsing resource information", "[tag_id] is not set")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the cache setting 7", state)
		}
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagCacheSetting(), client, tagCacheSettingState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing tag cache setting ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagCacheSettingReplace pins that a cache setting does not move to another tag: the plan
// replaces it.
func TestTagCacheSettingReplace(t *testing.T) {
	t.Parallel()

	config := map[string]any{
		"tag_id": 4, "path": "/assets", "type": "prefix", "ttl": 3600, "not_found_ttl": 60,
		"enforce": true, "sort": 5, "enabled": false, "comment": "static files",
	}
	changed, replacing := lifecyclePlan(t, resourceMyrasecTagCacheSetting(), tagCacheSettingState(nil), config)
	if !slices.Contains(changed, "tag_id") || !slices.Equal(replacing, []string{"tag_id"}) {
		t.Errorf("plan changes %v and replaces because of %v, want a new cache setting because of the tag", changed, replacing)
	}
}

// TestTagCacheSettingImport pins the import. The ID names the tag and the cache setting,
// which is taken from the list of the cache settings of the tag.
func TestTagCacheSettingImport(t *testing.T) {
	t.Parallel()

	other := tagCacheSettingJSON(map[string]any{"id": 6, "path": "/other", "comment": "other"})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecTagCacheSetting(), client, id)
		return api, states, err
	}

	t.Run("takes the listed cache setting with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "3:7", map[string]lifecycleAnswer{tagCacheSettingList: lifecycleData(other, tagCacheSettingJSON(nil))})
		if err != nil {
			t.Fatal(err)
		}
		if want := tagCacheSettingState(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	t.Run("finds the cache setting on the second page of the list", func(t *testing.T) {
		t.Parallel()
		rows := make([]map[string]any, listPageSize, listPageSize+1)
		for i := range rows {
			rows[i] = tagCacheSettingJSON(map[string]any{"id": 100 + i, "path": "/other"})
		}
		_, states, err := run(t, "3:7", map[string]lifecycleAnswer{tagCacheSettingList: lifecyclePages(append(rows, tagCacheSettingJSON(nil)))})
		if err != nil {
			t.Fatal(err)
		}
		if len(states) != 1 || states[0].Attributes["path"] != "/assets" {
			t.Errorf("imported = %v, want the cache setting 7", states)
		}
	})

	for _, tc := range []struct {
		id, want string
	}{
		{id: "", want: "error parsing tag cache setting ID"},
		{id: "7", want: "error parsing tag cache setting ID"},
		{id: ":7", want: "error parsing tag cache setting ID"},
		{id: "3:", want: "error parsing tag cache setting ID"},
		{id: "3:seven", want: "error parsing tag cache setting ID"},
		{id: "3:7:8", want: "error parsing tag cache setting ID"},
		{id: "three:7", want: "unable to convert tagID to int"},
	} {
		t.Run("malformed ID "+strconv.Quote(tc.id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, tc.id, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name   string
		answer lifecycleAnswer
		want   string
	}{
		{name: "no cache setting with the ID", answer: lifecycleData(other), want: "the imported resource does not exist"},
		{name: "the list of the cache settings does not exist", answer: lifecycleGone, want: "the imported resource does not exist"},
		{name: "the list of the cache settings is refused", answer: lifecycleRefusal(http.StatusForbidden, "read denied"), want: "read denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "3:7", map[string]lifecycleAnswer{tagCacheSettingList: tc.answer})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}
