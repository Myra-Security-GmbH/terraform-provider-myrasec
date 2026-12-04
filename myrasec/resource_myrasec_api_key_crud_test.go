package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	// The API keys belong to the user of the credentials, so every route carries the ID of
	// that user. The client reads it first.
	apiKeyUser   = "GET /user/me"
	apiKeyList   = "GET /user/12/api-keys"
	apiKeyCreate = "POST /user/12/api-keys"
	apiKeyDelete = "DELETE /user/12/api-keys/7"

	apiKeyPublic = "placeholder-key"
	apiKeySecret = "placeholder-secret"
)

// apiKeyClient starts the stand-in with the passed answers and returns it with a client that
// talks to it. The stand-in knows the user 12 unless the answers say otherwise.
func apiKeyClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	if answers == nil {
		answers = map[string]lifecycleAnswer{}
	}
	if _, ok := answers[apiKeyUser]; !ok {
		answers[apiKeyUser] = lifecycleData(map[string]any{"id": 12, "login": "user@example.com"})
	}
	return lifecycleClient(t, answers)
}

// apiKeyJSON is the API key 7 the way the API lists it: without the secret. The API writes
// the offset of a date without the colon.
func apiKeyJSON(overrides map[string]any) map[string]any {
	key := map[string]any{
		"id": 7, "name": "terraform", "key": apiKeyPublic,
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(key, overrides)
	return key
}

// apiKeyState is the state of the API key 7 after its create: the dates in RFC3339 and the
// secret the API returned with the create.
func apiKeyState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "key_id": "7", "name": "terraform", "key": apiKeyPublic, "secret": apiKeySecret,
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// TestApiKeyCreate pins the create: the name is sent to the route of the user and the state
// takes the key and the secret from the answer. The API returns the secret only there.
func TestApiKeyCreate(t *testing.T) {
	t.Parallel()

	t.Run("sends the name and stores the key with its secret", func(t *testing.T) {
		t.Parallel()
		api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyCreate: lifecycleData(apiKeyJSON(map[string]any{"secret": apiKeySecret}))})

		state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, nil, map[string]any{"name": "terraform"})
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := api.routes(), []string{apiKeyUser, apiKeyCreate}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v", got, want)
		}
		if got, want := lifecycleText(t, api.last(apiKeyCreate).body), lifecycleText(t, map[string]any{"name": "terraform"}); got != want {
			t.Errorf("create body = %s, want %s", got, want)
		}
		if want := apiKeyState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value should not be blank."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyCreate: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, nil, map[string]any{"name": "terraform"})
			lifecycleWantError(t, diags, "Error creating API key", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := api.routes(), []string{apiKeyUser, apiKeyCreate}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	t.Run("the user is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyUser: lifecycleRefusal(http.StatusUnauthorized, "invalid credentials")})

		state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, nil, map[string]any{"name": "terraform"})
		lifecycleWantError(t, diags, "Error creating API key", "invalid credentials")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got, want := api.routes(), []string{apiKeyUser}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})
}

// TestApiKeyRead pins the refresh. The key is looked up in the list of the keys of the user.
// The list holds no secret, so the stored one stays. A key that is not listed is dropped
// from the state, an API error keeps the state and fails the run.
func TestApiKeyRead(t *testing.T) {
	t.Parallel()

	// stale differs from the API key of the API in every attribute but the ID and the secret.
	stale := func() *terraform.InstanceState {
		return apiKeyState(map[string]string{
			"key_id": "1", "name": "old", "key": "old-placeholder-key",
			"created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
		})
	}
	other := apiKeyJSON(map[string]any{"id": 6, "name": "other", "key": "other-placeholder-key"})

	t.Run("refreshes every attribute and keeps the secret", func(t *testing.T) {
		t.Parallel()
		api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecycleData(other, apiKeyJSON(nil))})

		state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := apiKeyState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
		if got, want := api.routes(), []string{apiKeyUser, apiKeyList}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
		if query := api.last(apiKeyList).query; query.Get("page") != "1" || query.Get("pageSize") != strconv.Itoa(listPageSize) {
			t.Errorf("list request = %v, want the first page of %d keys", query, listPageSize)
		}
	})

	t.Run("finds the key on the second page of the list", func(t *testing.T) {
		t.Parallel()
		rows := make([]map[string]any, listPageSize, listPageSize+1)
		for i := range rows {
			rows[i] = apiKeyJSON(map[string]any{"id": 100 + i, "name": "other"})
		}
		api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecyclePages(append(rows, apiKeyJSON(nil)))})

		state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 || state == nil || state.Attributes["name"] != "terraform" {
			t.Fatalf("state = %v, diagnostics = %v, want the API key 7", state, diags)
		}
		if query := api.last(apiKeyList).query; query.Get("page") != "2" {
			t.Errorf("last list request = %v, want the second page", query)
		}
	})

	t.Run("drops a key that is not listed", func(t *testing.T) {
		t.Parallel()
		_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecycleData(other)})

		state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if diags.HasError() || state != nil {
			t.Fatalf("missing API key was not dropped: state=%v diags=%v", state, diags)
		}
	})

	for _, tc := range readErrorCases {
		// The answers that stand for a missing object are not asserted: the read reports an
		// error for them today.
		if tc.removed {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecycleRefusal(tc.status, tc.message)})

			state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
			lifecycleWantError(t, diags, "Error loading API keys", wantErrorDetail(tc.status, tc.message))
			if want := stale(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state after the API error = %v, want the unchanged %v", state, want.Attributes)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := apiKeyClient(t, nil)

		_, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), apiKeyState(map[string]string{"id": "seven"}), client)
		lifecycleWantError(t, diags, "Error parsing API key ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestApiKeyDelete pins the destroy: the delete goes to the route of the user and the ID of
// the key. The API takes the key from the route, so the body is not asserted.
func TestApiKeyDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// missing is an attribute the state does not hold
		missing string
	}{
		{name: "deletes the key by its ID"},
		{name: "takes the ID of the resource for a state without key_id", missing: "key_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyDelete: lifecycleData()})

			prior := apiKeyState(nil)
			delete(prior.Attributes, tc.missing)
			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{apiKeyUser, apiKeyDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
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
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyDelete: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting API key", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the API key 7", state)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := apiKeyClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing API key ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestApiKeyImport pins the import of a key that the list of the keys of the user holds
// under the ID of the import. The API returns the secret only with the create, so an
// imported key has none.
func TestApiKeyImport(t *testing.T) {
	t.Parallel()

	other := apiKeyJSON(map[string]any{"id": 6, "name": "other", "key": "other-placeholder-key"})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := apiKeyClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecApiKey(), client, id)
		return api, states, err
	}

	t.Run("takes the listed key with the ID", func(t *testing.T) {
		t.Parallel()
		api, states, err := run(t, "terraform:7", map[string]lifecycleAnswer{apiKeyList: lifecycleData(other, apiKeyJSON(nil))})
		if err != nil {
			t.Fatal(err)
		}
		if got := api.routes(); !slices.Contains(got, apiKeyList) {
			t.Errorf("requests = %v, want the list of the keys", got)
		}
		want := apiKeyState(nil)
		delete(want.Attributes, "secret")
		if len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	for _, id := range []string{"", "7", "terraform", ":7", "terraform:", "terraform:seven", "terraform:7:8"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing API key ID") {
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
		{name: "no key with the ID", answers: map[string]lifecycleAnswer{apiKeyList: lifecycleData(other)}, want: "unable to find API key with ID = [7]"},
		{name: "the list is refused", answers: map[string]lifecycleAnswer{apiKeyList: lifecycleRefusal(http.StatusForbidden, "list denied")}, want: "list denied"},
		{name: "the user is not readable", answers: map[string]lifecycleAnswer{apiKeyUser: lifecycleRefusal(http.StatusUnauthorized, "invalid credentials")}, want: "invalid credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "terraform:7", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// TestApiKeySecrets pins that the key and its secret are hidden in the output and that the
// configuration cannot set them: the API generates both.
func TestApiKeySecrets(t *testing.T) {
	t.Parallel()

	for _, attribute := range []string{"key", "secret"} {
		t.Run(attribute, func(t *testing.T) {
			t.Parallel()
			if s := resourceMyrasecApiKey().Schema[attribute]; !s.Sensitive || !s.Computed {
				t.Errorf("%s: sensitive = %t, computed = %t, want both", attribute, s.Sensitive, s.Computed)
			}
			diags := Provider().ValidateResource("myrasec_api_key", terraform.NewResourceConfigRaw(map[string]any{"name": "terraform", attribute: "placeholder"}))
			if !diags.HasError() {
				t.Errorf("a configuration that sets %s was accepted", attribute)
			}
		})
	}
}
