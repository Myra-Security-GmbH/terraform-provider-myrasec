package myrasec

import (
	"context"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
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

// apiKeyRoutes returns the routes of the recorded requests without the lookups of the user.
// How often the client asks for the user of the credentials is not compared.
func apiKeyRoutes(api *lifecycleAPI) []string {
	return slices.DeleteFunc(api.routes(), func(route string) bool { return route == apiKeyUser })
}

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

	t.Run("the answer to the create holds no ID", func(t *testing.T) {
		t.Parallel()
		_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyCreate: lifecycleData(map[string]any{"name": "terraform", "key": apiKeyPublic, "secret": apiKeySecret})})

		state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, nil, map[string]any{"name": "terraform"})
		lifecycleWantError(t, diags, "API returned an API key without a positive ID", "")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
	})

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
// from the state with a warning. Every API error keeps the state and fails the run, also
// "does not exist": the keys belong to the user of the credentials, who exists as long as
// the credentials work, so that answer says nothing about the key.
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

	t.Run("reads a key without dates", func(t *testing.T) {
		t.Parallel()
		key := apiKeyJSON(nil)
		delete(key, "created")
		delete(key, "modified")
		_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecycleData(key)})

		state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := apiKeyState(map[string]string{"created": "", "modified": ""}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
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
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find API key" || state != nil {
			t.Fatalf("missing API key was not dropped with a warning: state=%v diags=%v", state, diags)
		}
	})

	// The client asks for the user of the credentials and then for the keys of that user.
	for request, route := range map[string]string{"user": apiKeyUser, "list": apiKeyList} {
		for _, tc := range readErrorCases {
			t.Run(request+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecycleData(apiKeyJSON(nil)), route: lifecycleRefusal(tc.status, tc.message)})

				state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
				lifecycleWantError(t, diags, "Error loading API keys", wantErrorDetail(tc.status, tc.message))
				if want := stale(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
					t.Errorf("state after the API error = %v, want the unchanged %v", state, want.Attributes)
				}
			})
		}

		// The text of a lost connection depends on the moment it is lost and is not compared.
		t.Run(request+"/lost connection", func(t *testing.T) {
			t.Parallel()
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyList: lifecycleData(apiKeyJSON(nil)), route: lifecycleLostConnection})

			state, diags := resourceMyrasecApiKey().RefreshWithoutUpgrade(context.Background(), stale(), client)
			lifecycleWantError(t, diags, "Error loading API keys", "")
			if want := stale(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state after the lost connection = %v, want the unchanged %v", state, want.Attributes)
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

// TestApiKeyReplace pins a changed name. The API has no call that changes an API key, so
// the plan replaces the key: the old one is deleted and a new one is created, with a new
// key and a new secret.
func TestApiKeyReplace(t *testing.T) {
	t.Parallel()

	renamed := map[string]any{"name": "renamed"}

	t.Run("the schema needs no update", func(t *testing.T) {
		t.Parallel()
		if err := resourceMyrasecApiKey().InternalValidate(nil, true); err != nil {
			t.Errorf("schema of the resource: %v", err)
		}
	})

	t.Run("the plan replaces the key", func(t *testing.T) {
		t.Parallel()
		changed, replacing := lifecyclePlan(t, resourceMyrasecApiKey(), apiKeyState(nil), renamed)
		if !slices.Contains(changed, "name") || !slices.Equal(replacing, []string{"name"}) {
			t.Errorf("plan changes %v and replaces because of %v, want a new key because of the name", changed, replacing)
		}
	})

	// The replacement runs the way Terraform runs it by default: the plan names the attribute
	// that forces it, then the old key is destroyed and the new one is planned and created
	// without a prior state. The test fixes what each of the two steps sends and stores.
	t.Run("the replacement over the protocol destroys the key and creates another", func(t *testing.T) {
		t.Parallel()
		api, client := apiKeyClient(t, map[string]lifecycleAnswer{
			apiKeyDelete: lifecycleData(),
			apiKeyCreate: lifecycleData(map[string]any{
				"id": 8, "name": "renamed", "key": "new-" + apiKeyPublic, "secret": "new-" + apiKeySecret,
				"created": "2026-10-03T09:00:00+0200", "modified": "2026-10-03T09:00:00+0200",
			}),
		})
		p := newProtocolResource(t, "myrasec_api_key", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		state := p.object(map[string]any{
			"id": "7", "key_id": big.NewFloat(7), "name": "terraform", "key": apiKeyPublic, "secret": apiKeySecret,
			"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
		})
		config := p.object(map[string]any{"name": "renamed"})

		plan, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(state), ProposedNewState: p.encode(p.proposed(state, config)), Config: p.encode(config),
		})
		if err != nil || len(plan.Diagnostics) != 0 {
			t.Fatalf("plan: %v, diagnostics = %v", err, plan.Diagnostics)
		}
		name := tftypes.NewAttributePath().WithAttributeName("name")
		if !slices.ContainsFunc(plan.RequiresReplace, func(path *tftypes.AttributePath) bool { return path.Equal(name) }) {
			t.Fatalf("plan replaces because of %v, want the name in it", plan.RequiresReplace)
		}

		destroy, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(none), Config: p.encode(none),
		})
		if err != nil || len(destroy.Diagnostics) != 0 {
			t.Fatalf("destroy: %v, diagnostics = %v", err, destroy.Diagnostics)
		}
		if got, want := apiKeyRoutes(api), []string{apiKeyDelete}; !slices.Equal(got, want) {
			t.Fatalf("requests of the destroy = %v, want %v after the lookups of the user", got, want)
		}

		created := p.apply(none, p.plan(none, config), config)
		if got, want := apiKeyRoutes(api), []string{apiKeyDelete, apiKeyCreate}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v next to the lookups of the user", got, want)
		}
		if got, want := lifecycleText(t, api.last(apiKeyCreate).body), lifecycleText(t, renamed); got != want {
			t.Errorf("create body = %s, want %s", got, want)
		}
		want := p.object(map[string]any{
			"id": "8", "key_id": big.NewFloat(8), "name": "renamed", "key": "new-" + apiKeyPublic, "secret": "new-" + apiKeySecret,
			"created": "2026-10-03T09:00:00+02:00", "modified": "2026-10-03T09:00:00+02:00",
		})
		if names := p.changed(want, created); len(names) != 0 {
			t.Errorf("state differs in %v: %v", names, created)
		}
	})
}

// TestApiKeyDelete pins the destroy. The provider asks for the user of the credentials
// first, then the delete goes to the route of the user and the ID of the key. The API takes
// the key from the route, so the destroy needs no other value of the state. The body must
// not carry the key or its secret.
//
// The API answers the delete of a key it does not find with a 403, with the "does not
// exist" message or without a body. It answers a delete it does not allow with a 403 as
// well. The key counts as deleted only when the list of the keys of the user answers and
// does not hold it.
func TestApiKeyDelete(t *testing.T) {
	t.Parallel()

	other := apiKeyJSON(map[string]any{"id": 6, "name": "other", "key": "other-placeholder-key"})

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
	}{
		{name: "deletes the key by its ID"},
		{name: "takes the ID of the resource for a state without key_id", without: "key_id"},
		{name: "does not need the dates of the state", state: map[string]string{"created": "yesterday", "modified": "yesterday"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyDelete: lifecycleData()})

			prior := apiKeyState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := apiKeyRoutes(api), []string{apiKeyDelete}; !slices.Equal(got, want) || api.routes()[0] != apiKeyUser {
				t.Fatalf("requests = %v, want the lookup of the user first and then %v", api.routes(), want)
			}
			body := api.last(apiKeyDelete).body
			for _, secret := range []string{"key", "secret"} {
				if _, sent := body[secret]; sent {
					t.Errorf("delete body = %v, want it without the %s", body, secret)
				}
			}
		})
	}

	// The two forms of the 403 the API answers the delete with.
	forbidden := []apiErrorCase{
		{name: "does not exist", status: http.StatusForbidden, message: "The entity does not exist."},
		{name: "forbidden without body", status: http.StatusForbidden},
	}

	for _, tc := range forbidden {
		t.Run("the key is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyDelete: lifecycleRefusal(tc.status, tc.message), apiKeyList: lifecycleData(other)})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing API key failed: state=%v diags=%v", state, diags)
			}
			if got, want := apiKeyRoutes(api), []string{apiKeyDelete, apiKeyList}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v next to the lookups of the user", got, want)
			}
		})

		t.Run("the key is still listed/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{
				apiKeyDelete: lifecycleRefusal(tc.status, tc.message),
				apiKeyList:   lifecycleData(other, apiKeyJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting API key", wantErrorDetail(tc.status, tc.message))
			if strings.Contains(diags[0].Detail, "also failed") {
				t.Errorf("detail = %q, want it without a word about the list", diags[0].Detail)
			}
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the API key 7", state)
			}
		})

		t.Run("the list of the keys fails/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{
				apiKeyDelete: lifecycleRefusal(tc.status, tc.message),
				apiKeyList:   lifecycleRefusal(http.StatusInternalServerError, "list failed"),
			})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting API key", wantErrorDetail(tc.status, tc.message))
			if detail := diags[0].Detail; !strings.Contains(detail, "Checking whether the API key still exists also failed") || !strings.Contains(detail, "list failed") {
				t.Errorf("detail = %q, want the error of the list in it as well", detail)
			}
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the API key 7", state)
			}
		})
	}

	// An answer to the lookup of the user says nothing about the key, whatever it is. No
	// answer is registered for the delete: the stand-in fails the test for a request to it.
	for _, tc := range readErrorCases {
		t.Run("the user is not readable/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyUser: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(nil), nil)
			lifecycleWantError(t, diags, "Error loading the user of the API key", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v, want the API key 7", state)
			}
		})
	}

	// Every other error of the delete is reported. No answer is registered for the list:
	// the stand-in fails the test for a request to it. The text of a lost connection depends
	// on the moment it is lost and is not compared.
	for _, tc := range []struct {
		name   string
		answer lifecycleAnswer
		detail string
	}{
		{name: "refused", answer: lifecycleRefusal(http.StatusBadRequest, "delete refused"), detail: "delete refused"},
		{name: "server error", answer: lifecycleRefusal(http.StatusInternalServerError, "server error"), detail: "server error"},
		{name: "lost connection", answer: lifecycleLostConnection},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := apiKeyClient(t, map[string]lifecycleAnswer{apiKeyDelete: tc.answer})

			state, diags := lifecycleApply(t, resourceMyrasecApiKey(), client, apiKeyState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting API key", tc.detail)
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a failed delete, want the API key 7", state)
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
		{name: "the list is answered with does not exist", answers: map[string]lifecycleAnswer{apiKeyList: lifecycleGone}, want: "The entity does not exist."},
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
