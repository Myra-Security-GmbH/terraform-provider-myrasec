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
	sslProviderCredentialsCreate = "POST /ssl/providers"
	sslProviderCredentialsSingle = "GET /ssl/providers/3"
	sslProviderCredentialsUpdate = "PUT /ssl/providers/3"
	sslProviderCredentialsDelete = "DELETE /ssl/providers/3"

	sslProviderCredentialsEndpoint = "https://acme.example.com/v2/OV"
	sslProviderCredentialsCert     = "placeholder-certificate"
	sslProviderCredentialsKey      = "placeholder-private-key"
	sslProviderCredentialsHmac     = "placeholder-hmac"
)

// sslProviderCredentialsJSON are the credentials 3 the way the API returns them: without the
// HMAC key and the private key. The API writes the offset of a date without the colon.
func sslProviderCredentialsJSON(overrides map[string]any) map[string]any {
	credentials := map[string]any{
		"id": 3, "name": "Sectigo OV", "provider": "SECTIGO", "cert": sslProviderCredentialsCert,
		"email": "pki@example.com", "endpoint": sslProviderCredentialsEndpoint, "eabKid": "placeholder-kid", "comment": "OV account",
		"created": "2026-07-01T09:00:00+0200", "modified": "2026-07-15T16:45:00+0200",
	}
	maps.Copy(credentials, overrides)
	return credentials
}

// sslProviderCredentialsState is the state of the credentials 3 after their create: what a
// read of sslProviderCredentialsJSON writes and the configured HMAC key.
func sslProviderCredentialsState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "3", "credentials_id": "3", "name": "Sectigo OV", "certificate_provider": "SECTIGO", "cert": sslProviderCredentialsCert,
		"email": "pki@example.com", "endpoint": sslProviderCredentialsEndpoint, "eab_kid": "placeholder-kid", "eab_hmac": sslProviderCredentialsHmac,
		"comment": "OV account", "created": "2026-07-01T09:00:00+02:00", "modified": "2026-07-15T16:45:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// sslProviderCredentialsConfig is the configuration that matches sslProviderCredentialsJSON.
// It leaves the key pair to the server.
func sslProviderCredentialsConfig(overrides map[string]any) map[string]any {
	config := map[string]any{
		"name": "Sectigo OV", "certificate_provider": "SECTIGO", "email": "pki@example.com", "endpoint": sslProviderCredentialsEndpoint,
		"eab_kid": "placeholder-kid", "eab_hmac": sslProviderCredentialsHmac, "comment": "OV account",
	}
	maps.Copy(config, overrides)
	return config
}

// TestSSLProviderCredentialsCreate pins the create: the configuration is sent with the names
// of the API and the state takes over the answer. The API never returns the HMAC key and the
// private key, the state keeps the configured ones.
func TestSSLProviderCredentialsCreate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
		// body is the body of the create
		body map[string]any
		// answer is what the API returns and state what the state holds for it
		answer map[string]any
		state  map[string]string
	}{
		{
			name:   "key pair of the server",
			config: sslProviderCredentialsConfig(nil),
			body: map[string]any{
				"name": "Sectigo OV", "provider": "SECTIGO", "email": "pki@example.com", "endpoint": sslProviderCredentialsEndpoint,
				"eabKid": "placeholder-kid", "eabHmac": sslProviderCredentialsHmac, "comment": "OV account",
			},
			answer: sslProviderCredentialsJSON(nil),
			state:  sslProviderCredentialsState(nil).Attributes,
		},
		{
			name:   "own key pair",
			config: sslProviderCredentialsConfig(map[string]any{"cert": "own-" + sslProviderCredentialsCert, "private_key": sslProviderCredentialsKey}),
			body: map[string]any{
				"name": "Sectigo OV", "provider": "SECTIGO", "email": "pki@example.com", "endpoint": sslProviderCredentialsEndpoint,
				"eabKid": "placeholder-kid", "eabHmac": sslProviderCredentialsHmac, "comment": "OV account",
				"cert": "own-" + sslProviderCredentialsCert, "privateKey": sslProviderCredentialsKey,
			},
			answer: sslProviderCredentialsJSON(map[string]any{"cert": "own-" + sslProviderCredentialsCert}),
			state:  sslProviderCredentialsState(map[string]string{"cert": "own-" + sslProviderCredentialsCert, "private_key": sslProviderCredentialsKey}).Attributes,
		},
		{
			// The API answers the endpoint of the platform for credentials without one.
			name:   "D-Trust with the required attributes only",
			config: map[string]any{"name": "D-Trust", "certificate_provider": "DTRUST", "eab_kid": "placeholder-kid", "eab_hmac": sslProviderCredentialsHmac},
			body:   map[string]any{"name": "D-Trust", "provider": "DTRUST", "eabKid": "placeholder-kid", "eabHmac": sslProviderCredentialsHmac},
			answer: map[string]any{
				"id": 3, "name": "D-Trust", "provider": "DTRUST", "cert": sslProviderCredentialsCert, "endpoint": "https://acme.example.net/directory",
				"eabKid": "placeholder-kid", "created": "2026-07-01T09:00:00+0200", "modified": "2026-07-15T16:45:00+0200",
			},
			state: sslProviderCredentialsState(map[string]string{
				"name": "D-Trust", "certificate_provider": "DTRUST", "endpoint": "https://acme.example.net/directory", "email": "", "comment": "",
			}).Attributes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsCreate: lifecycleData(tc.answer)})

			state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, nil, tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{sslProviderCredentialsCreate}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := lifecycleText(t, api.last(sslProviderCredentialsCreate).body), lifecycleText(t, tc.body); got != want {
				t.Errorf("create body = %s, want %s", got, want)
			}
			if state == nil || !maps.Equal(state.Attributes, tc.state) {
				t.Errorf("state = %v, want %v", state, tc.state)
			}

			// The same configuration plans no change for the created credentials.
			if changed, _ := lifecyclePlan(t, resourceMyrasecSSLProviderCredentials(), state, tc.config); len(changed) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", changed)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "The EAB credentials are not valid."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsCreate: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, nil, sslProviderCredentialsConfig(nil))
			lifecycleWantError(t, diags, "Error creating SSL provider credentials", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
		})
	}
}

// TestSSLProviderCredentialsRead pins the refresh: every attribute the API returns is taken
// over and the two secrets it never returns stay. Credentials that no longer exist are
// dropped from the state, every other error keeps the state and fails the run.
func TestSSLProviderCredentialsRead(t *testing.T) {
	t.Parallel()

	// stale differs from the credentials of the API in every attribute but the ID.
	stale := func() *terraform.InstanceState {
		return sslProviderCredentialsState(map[string]string{
			"credentials_id": "1", "name": "old", "certificate_provider": "DTRUST", "cert": "old-" + sslProviderCredentialsCert,
			"email": "old@example.com", "endpoint": "https://old.example.com/directory", "eab_kid": "old-placeholder-kid", "comment": "old",
			"private_key": sslProviderCredentialsKey, "created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
		})
	}

	t.Run("refreshes every attribute and keeps the secrets", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsSingle: lifecycleData(sslProviderCredentialsJSON(nil))})

		state, diags := resourceMyrasecSSLProviderCredentials().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := sslProviderCredentialsState(map[string]string{"private_key": sslProviderCredentialsKey}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
		if got, want := api.routes(), []string{sslProviderCredentialsSingle}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	for _, tc := range readErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsSingle: lifecycleRefusal(tc.status, tc.message)})

			state, diags := resourceMyrasecSSLProviderCredentials().RefreshWithoutUpgrade(context.Background(), stale(), client)
			if tc.removed {
				if diags.HasError() || state != nil {
					t.Fatalf("missing credentials were not dropped: state=%v diags=%v", state, diags)
				}
				return
			}
			lifecycleWantError(t, diags, "Error loading SSL provider credentials", wantErrorDetail(tc.status, tc.message))
			if want := stale(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state after the API error = %v, want the unchanged %v", state, want.Attributes)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := resourceMyrasecSSLProviderCredentials().RefreshWithoutUpgrade(context.Background(), sslProviderCredentialsState(map[string]string{"id": "three"}), client)
		lifecycleWantError(t, diags, "Error parsing SSL provider credentials ID", "three")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestSSLProviderCredentialsUpdate pins the update. The credentials are sent to the route of
// their ID with the dates of the state. The HMAC key is only sent when it changed, an
// update without it keeps the stored one. The private key cannot be replaced: it is never
// sent and a changed one is reported.
func TestSSLProviderCredentialsUpdate(t *testing.T) {
	t.Parallel()

	// sent is the body of an update of the stored credentials with the passed changes.
	sent := func(changes map[string]any) map[string]any {
		return sslProviderCredentialsJSON(changes)
	}
	renamed := map[string]any{
		"name": "Sectigo EV", "email": "tls@example.com", "endpoint": "https://acme.example.com/v2/EV", "eabKid": "new-placeholder-kid", "comment": "EV account",
	}
	renamedConfig := map[string]any{
		"name": "Sectigo EV", "email": "tls@example.com", "endpoint": "https://acme.example.com/v2/EV", "eab_kid": "new-placeholder-kid", "comment": "EV account",
	}
	renamedState := map[string]string{
		"name": "Sectigo EV", "email": "tls@example.com", "endpoint": "https://acme.example.com/v2/EV", "eab_kid": "new-placeholder-kid", "comment": "EV account",
		"modified": "2026-07-16T08:00:00+02:00",
	}

	for _, tc := range []struct {
		name string
		// prior overwrites attributes of the stored credentials, an empty value removes one
		prior  map[string]string
		config map[string]any
		body   map[string]any
		// state are the attributes the update changes
		state map[string]string
		// unasserted is an attribute of the state the case does not compare
		unasserted string
		// warning is the summary of the warning the update reports
		warning string
	}{
		{
			name:   "sends the changed attributes without the secrets",
			config: sslProviderCredentialsConfig(renamedConfig),
			body:   sent(renamed),
			state:  renamedState,
		},
		{
			name:   "sends a changed HMAC key",
			config: sslProviderCredentialsConfig(map[string]any{"eab_hmac": "new-" + sslProviderCredentialsHmac}),
			body:   sent(map[string]any{"eabHmac": "new-" + sslProviderCredentialsHmac}),
			state:  map[string]string{"eab_hmac": "new-" + sslProviderCredentialsHmac, "modified": "2026-07-16T08:00:00+02:00"},
		},
		{
			// The API returns no HMAC key, so imported credentials have none in the state.
			name:   "sends the configured HMAC key for imported credentials",
			prior:  map[string]string{"eab_hmac": ""},
			config: sslProviderCredentialsConfig(nil),
			body:   sent(map[string]any{"eabHmac": sslProviderCredentialsHmac}),
			state:  map[string]string{"modified": "2026-07-16T08:00:00+02:00"},
		},
		{
			// The server keeps its private key, so the private key of the state is left open.
			name:       "reports a changed private key and does not send it",
			prior:      map[string]string{"private_key": sslProviderCredentialsKey},
			config:     sslProviderCredentialsConfig(map[string]any{"cert": sslProviderCredentialsCert, "private_key": "new-" + sslProviderCredentialsKey, "comment": "new key"}),
			body:       sent(map[string]any{"comment": "new key"}),
			state:      map[string]string{"comment": "new key", "modified": "2026-07-16T08:00:00+02:00"},
			unasserted: "private_key",
			warning:    "Changed private_key is not applied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The stand-in takes over the body like the API does. It returns neither secret.
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				sslProviderCredentialsUpdate: func(w http.ResponseWriter, r lifecycleRequest) {
					answer := maps.Clone(r.body)
					delete(answer, "eabHmac")
					delete(answer, "privateKey")
					answer["modified"] = "2026-07-16T08:00:00+0200"
					lifecycleData(answer)(w, r)
				},
			})

			prior := sslProviderCredentialsState(tc.prior)
			maps.DeleteFunc(prior.Attributes, func(_, value string) bool { return value == "" })
			state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, prior, tc.config)
			if tc.warning == "" && len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if tc.warning != "" && (len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != tc.warning) {
				t.Fatalf("diagnostics = %v, want the warning %q", diags, tc.warning)
			}
			if got, want := api.routes(), []string{sslProviderCredentialsUpdate}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := lifecycleText(t, api.last(sslProviderCredentialsUpdate).body), lifecycleText(t, tc.body); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			if state == nil {
				t.Fatal("no state after the update")
			}
			want := sslProviderCredentialsState(tc.state)
			delete(want.Attributes, tc.unasserted)
			delete(state.Attributes, tc.unasserted)
			if !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state = %v, want %v", state, want.Attributes)
			}
		})
	}

	for _, tc := range updateErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsUpdate: lifecycleRefusal(tc.status, tc.message)})

			_, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, sslProviderCredentialsState(nil), sslProviderCredentialsConfig(renamedConfig))
			lifecycleWantError(t, diags, "Error updating SSL provider credentials", wantErrorDetail(tc.status, tc.message))
		})
	}

	// A state the update cannot read ends before a request is sent.
	for _, tc := range []struct {
		name    string
		state   map[string]string
		summary string
	}{
		{name: "ID is not a number", state: map[string]string{"id": "three"}, summary: "Error parsing SSL provider credentials ID"},
		{name: "created is not a date", state: map[string]string{"created": "yesterday"}, summary: "Error building SSL provider credentials"},
		{name: "modified is not a date", state: map[string]string{"modified": "yesterday"}, summary: "Error building SSL provider credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, nil)

			_, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, sslProviderCredentialsState(tc.state), sslProviderCredentialsConfig(renamedConfig))
			lifecycleWantError(t, diags, tc.summary, "")
			if got := api.routes(); len(got) != 0 {
				t.Errorf("requests = %v, want none", got)
			}
		})
	}
}

// TestSSLProviderCredentialsDelete pins the destroy: the delete goes to the route of the ID.
// Credentials that are gone already are deleted, every other error fails the destroy.
func TestSSLProviderCredentialsDelete(t *testing.T) {
	t.Parallel()

	t.Run("deletes the credentials by their ID", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{
			sslProviderCredentialsDelete: func(w http.ResponseWriter, _ lifecycleRequest) { w.WriteHeader(http.StatusNoContent) },
		})

		state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, sslProviderCredentialsState(nil), nil)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if state != nil {
			t.Errorf("state = %v after the destroy, want none", state)
		}
		if got, want := api.routes(), []string{sslProviderCredentialsDelete}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	for _, tc := range readErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsDelete: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, sslProviderCredentialsState(nil), nil)
			if tc.removed {
				if len(diags) != 0 || state != nil {
					t.Fatalf("the destroy of missing credentials failed: state=%v diags=%v", state, diags)
				}
				return
			}
			lifecycleWantError(t, diags, "Error deleting SSL provider credentials", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "3" {
				t.Errorf("state = %v after a refused delete, want the credentials 3", state)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, sslProviderCredentialsState(map[string]string{"id": "three"}), nil)
		lifecycleWantError(t, diags, "Error parsing SSL provider credentials ID", "three")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestSSLProviderCredentialsImport pins the import by ID. The API returns neither secret, so
// the imported state has none.
func TestSSLProviderCredentialsImport(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecSSLProviderCredentials(), client, id)
		return api, states, err
	}

	t.Run("ID", func(t *testing.T) {
		t.Parallel()
		api, states, err := run(t, "3", map[string]lifecycleAnswer{sslProviderCredentialsSingle: lifecycleData(sslProviderCredentialsJSON(nil))})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := api.routes(), []string{sslProviderCredentialsSingle}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
		want := sslProviderCredentialsState(nil)
		delete(want.Attributes, "eab_hmac")
		if len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	for _, id := range []string{"", "three", "3.5", " 3", "Sectigo OV:3", "3:"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing SSL provider credentials ID") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range readErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "3", map[string]lifecycleAnswer{sslProviderCredentialsSingle: lifecycleRefusal(tc.status, tc.message)})
			if err == nil || len(states) != 0 {
				t.Fatalf("imported = %v, error = %v, want an error and nothing imported", states, err)
			}
			if tc.removed && !strings.Contains(err.Error(), "unable to find SSL provider credentials with ID = [3]") {
				t.Errorf("error = %v, want the credentials reported as missing", err)
			}
		})
	}
}

// TestSSLProviderCredentialsPlan pins what the plan takes for a change. The API may return
// the certificate with other surrounding whitespace. An endpoint that is left out keeps the
// stored one. Another provider replaces the credentials.
func TestSSLProviderCredentialsPlan(t *testing.T) {
	t.Parallel()

	dtrust := map[string]string{"certificate_provider": "DTRUST", "email": "", "endpoint": "https://acme.example.net/directory"}
	dtrustConfig := func(overrides map[string]any) map[string]any {
		config := map[string]any{"name": "Sectigo OV", "certificate_provider": "DTRUST", "eab_kid": "placeholder-kid", "eab_hmac": sslProviderCredentialsHmac, "comment": "OV account"}
		maps.Copy(config, overrides)
		return config
	}

	for _, tc := range []struct {
		name string
		// prior overwrites attributes of the stored credentials
		prior  map[string]string
		config map[string]any
		// changed are the attributes the plan changes
		changed []string
		// replaced is the attribute that forces new credentials
		replaced string
	}{
		{name: "same configuration", config: sslProviderCredentialsConfig(nil)},
		{name: "other name", config: sslProviderCredentialsConfig(map[string]any{"name": "Sectigo EV"}), changed: []string{"name"}},
		{name: "other HMAC key", config: sslProviderCredentialsConfig(map[string]any{"eab_hmac": "new-" + sslProviderCredentialsHmac}), changed: []string{"eab_hmac"}},
		{
			name:   "certificate with other surrounding whitespace",
			prior:  map[string]string{"cert": sslProviderCredentialsCert + "\n", "private_key": sslProviderCredentialsKey},
			config: sslProviderCredentialsConfig(map[string]any{"cert": "\n" + sslProviderCredentialsCert, "private_key": sslProviderCredentialsKey}),
		},
		{
			name:    "other certificate",
			prior:   map[string]string{"private_key": sslProviderCredentialsKey},
			config:  sslProviderCredentialsConfig(map[string]any{"cert": "other-" + sslProviderCredentialsCert, "private_key": sslProviderCredentialsKey}),
			changed: []string{"cert"},
		},
		{name: "endpoint left out", prior: dtrust, config: dtrustConfig(nil)},
		{name: "other endpoint", prior: dtrust, config: dtrustConfig(map[string]any{"endpoint": "https://acme.example.org/directory"}), changed: []string{"endpoint"}},
		{name: "other provider", config: dtrustConfig(nil), replaced: "certificate_provider"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changed, replacing := lifecyclePlan(t, resourceMyrasecSSLProviderCredentials(), sslProviderCredentialsState(tc.prior), tc.config)
			if tc.replaced != "" {
				if !slices.Contains(replacing, tc.replaced) {
					t.Errorf("plan replaces because of %v, want new credentials because of %s", replacing, tc.replaced)
				}
				return
			}
			if len(replacing) != 0 || !slices.Equal(changed, tc.changed) {
				t.Errorf("plan changes %v and replaces because of %v, want the changes %v", changed, replacing, tc.changed)
			}
		})
	}

	for _, attribute := range []string{"name", "eab_kid", "eab_hmac"} {
		t.Run("blank "+attribute, func(t *testing.T) {
			t.Parallel()
			diags := Provider().ValidateResource("myrasec_ssl_provider_credentials", terraform.NewResourceConfigRaw(sslProviderCredentialsConfig(map[string]any{attribute: " "})))
			if !diags.HasError() {
				t.Errorf("a configuration with a blank %s was accepted", attribute)
			}
		})
	}
}
