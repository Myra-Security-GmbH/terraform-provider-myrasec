package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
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

// sslProviderCredentialsSet returns the attributes that have a value. The SDK writes an
// attribute without a value as an empty one or leaves it out, both mean the same.
func sslProviderCredentialsSet(attributes map[string]string) map[string]string {
	set := maps.Clone(attributes)
	maps.DeleteFunc(set, func(_, value string) bool { return value == "" })
	return set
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

	t.Run("the answer to the create holds no ID", func(t *testing.T) {
		t.Parallel()
		answer := sslProviderCredentialsJSON(nil)
		delete(answer, "id")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsCreate: lifecycleData(answer)})

		state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, nil, sslProviderCredentialsConfig(nil))
		lifecycleWantError(t, diags, "API returned SSL provider credentials without a positive ID", "")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
	})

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
// sent and a change of it is reported. A key that replaces the stored one stays out of the
// state, so the plan keeps showing it. A key the state does not hold yet and the removal of
// a key are taken over. The API never returns the two secrets, so a refused update leaves
// the stored ones in the state.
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
		// state are the attributes the update changes, an empty value is a removed one
		state map[string]string
		// warning is the summary of the warning the update reports. keeps says whether
		// its detail tells that the state keeps the stored private key.
		warning string
		keeps   bool
		// replanned are the attributes a plan after the update still changes
		replanned []string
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
			// The server keeps its private key, so the state keeps the stored one too and
			// the plan shows the other key until the configuration is set back.
			name:      "reports a changed private key, does not send it and keeps the stored one",
			prior:     map[string]string{"private_key": sslProviderCredentialsKey},
			config:    sslProviderCredentialsConfig(map[string]any{"cert": sslProviderCredentialsCert, "private_key": "new-" + sslProviderCredentialsKey, "comment": "new key"}),
			body:      sent(map[string]any{"comment": "new key"}),
			state:     map[string]string{"comment": "new key", "private_key": sslProviderCredentialsKey, "modified": "2026-07-16T08:00:00+02:00"},
			warning:   "Changed private_key is not applied",
			keeps:     true,
			replanned: []string{"private_key"},
		},
		{
			// The state of imported credentials has no private key. The one of the
			// configuration is not sent either, but there is no stored key to keep.
			name:    "stores the private key of the configuration when the state has none",
			config:  sslProviderCredentialsConfig(map[string]any{"cert": sslProviderCredentialsCert, "private_key": sslProviderCredentialsKey}),
			body:    sent(nil),
			state:   map[string]string{"private_key": sslProviderCredentialsKey, "modified": "2026-07-16T08:00:00+02:00"},
			warning: "Changed private_key is not applied",
		},
		{
			name:    "drops a private key that was removed from the configuration",
			prior:   map[string]string{"private_key": sslProviderCredentialsKey},
			config:  sslProviderCredentialsConfig(nil),
			body:    sent(nil),
			state:   map[string]string{"private_key": "", "modified": "2026-07-16T08:00:00+02:00"},
			warning: "Changed private_key is not applied",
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
			if tc.warning != "" && strings.Contains(diags[0].Detail, "The state keeps the stored key") != tc.keeps {
				t.Errorf("warning %q, want it to tell that the state keeps the stored key: %t", diags[0].Detail, tc.keeps)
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
			if want := sslProviderCredentialsState(tc.state); !maps.Equal(sslProviderCredentialsSet(state.Attributes), sslProviderCredentialsSet(want.Attributes)) {
				t.Fatalf("state = %v, want %v", state, want.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecSSLProviderCredentials(), state, tc.config); !slices.Equal(replanned, tc.replanned) {
				t.Errorf("plan after the update changes %v, want %v", replanned, tc.replanned)
			}
		})
	}

	// The state takes its ID from the answer to the update. An answer without one must not
	// turn the ID of the state into 0: the next refresh would drop the credentials.
	t.Run("the answer to the update holds no ID", func(t *testing.T) {
		t.Parallel()
		answer := sslProviderCredentialsJSON(renamed)
		delete(answer, "id")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsUpdate: lifecycleData(answer)})

		state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, sslProviderCredentialsState(nil), sslProviderCredentialsConfig(renamedConfig))
		lifecycleWantError(t, diags, "API returned SSL provider credentials without a positive ID", "")
		if state == nil || state.ID != "3" {
			t.Errorf("state = %v, want the credentials 3", state)
		}
	})

	// The private key is never sent, also not when the answer to the update holds no ID.
	// The state keeps the stored key on that error path too and the change is planned again.
	t.Run("the answer to the update holds no ID and the private key changed", func(t *testing.T) {
		t.Parallel()
		answer := sslProviderCredentialsJSON(map[string]any{"comment": "new key"})
		delete(answer, "id")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsUpdate: lifecycleData(answer)})

		prior := sslProviderCredentialsState(map[string]string{"private_key": sslProviderCredentialsKey})
		config := sslProviderCredentialsConfig(map[string]any{"cert": sslProviderCredentialsCert, "private_key": "new-" + sslProviderCredentialsKey, "comment": "new key"})
		state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, prior, config)

		if len(diags) != 2 || diags[0].Severity != diag.Warning || diags[0].Summary != "Changed private_key is not applied" ||
			diags[1].Severity != diag.Error || diags[1].Summary != "API returned SSL provider credentials without a positive ID" {
			t.Fatalf("diagnostics = %v, want the warning on the private key and the error on the ID", diags)
		}
		if state == nil || state.ID != "3" {
			t.Fatalf("state = %v, want the credentials 3", state)
		}
		if got := state.Attributes["private_key"]; got != sslProviderCredentialsKey {
			t.Errorf("private_key of the state is not the stored key")
		}
		if changed, _ := lifecyclePlan(t, resourceMyrasecSSLProviderCredentials(), state, config); !slices.Contains(changed, "private_key") {
			t.Errorf("plan after the update changes %v, want private_key among it", changed)
		}
	})

	// A refused update changed nothing at the API. The secrets of the state are the only
	// record of what the API holds, so they stay and the change is planned again.
	for _, tc := range []struct {
		name string
		// stored are the secrets of the state before the update, an empty one is missing
		stored map[string]string
	}{
		{name: "a refused update keeps the stored secrets", stored: map[string]string{"eab_hmac": sslProviderCredentialsHmac, "private_key": sslProviderCredentialsKey}},
		{name: "a refused update of imported credentials stores no secret", stored: map[string]string{"eab_hmac": "", "private_key": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{sslProviderCredentialsUpdate: lifecycleRefusal(http.StatusBadRequest, "The EAB credentials are not valid.")})

			prior := sslProviderCredentialsState(tc.stored)
			maps.DeleteFunc(prior.Attributes, func(_, value string) bool { return value == "" })
			config := sslProviderCredentialsConfig(map[string]any{
				"eab_hmac": "new-" + sslProviderCredentialsHmac, "cert": sslProviderCredentialsCert, "private_key": "new-" + sslProviderCredentialsKey,
			})
			state, diags := lifecycleApply(t, resourceMyrasecSSLProviderCredentials(), client, prior, config)
			// The private key that is not sent is reported next to the refusal.
			failed := slices.DeleteFunc(slices.Clone(diags), func(d diag.Diagnostic) bool { return d.Severity != diag.Error })
			lifecycleWantError(t, failed, "Error updating SSL provider credentials", "The EAB credentials are not valid.")
			if state == nil {
				t.Fatal("no state after the refused update")
			}
			for _, secret := range []string{"eab_hmac", "private_key"} {
				if got := state.Attributes[secret]; got != tc.stored[secret] {
					t.Errorf("%s after the refused update = %q, want the stored %q", secret, got, tc.stored[secret])
				}
			}
			if changed, _ := lifecyclePlan(t, resourceMyrasecSSLProviderCredentials(), state, config); !slices.Contains(changed, "eab_hmac") || !slices.Contains(changed, "private_key") {
				t.Errorf("plan after the refused update changes %v, want the two secrets in it", changed)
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

// TestSSLProviderCredentialsRefusedUpdateOverTheProtocol runs a refused rotation of the HMAC
// key the way Terraform does. The new key does not reach the state, so the plan after the
// next refresh holds the rotation again. That also goes for imported credentials, whose
// state has no HMAC key yet.
func TestSSLProviderCredentialsRefusedUpdateOverTheProtocol(t *testing.T) {
	t.Parallel()

	const rotated = "new-" + sslProviderCredentialsHmac

	for _, tc := range []struct {
		name string
		// stored is the HMAC key of the state before the update, empty for none
		stored string
	}{
		{name: "stored HMAC key", stored: sslProviderCredentialsHmac},
		{name: "imported credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				sslProviderCredentialsSingle: lifecycleData(sslProviderCredentialsJSON(nil)),
				sslProviderCredentialsUpdate: lifecycleRefusal(http.StatusBadRequest, "The EAB credentials are not valid."),
			})
			p := newProtocolResource(t, "myrasec_ssl_provider_credentials", client)

			known := map[string]any{"id": "3"}
			if tc.stored != "" {
				known["eab_hmac"] = tc.stored
			}
			state := p.read(p.object(known))
			config := p.object(map[string]any{
				"name": "Sectigo OV", "certificate_provider": "SECTIGO", "email": "pki@example.com", "endpoint": sslProviderCredentialsEndpoint,
				"eab_kid": "placeholder-kid", "eab_hmac": rotated, "comment": "OV account",
			})

			resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(p.plan(state, config)), Config: p.encode(config), PlannedPrivate: p.private,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Severity != tfprotov5.DiagnosticSeverityError || !strings.Contains(resp.Diagnostics[0].Detail, "The EAB credentials are not valid.") {
				t.Fatalf("diagnostics = %v, want the refusal of the API", resp.Diagnostics)
			}
			state, err = resp.NewState.Unmarshal(p.schema.ValueType())
			if err != nil {
				t.Fatal(err)
			}
			p.private = resp.Private
			if got := valueText(t, p.attributes(state)["eab_hmac"]); got == rotated || (tc.stored != "" && got != tc.stored) {
				t.Fatalf("eab_hmac after the refused update = %q, want the stored %q", got, tc.stored)
			}

			state = p.read(state)
			if names := p.changed(state, p.plan(state, config)); !slices.Equal(names, []string{"eab_hmac"}) {
				t.Errorf("the plan after the refused update changes %v, want the HMAC key", names)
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
// the imported state has none. Credentials that do not exist are reported as missing, every
// other error with the error of the API.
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
			want := "unable to find SSL provider credentials with ID = [3]"
			if !tc.removed {
				want = wantErrorDetail(tc.status, tc.message)
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want one that holds %q", err, want)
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
