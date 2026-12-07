package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	settingsCrudRead  = "GET /domain/1/www.example.com/settings"
	settingsCrudWrite = "POST /domain/1/www.example.com/settings"
)

// settingsCrudState is a state of the settings of www.example.com. The ID is a Unix timestamp
// after a create and an update.
func settingsCrudState() *terraform.InstanceState {
	attributes := map[string]string{"id": "1764662400", "domain_id": "1", "subdomain_name": "www.example.com", "host_header": "origin.example.com"}
	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// settingsCrudStored answers the read of the settings like the API: with the settings the
// subdomain stores and the ones it inherits.
func settingsCrudStored(w http.ResponseWriter, r lifecycleRequest) {
	lifecycleSettings(map[string]any{"domain": map[string]any{"only_https": true}, "parent": map[string]any{}})(w, r)
}

// TestSettingsRead pins the refresh of settings the API does not find. The API answers
// "does not exist" when the subdomain or its domain is gone: the settings are dropped from
// the state with a warning. Every other API error keeps the state and fails the run.
func TestSettingsRead(t *testing.T) {
	t.Parallel()

	lifecycleGoneRead(t, resourceMyrasecSettings, lifecycleClient, settingsCrudState, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{settingsCrudRead: settingsCrudStored}
	}, lifecycleReadRequest{name: "settings", route: settingsCrudRead, summary: "Error fetching settings"})

	t.Run("names the subdomain in the warning", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{settingsCrudRead: lifecycleGone})

		_, diags := resourceMyrasecSettings().RefreshWithoutUpgrade(context.Background(), settingsCrudState(), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find settings" || diags[0].Detail != "Unable to find the settings of subdomain [www.example.com]" {
			t.Errorf("diagnostics = %v, want the warning for the subdomain", diags)
		}
	})

	// An import keeps the ID it was called with (the name of the subdomain) and asks the API
	// for nothing. The refresh Terraform runs after it finds no settings and returns no
	// state, which Terraform reports as an object that does not exist. A general domain
	// name holds the ID of its domain, so no domain is looked up.
	t.Run("the refresh after an import of missing settings returns no state", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /domain/1/ALL-1/settings": lifecycleGone})

		imported, err := lifecycleImport(t, resourceMyrasecSettings(), client, "ALL-1")
		if err != nil || len(imported) != 1 || len(api.routes()) != 0 {
			t.Fatalf("imported = %v, error = %v, requests = %v, want one state without a request", imported, err, api.routes())
		}
		state, diags := resourceMyrasecSettings().RefreshWithoutUpgrade(context.Background(), imported[0], client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || state != nil {
			t.Errorf("state = %v, diagnostics = %v, want no state and one warning", state, diags)
		}
	})
}

// TestSettingsDelete pins the destroy of settings whose subdomain or domain is gone: there
// is nothing left to reset, so the API answering "does not exist" to the reset counts as
// done. Every other refusal is reported and keeps the state. The reset is repeated after a
// server error: TestSettingsWriteIsRepeatedAfterAServerError has that case, with a wait that
// does not hold the tests up.
func TestSettingsDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range readErrorCases {
		if tc.status == http.StatusInternalServerError {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{settingsCrudWrite: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecSettings(), client, settingsCrudState(), nil)
			if got, want := api.routes(), []string{settingsCrudWrite}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
			if tc.removed {
				if len(diags) != 0 || state != nil {
					t.Fatalf("the destroy of missing settings failed: state=%v diags=%v", state, diags)
				}
				return
			}
			lifecycleWantError(t, diags, "Error deleting settings", wantErrorDetail(tc.status, tc.message))
			if want := settingsCrudState(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Errorf("state after a refused reset = %v, want the unchanged %v", state, want.Attributes)
			}
		})
	}
}

// TestSettingsReadBack pins that settings the read after a write does not find are an error
// of that write. The read drops the resource from the state: without the error Terraform
// would be handed a create or an update that ended with nothing and without a reason. The
// provider returns no state with the error. Settings have no ID of the API and a second
// write of them makes no second object, so nothing has to be kept after a create. After an
// update Terraform keeps the state it had. The next refresh drops the settings.
func TestSettingsReadBack(t *testing.T) {
	t.Parallel()

	const missing = "settings of subdomain [www.example.com] could not be found during read-back"
	config := func(p *protocolResource, onlyHTTPS bool) tftypes.Value {
		return p.object(map[string]any{"subdomain_name": "www.example.com", "only_https": onlyHTTPS})
	}

	// A create reads the settings before it writes them and again after it.
	t.Run("create", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			settingsCrudRead:  lifecycleInTurn(settingsCrudStored, lifecycleGone),
			settingsCrudWrite: lifecycleData(map[string]any{}),
		})
		p := newProtocolResource(t, "myrasec_settings", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		state, diagnostics := lifecycleApplyAnswer(t, p, none, p.plan(none, config(p, true)), config(p, true))
		lifecycleWantProtocolError(t, diagnostics, missing)
		if !state.IsNull() {
			t.Errorf("state = %v, want none", state)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{settingsCrudRead, settingsCrudWrite, settingsCrudRead}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	t.Run("update", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			settingsCrudRead:  lifecycleInTurn(settingsCrudStored, settingsCrudStored, lifecycleGone),
			settingsCrudWrite: lifecycleData(map[string]any{}),
		})
		p := newProtocolResource(t, "myrasec_settings", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		state := p.apply(none, p.plan(none, config(p, true)), config(p, true))
		updated, diagnostics := lifecycleApplyAnswer(t, p, state, p.plan(state, config(p, false)), config(p, false))
		lifecycleWantProtocolError(t, diagnostics, missing)
		if !updated.IsNull() {
			t.Errorf("state = %v, want none", updated)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{settingsCrudRead, settingsCrudWrite, settingsCrudRead, settingsCrudWrite, settingsCrudRead}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})
}
