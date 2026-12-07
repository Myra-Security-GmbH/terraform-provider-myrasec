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
	tagSettingsCrudTag   = "GET /tags/7"
	tagSettingsCrudRead  = "GET /tag/7/settings"
	tagSettingsCrudWrite = "PUT /tag/7/settings"
)

// tagSettingsCrudState is a state of the settings of the tag 7. The ID is a Unix timestamp
// after a create and an update.
func tagSettingsCrudState() *terraform.InstanceState {
	attributes := map[string]string{"id": "1764662400", "tag_id": "7", "host_header": "origin.example.com"}
	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// tagSettingsCrudStored answers the read of the settings like the API: with the settings the
// tag stores.
func tagSettingsCrudStored(w http.ResponseWriter, r lifecycleRequest) {
	lifecycleSettings(map[string]any{"settings": map[string]any{"only_https": true}, "default_values": map[string]any{}})(w, r)
}

// tagSettingsCrudAnswers adds the answer to the read of the tag 7, a tag for settings.
func tagSettingsCrudAnswers(answers map[string]lifecycleAnswer) map[string]lifecycleAnswer {
	if _, ok := answers[tagSettingsCrudTag]; !ok {
		answers[tagSettingsCrudTag] = lifecycleData(map[string]any{"id": 7, "name": "settings", "type": "CONFIG", "assignments": []any{}})
	}
	return answers
}

// TestTagSettingsRead pins the refresh of settings the API does not find. The API answers
// "does not exist" when the tag is gone: the settings are dropped from the state with a
// warning. Every other API error keeps the state and fails the run.
func TestTagSettingsRead(t *testing.T) {
	t.Parallel()

	lifecycleGoneRead(t, resourceMyrasecTagSettings, lifecycleClient, tagSettingsCrudState, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{tagSettingsCrudRead: tagSettingsCrudStored}
	}, lifecycleReadRequest{name: "settings", route: tagSettingsCrudRead, summary: "Error fetching tag settings"})

	t.Run("names the tag in the warning", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSettingsCrudRead: lifecycleGone})

		_, diags := resourceMyrasecTagSettings().RefreshWithoutUpgrade(context.Background(), tagSettingsCrudState(), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find tag settings" || diags[0].Detail != "Unable to find the settings of tag [7]" {
			t.Errorf("diagnostics = %v, want the warning for the settings of the tag", diags)
		}
	})

	// An import takes the tag from its ID and asks the API for nothing. The refresh Terraform
	// runs after it finds no settings and returns no state, which Terraform reports as an
	// object that does not exist.
	t.Run("the refresh after an import of missing settings returns no state", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagSettingsCrudRead: lifecycleGone})

		imported, err := lifecycleImport(t, resourceMyrasecTagSettings(), client, "7")
		if err != nil || len(imported) != 1 || len(api.routes()) != 0 {
			t.Fatalf("imported = %v, error = %v, requests = %v, want one state without a request", imported, err, api.routes())
		}
		state, diags := resourceMyrasecTagSettings().RefreshWithoutUpgrade(context.Background(), imported[0], client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || state != nil {
			t.Errorf("state = %v, diagnostics = %v, want no state and one warning", state, diags)
		}
	})
}

// TestTagSettingsDelete pins the destroy of settings whose tag is gone. The destroy reads
// the tag and then resets its settings. The API answering "does not exist" to either request
// counts as done: there is nothing left to reset. Every other refusal is reported and keeps
// the state. The reset is repeated after a server error: that case is left to
// TestSettingsWriteIsRepeatedAfterAServerError, which has a wait that does not hold the tests
// up.
func TestTagSettingsDelete(t *testing.T) {
	t.Parallel()

	for _, request := range []struct {
		name    string
		route   string
		summary string
		// requests are the requests of a destroy whose request is refused
		requests []string
	}{
		{name: "tag", route: tagSettingsCrudTag, summary: "Error fetching tag for given ID", requests: []string{tagSettingsCrudTag}},
		{name: "reset", route: tagSettingsCrudWrite, summary: "Error deleting tag settings", requests: []string{tagSettingsCrudTag, tagSettingsCrudWrite}},
	} {
		for _, tc := range readErrorCases {
			if request.route == tagSettingsCrudWrite && tc.status == http.StatusInternalServerError {
				continue
			}
			t.Run(request.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				api, client := lifecycleClient(t, tagSettingsCrudAnswers(map[string]lifecycleAnswer{
					tagSettingsCrudWrite: lifecycleData(map[string]any{}),
					request.route:        lifecycleRefusal(tc.status, tc.message),
				}))

				state, diags := lifecycleApply(t, resourceMyrasecTagSettings(), client, tagSettingsCrudState(), nil)
				if got, want := api.routes(), request.requests; !slices.Equal(got, want) {
					t.Errorf("requests = %v, want %v", got, want)
				}
				if tc.removed {
					if len(diags) != 0 || state != nil {
						t.Fatalf("the destroy of missing settings failed: state=%v diags=%v", state, diags)
					}
					return
				}
				lifecycleWantError(t, diags, request.summary, wantErrorDetail(tc.status, tc.message))
				if want := tagSettingsCrudState(); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
					t.Errorf("state after a refused destroy = %v, want the unchanged %v", state, want.Attributes)
				}
			})
		}
	}
}

// TestTagSettingsReadBack pins that settings the read after a write does not find are an
// error of that write. The read drops the resource from the state: without the error
// Terraform would be handed a create or an update that ended with nothing and without a
// reason. The provider returns no state with the error. Settings have no ID of the API and a
// second write of them makes no second object, so nothing has to be kept after a create.
// After an update Terraform keeps the state it had. The next refresh drops the settings.
func TestTagSettingsReadBack(t *testing.T) {
	t.Parallel()

	const missing = "settings of tag 7 could not be found during read-back"
	config := func(p *protocolResource, onlyHTTPS bool) tftypes.Value {
		return p.object(map[string]any{"tag_id": 7, "only_https": onlyHTTPS})
	}

	// A create reads the settings before it writes them and again after it.
	t.Run("create", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, tagSettingsCrudAnswers(map[string]lifecycleAnswer{
			tagSettingsCrudRead:  lifecycleInTurn(tagSettingsCrudStored, lifecycleGone),
			tagSettingsCrudWrite: lifecycleData(map[string]any{}),
		}))
		p := newProtocolResource(t, "myrasec_tag_settings", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		state, diagnostics := lifecycleApplyAnswer(t, p, none, p.plan(none, config(p, true)), config(p, true))
		lifecycleWantProtocolError(t, diagnostics, missing)
		if !state.IsNull() {
			t.Errorf("state = %v, want none", state)
		}
		if got, want := api.routes(), []string{tagSettingsCrudTag, tagSettingsCrudRead, tagSettingsCrudWrite, tagSettingsCrudRead}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	t.Run("update", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, tagSettingsCrudAnswers(map[string]lifecycleAnswer{
			tagSettingsCrudRead:  lifecycleInTurn(tagSettingsCrudStored, tagSettingsCrudStored, lifecycleGone),
			tagSettingsCrudWrite: lifecycleData(map[string]any{}),
		}))
		p := newProtocolResource(t, "myrasec_tag_settings", client)

		none := tftypes.NewValue(p.schema.ValueType(), nil)
		state := p.apply(none, p.plan(none, config(p, true)), config(p, true))
		updated, diagnostics := lifecycleApplyAnswer(t, p, state, p.plan(state, config(p, false)), config(p, false))
		lifecycleWantProtocolError(t, diagnostics, missing)
		if !updated.IsNull() {
			t.Errorf("state = %v, want none", updated)
		}
	})
}
