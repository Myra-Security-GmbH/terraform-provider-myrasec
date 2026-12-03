package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// TestSettingsDestroyAcceptsTheResetAnswer covers the destroy of myrasec_settings and
// myrasec_tag_settings. Both reset the settings by submitting every attribute as null. A
// certificate and key pair the state does not hold is not submitted at all, so it stays as
// it is. The state holds the pair when one of the two is set or listed in
// available_attributes. The fixtures here hold no pair. The API echoes the submitted values
// that are not null and has nothing to echo here.
// Depending on its version it answers "data":[[]] or "data":[{}]. The reset is applied
// at that point: an error on either answer fails the destroy and keeps the resource in
// the state.
//
// The settings of optional features are not part of "every attribute": a destroy only names
// those the state lists in available_attributes (see TestFeatureSettingsPayload). The
// fixtures here list none. Nor is a certificate and key pair the state does not hold (see
// certificatePairUnmanaged).
func TestSettingsDestroyAcceptsTheResetAnswer(t *testing.T) {
	// The ID of both resources is a Unix timestamp after create and update. It differs
	// from domain_id and tag_id, so a reset that is sent to the route of the ID fails here.
	const resourceID = "1764662400"

	resources := []struct {
		name       string
		resource   *schema.Resource
		attributes map[string]string
		method     string
		path       string
	}{
		{
			name:     "subdomain settings",
			resource: resourceMyrasecSettings(),
			attributes: map[string]string{
				"id":             resourceID,
				"domain_id":      "1",
				"subdomain_name": "www.example.com",
				"host_header":    "origin.example.com",
			},
			method: http.MethodPost,
			path:   "/domain/1/www.example.com/settings",
		},
		{
			name:     "tag settings",
			resource: resourceMyrasecTagSettings(),
			attributes: map[string]string{
				"id":          resourceID,
				"tag_id":      "7",
				"host_header": "origin.example.com",
			},
			method: http.MethodPut,
			path:   "/tag/7/settings",
		},
	}

	answers := []struct {
		name string
		body string
	}{
		{name: "empty list", body: `{"error": false, "data": [[]]}`},
		{name: "empty object", body: `{"error": false, "data": [{}]}`},
	}

	for _, tt := range resources {
		for _, answer := range answers {
			t.Run(tt.name+"/"+answer.name, func(t *testing.T) {
				resets := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")

					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/tags/7":
						_, _ = w.Write([]byte(`{"error": false, "data": [{"id": 7, "name": "settings", "type": "CONFIG", "assignments": []}]}`))
					case r.Method == tt.method && r.URL.Path == tt.path:
						var submitted map[string]any
						if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
							t.Errorf("reading the reset request failed: %v", err)
						}
						if len(submitted) == 0 {
							t.Error("the reset request holds no setting")
						}
						for name, value := range submitted {
							if value != nil {
								t.Errorf("the reset request sends %q with the value %v", name, value)
							}
						}
						resets++
						_, _ = w.Write([]byte(answer.body))
					default:
						t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
						http.NotFound(w, r)
					}
				}))
				defer server.Close()

				api, err := myrasec.New("key", "secret")
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				api.BaseURL = server.URL + "/%s"

				d := tt.resource.Data(&terraform.InstanceState{
					ID:         tt.attributes["id"],
					Attributes: tt.attributes,
				})

				diags := tt.resource.DeleteContext(context.Background(), d, api)
				for _, diagnostic := range diags {
					t.Errorf("the destroy failed: %s: %s", diagnostic.Summary, diagnostic.Detail)
				}
				if resets != 1 {
					t.Errorf("the destroy sent %d reset requests, want 1", resets)
				}
			})
		}
	}
}
