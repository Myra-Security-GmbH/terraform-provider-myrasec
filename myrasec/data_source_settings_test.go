package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// TestSettingsDataSourcesHostHeader checks that both settings data sources expose the host
// header under the name the resources use. The domain data source keeps the older
// proxy_host_header next to it.
func TestSettingsDataSourcesHostHeader(t *testing.T) {
	for _, hostHeader := range []any{"origin.example.com", nil} {
		client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			settings := map[string]any{"host_header": hostHeader, "only_https": true}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/domains/1":
				accessResponse(w, []any{map[string]any{"id": 1, "name": "example.com"}})
			case "/domain/1/ALL-1/settings":
				_ = json.NewEncoder(w).Encode(settings)
			case "/tag/7/settings":
				_ = json.NewEncoder(w).Encode(map[string]any{"settings": settings})
			default:
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
				http.NotFound(w, r)
			}
		}))

		want, _ := hostHeader.(string)
		cases := []struct {
			name       string
			dataSource *schema.Resource
			filter     map[string]any
			attributes []string
		}{
			{"domain", dataSourceMyrasecSettings(), map[string]any{"subdomain_name": "ALL-1"}, []string{"host_header", "proxy_host_header"}},
			{"tag", dataSourceMyrasecTagSettings(), map[string]any{"tag_id": 7}, []string{"host_header"}},
		}
		for _, tc := range cases {
			d := schema.TestResourceDataRaw(t, tc.dataSource.Schema, map[string]any{"filter": []any{tc.filter}})
			if diags := tc.dataSource.ReadContext(context.Background(), d, client); diags.HasError() {
				t.Fatalf("%s: %v", tc.name, diags)
			}
			if d.Get("settings.#") != 1 || d.Get("settings.0.only_https") != true {
				t.Fatalf("%s: settings not read: %v", tc.name, d.State())
			}
			for _, attribute := range tc.attributes {
				if got := d.Get("settings.0." + attribute); got != want {
					t.Errorf("%s: %s = %#v, want %#v", tc.name, attribute, got, want)
				}
			}
		}
	}
}
