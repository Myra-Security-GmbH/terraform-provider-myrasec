package myrasec

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// TestPlanSettingsWithValuesKnownAfterApply plans settings and tag settings whose values come
// from a resource of the same run. Terraform plans the object again during the apply, once the
// value is known, and refuses the apply when that plan differs from the first one in a value
// the first one fixed. available_attributes depends on the values, so the first plan must leave
// it to the apply instead of fixing a set without the setting.
func TestPlanSettingsWithValuesKnownAfterApply(t *testing.T) {
	t.Parallel()

	unknown := tftypes.UnknownValue
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accessResponse(w, []any{})
	}))

	for _, resource := range []struct{ name, level string }{
		{"myrasec_settings", "subdomain_name"},
		{"myrasec_tag_settings", "tag_id"},
	} {
		t.Run(resource.name, func(t *testing.T) {
			t.Parallel()
			p := newProtocolResource(t, resource.name, client)
			none := tftypes.NewValue(p.schema.ValueType(), nil)
			level := func() any {
				if resource.level == "tag_id" {
					return 7
				}
				return "www.example.com"
			}
			config := func(values map[string]any) tftypes.Value {
				all := map[string]any{resource.level: level(), "only_https": true, "waf_enable": true}
				for name, value := range values {
					all[name] = value
				}
				return p.object(all)
			}
			available := func(planned tftypes.Value) tftypes.Value {
				return p.attributes(planned)["available_attributes"]
			}
			listed := func(t *testing.T, planned tftypes.Value) map[string]bool {
				t.Helper()
				var names []tftypes.Value
				if err := available(planned).As(&names); err != nil {
					t.Fatal(err)
				}
				found := map[string]bool{}
				for _, name := range names {
					var s string
					if err := name.As(&s); err != nil {
						t.Fatal(err)
					}
					found[s] = true
				}
				return found
			}

			for name, value := range map[string]any{
				"host_header":       unknown,
				"limit_tls_version": unknown,
				// A set whose elements are only partly known is not known either.
				"proxy_cache_stale": []tftypes.Value{tftypes.NewValue(tftypes.String, "error"), tftypes.NewValue(tftypes.String, unknown)},
			} {
				t.Run(name+" known after apply", func(t *testing.T) {
					if errs := planErrors(t, p, config(map[string]any{name: value})); len(errs) > 0 {
						t.Fatalf("the plan failed: %v", errs)
					}
					if got := available(p.plan(none, config(map[string]any{name: value}))); got.IsKnown() {
						t.Fatalf("available_attributes is fixed in the plan although %s is not known yet: %v", name, got)
					}
				})
			}

			t.Run("known values", func(t *testing.T) {
				planned := p.plan(none, config(map[string]any{
					"host_header":       "web.example.net",
					"limit_tls_version": []tftypes.Value{tftypes.NewValue(tftypes.String, "TLSv1.3")},
				}))
				if !available(planned).IsKnown() {
					t.Fatal("available_attributes is left to the apply although every value is known")
				}
				found := listed(t, planned)
				for _, name := range []string{"host_header", "limit_tls_version", "only_https", "waf_enable"} {
					if !found[name] {
						t.Errorf("available_attributes lacks %s: %v", name, available(planned))
					}
				}
			})

			// An update whose new value comes from a resource of the same run: Terraform plans it
			// again during the apply with the value known and refuses the apply when a value the
			// first plan fixed differs in the second one.
			t.Run("update with a value known after apply", func(t *testing.T) {
				prior := p.object(map[string]any{
					"id": "1", resource.level: level(), "only_https": true, "waf_enable": true, "host_header": "a.example.net",
					"available_attributes": []tftypes.Value{
						tftypes.NewValue(tftypes.String, "host_header"), tftypes.NewValue(tftypes.String, "only_https"), tftypes.NewValue(tftypes.String, "waf_enable"),
					},
				})
				first := p.plan(prior, config(map[string]any{"host_header": unknown}))
				final := p.plan(prior, config(map[string]any{"host_header": "b.example.net"}))
				if !listed(t, final)["host_header"] {
					t.Fatalf("the final plan lacks host_header in available_attributes: %v", available(final))
				}
				planned := p.attributes(final)
				for name, value := range p.attributes(first) {
					if value.IsFullyKnown() && !value.Equal(planned[name]) {
						t.Errorf("%s is %v in the plan and %v in the plan of the apply", name, value, planned[name])
					}
				}
			})

			// The level itself is no setting: a level created in the same run does not hide
			// which settings the configuration sets.
			t.Run("level known after apply", func(t *testing.T) {
				planned := p.plan(none, config(map[string]any{resource.level: unknown}))
				if !available(planned).IsKnown() {
					t.Fatalf("available_attributes is left to the apply because %s is not known yet", resource.level)
				}
			})

			t.Run("cookie name known after apply", func(t *testing.T) {
				for _, values := range []map[string]any{
					{"balancing_method": "cookie_based", "cookie_name": unknown},
					{"balancing_method": unknown, "cookie_name": "abc"},
				} {
					if errs := planErrors(t, p, config(values)); len(errs) > 0 {
						t.Fatalf("the plan of %v failed: %v", values, errs)
					}
				}
				// A known cookie name is still checked in the plan.
				errs := planErrors(t, p, config(map[string]any{"balancing_method": "cookie_based", "cookie_name": "not-alphanumeric"}))
				if len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "alphanumeric") {
					t.Fatalf("an invalid cookie name passed the plan: %v", errs)
				}
			})
		})
	}
}
