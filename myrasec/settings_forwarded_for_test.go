package myrasec

import (
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// TestForwardedForReplacementWithDisableKnownAfterApply plans a forwarded_for_replacement while
// disable_forwarded_for comes from a resource of the same run. Terraform plans the object again
// during the apply with the switch known and refuses the apply when a value the first plan fixed
// differs then, the replacement as well as available_attributes.
func TestForwardedForReplacementWithDisableKnownAfterApply(t *testing.T) {
	t.Parallel()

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
			var level any = "www.example.com"
			if resource.level == "tag_id" {
				level = 7
			}
			config := func(disable any) tftypes.Value {
				return p.object(map[string]any{resource.level: level, "disable_forwarded_for": disable, "forwarded_for_replacement": "X-Real-Client"})
			}
			priors := map[string]tftypes.Value{
				"create": tftypes.NewValue(p.schema.ValueType(), nil),
				// The state after a read while forwarding was enabled with another replacement
				"update": p.object(map[string]any{"id": "1", resource.level: level, "disable_forwarded_for": false, "forwarded_for_replacement": "X-Old"}),
			}
			for name, prior := range priors {
				for _, disable := range []bool{true, false} {
					first := p.attributes(p.plan(prior, config(tftypes.UnknownValue)))
					final := p.attributes(p.plan(prior, config(disable)))
					for attribute, value := range first {
						if value.IsFullyKnown() && !value.Equal(final[attribute]) {
							t.Errorf("%s, disable_forwarded_for %v: %s is %v in the plan and %v in the plan of the apply", name, disable, attribute, value, final[attribute])
						}
					}
				}
			}
		})
	}
}

// TestForwardedForReplacementKeptWhileDisabled refreshes settings whose level disables the
// header. The write reset the replacement, so the API returns none: the configured one stays in
// the state and is not planned as a change. Once the header is enabled again the API value counts.
func TestForwardedForReplacementKeptWhileDisabled(t *testing.T) {
	resources := []struct {
		name     string
		resource *schema.Resource
		refresh  func(*schema.ResourceData, map[string]any)
	}{
		{"subdomain", resourceMyrasecSettings(), func(d *schema.ResourceData, v map[string]any) {
			response := map[string]any{"domain": v}
			setSettingsData(d, &response, "www.example.test", 1)
		}},
		{"tag", resourceMyrasecTagSettings(), func(d *schema.ResourceData, v map[string]any) {
			response := map[string]any{"settings": v}
			setTagSettingsData(d, &response, 1)
		}},
	}
	for _, res := range resources {
		t.Run(res.name, func(t *testing.T) {
			d := schema.TestResourceDataRaw(t, res.resource.Schema, map[string]any{"disable_forwarded_for": true, "forwarded_for_replacement": "X-Real-Client"})
			res.refresh(d, map[string]any{"disable_forwarded_for": true})
			if got := d.Get("forwarded_for_replacement"); got != "X-Real-Client" {
				t.Fatalf("the refresh replaced the replacement of a level that disables the header with %q", got)
			}
			if d.Get("available_attributes").(*schema.Set).Contains("forwarded_for_replacement") {
				t.Fatal("a replacement the level does not store is listed in available_attributes")
			}

			// A replacement the level stores next to the switch, set in the dashboard
			res.refresh(d, map[string]any{"disable_forwarded_for": true, "forwarded_for_replacement": "X-Dashboard"})
			if got := d.Get("forwarded_for_replacement"); got != "X-Dashboard" {
				t.Fatalf("the refresh hid the stored replacement X-Dashboard behind %q", got)
			}
			res.refresh(d, map[string]any{"disable_forwarded_for": true})

			if got := d.Get("forwarded_for_replacement"); got != "X-Dashboard" {
				t.Fatalf("the refresh of a level without a replacement dropped the one of the state: %q", got)
			}

			res.refresh(d, map[string]any{"disable_forwarded_for": false, "forwarded_for_replacement": "X-Other"})
			if got := d.Get("forwarded_for_replacement"); got != "X-Other" {
				t.Fatalf("the refresh kept %q although the level enables the header with X-Other", got)
			}
		})
	}
}
