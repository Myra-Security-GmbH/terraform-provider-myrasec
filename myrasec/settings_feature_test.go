package myrasec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-cty/cty"
	ctyjson "github.com/hashicorp/go-cty/cty/json"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

var featureSettingNames = []string{"authorization_caching", "csp_nonce", "csp_nonce_psk", "ignore_jsessionid_cookie", "keep_image_metadata"}

// featureSettingsAPI stands in for the settings routes of two levels: the general domain
// level of domain 1 and tag 7 share one, the subdomain www.example.net of domain 2 and tag 8
// the one a resource is replaced on. It stores what a write sends and answers a read with the
// stored values. With the features switched off it behaves like an API installation without
// them: a read leaves the feature settings out and a write that names one is refused as a
// whole, also when the value is null.
type featureSettingsAPI struct {
	t       *testing.T
	enabled bool
	level   map[string]any
	other   map[string]any
	writes  []map[string]any
	// readStatus answers the read of a level with this status when it is set.
	readStatus int
	// onRead runs before the read of a level is answered.
	onRead func(r *http.Request)
}

func (a *featureSettingsAPI) visible(level map[string]any) map[string]any {
	visible := map[string]any{}
	for name, value := range level {
		if !a.enabled && slices.Contains(featureSettingNames, name) {
			continue
		}
		visible[name] = value
	}
	return visible
}

func (a *featureSettingsAPI) write(w http.ResponseWriter, r *http.Request, level map[string]any) {
	body := accessRequest(a.t, r)
	a.writes = append(a.writes, body)
	if !a.enabled {
		for _, name := range featureSettingNames {
			if _, named := body[name]; named {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": true, "violationList": []any{
					map[string]any{"propertyPath": name, "message": "Unknown attribute"},
				}})
				return
			}
		}
	}
	echo := map[string]any{}
	for name, value := range body {
		if value == nil {
			delete(level, name)
			continue
		}
		level[name] = value
		echo[name] = value
	}
	accessResponse(w, []any{echo})
}

func (a *featureSettingsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/settings") {
		if a.onRead != nil {
			a.onRead(r)
		}
		if a.readStatus != 0 {
			accessError(w, a.readStatus, "refused")
			return
		}
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/domain/1/ALL-1/settings":
		_ = json.NewEncoder(w).Encode(map[string]any{"domain": a.visible(a.level), "parent": map[string]any{}})
	case r.Method == http.MethodPost && r.URL.Path == "/domain/1/ALL-1/settings":
		a.write(w, r, a.level)
	case r.Method == http.MethodGet && r.URL.Path == "/domain/2/www.example.net/settings":
		_ = json.NewEncoder(w).Encode(map[string]any{"domain": a.visible(a.other), "parent": map[string]any{}})
	case r.Method == http.MethodPost && r.URL.Path == "/domain/2/www.example.net/settings":
		a.write(w, r, a.other)
	// The lookup of the domain of a subdomain name. There is no route for www.example.net
	// below domain 1: a write under the domain of the old level fails the test.
	case r.Method == http.MethodGet && (r.URL.Path == "/subdomains" || r.URL.Path == "/domain/2/subdomains"):
		accessResponse(w, []any{map[string]any{"id": 2, "label": "www.example.net", "value": "www.example.net.", "domainName": "example.net"}})
	case r.Method == http.MethodGet && r.URL.Path == "/domains":
		accessResponse(w, []any{map[string]any{"id": 2, "name": "example.net"}})
	case r.Method == http.MethodGet && r.URL.Path == "/tags/7":
		accessResponse(w, []any{map[string]any{"id": 7, "name": "settings", "type": "CONFIG", "assignments": []any{}}})
	case r.Method == http.MethodGet && r.URL.Path == "/tags/8":
		accessResponse(w, []any{map[string]any{"id": 8, "name": "other", "type": "CONFIG", "assignments": []any{}}})
	case r.Method == http.MethodGet && r.URL.Path == "/tag/7/settings":
		_ = json.NewEncoder(w).Encode(map[string]any{"settings": a.visible(a.level), "default_values": map[string]any{}})
	case r.Method == http.MethodPut && r.URL.Path == "/tag/7/settings":
		a.write(w, r, a.level)
	case r.Method == http.MethodGet && r.URL.Path == "/tag/8/settings":
		_ = json.NewEncoder(w).Encode(map[string]any{"settings": a.visible(a.other), "default_values": map[string]any{}})
	case r.Method == http.MethodPut && r.URL.Path == "/tag/8/settings":
		a.write(w, r, a.other)
	default:
		a.t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

// lastWrite returns the body of the last write and fails when there was none since reset.
func (a *featureSettingsAPI) lastWrite() map[string]any {
	a.t.Helper()
	if len(a.writes) == 0 {
		a.t.Fatal("no write was sent")
	}
	return a.writes[len(a.writes)-1]
}

// featureSettingsRun drives one settings resource through plan, apply, refresh and destroy
// with the functions of the resource itself.
type featureSettingsRun struct {
	t      *testing.T
	r      *schema.Resource
	meta   any
	config map[string]any
	state  *terraform.InstanceState
}

func (run *featureSettingsRun) plan() *terraform.InstanceDiff {
	run.t.Helper()
	rawBytes, err := json.Marshal(run.config)
	if err != nil {
		run.t.Fatal(err)
	}
	var raw ctyjson.SimpleJSONValue
	if err := raw.UnmarshalJSON(rawBytes); err != nil {
		run.t.Fatal(err)
	}
	value, err := run.r.CoreConfigSchema().CoerceValue(raw.Value)
	if err != nil {
		run.t.Fatal(err)
	}
	if run.state == nil {
		run.state = &terraform.InstanceState{}
	}
	// Terraform passes the raw config along with the prior state.
	run.state.RawConfig = value
	diff, err := run.r.Diff(context.Background(), run.state, terraform.NewResourceConfigRaw(run.config), run.meta)
	if err != nil {
		run.t.Fatal(err)
	}
	return diff
}

// apply plans and applies the config and returns the diagnostics of the apply.
func (run *featureSettingsRun) apply() diag.Diagnostics {
	run.t.Helper()
	diff := run.plan()
	if diff == nil || diff.Empty() {
		run.t.Fatal("the plan holds no change")
	}
	// Terraform stores the state an apply returns, also when the apply failed.
	state, diags := run.r.Apply(context.Background(), run.state, diff, run.meta)
	run.state = state
	return diags
}

// applied applies the config, expects no error and expects the next plan to be empty.
func (run *featureSettingsRun) applied() {
	run.t.Helper()
	if diags := run.apply(); diags.HasError() {
		run.t.Fatalf("the apply failed: %v", diags)
	}
	if diff := run.plan(); diff != nil && !diff.Empty() {
		run.t.Fatalf("the plan after the apply is not empty: %#v", diff.Attributes)
	}
}

func (run *featureSettingsRun) refresh() {
	run.t.Helper()
	state, diags := run.r.RefreshWithoutUpgrade(context.Background(), run.state, run.meta)
	if diags.HasError() {
		run.t.Fatalf("the refresh failed: %v", diags)
	}
	run.state = state
}

func (run *featureSettingsRun) destroy() {
	run.t.Helper()
	// Terraform passes a null config when the resource is removed.
	run.state.RawConfig = cty.NullVal(run.r.CoreConfigSchema().ImpliedType())
	state, diags := run.r.Apply(context.Background(), run.state, &terraform.InstanceDiff{Destroy: true}, run.meta)
	if diags.HasError() {
		run.t.Fatalf("the destroy failed: %v", diags)
	}
	run.state = state
}

type featureSettingsVariant struct {
	name     string
	typeName string
	resource func() *schema.Resource
	// key is the attribute that names the level, base holds it for the first level of the
	// API and other for the second one.
	key   string
	base  map[string]any
	other map[string]any
}

func featureSettingsVariants() []featureSettingsVariant {
	return []featureSettingsVariant{
		{"subdomain", "myrasec_settings", resourceMyrasecSettings, "subdomain_name", map[string]any{"subdomain_name": "ALL-1"}, map[string]any{"subdomain_name": "www.example.net"}},
		{"tag", "myrasec_tag_settings", resourceMyrasecTagSettings, "tag_id", map[string]any{"tag_id": 7}, map[string]any{"tag_id": 8}},
	}
}

func newFeatureSettingsRun(t *testing.T, v featureSettingsVariant, api *featureSettingsAPI) *featureSettingsRun {
	t.Helper()
	config := map[string]any{"only_https": true}
	for name, value := range v.base {
		config[name] = value
	}
	return &featureSettingsRun{t: t, r: v.resource(), meta: domainTestClient(t, api), config: config}
}

// namedFeatureSettings returns the feature settings a request body names, sorted.
func namedFeatureSettings(body map[string]any) []string {
	named := []string{}
	for _, name := range featureSettingNames {
		if _, ok := body[name]; ok {
			named = append(named, name)
		}
	}
	return named
}

// TestFeatureSettingsWithoutTheFeature runs both settings resources against an API that has
// the features switched off. No request may name one of the feature settings as long as none
// is configured: the API refuses the whole request otherwise and no setting could be applied.
func TestFeatureSettingsWithoutTheFeature(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		t.Run(v.name, func(t *testing.T) {
			// The level stores a value of the time the feature was on. The API hides it.
			api := &featureSettingsAPI{t: t, level: map[string]any{"csp_nonce": true}}
			run := newFeatureSettingsRun(t, v, api)

			run.applied()
			run.config["only_https"] = false
			run.applied()
			run.refresh()
			if diff := run.plan(); diff != nil && !diff.Empty() {
				t.Fatalf("the plan after the refresh is not empty: %#v", diff.Attributes)
			}
			if len(api.writes) != 2 {
				t.Fatalf("writes = %d, want the create and the update", len(api.writes))
			}
			if api.level["only_https"] != false {
				t.Errorf("only_https on the level = %v, want false", api.level["only_https"])
			}

			// A configured feature setting is sent, the refusal of the API is the error.
			run.config["authorization_caching"] = true
			diags := run.apply()
			if !diags.HasError() {
				t.Fatal("the apply of a feature setting was accepted without the feature")
			}
			if detail := diags[0].Detail; !strings.Contains(detail, "authorization_caching") || !strings.Contains(detail, "Unknown attribute") {
				t.Errorf("the error does not name the refused setting: %s", detail)
			}
			if named := namedFeatureSettings(api.lastWrite()); !slices.Equal(named, []string{"authorization_caching"}) {
				t.Errorf("the refused request names %v, want only the configured setting", named)
			}

			// The refused setting did not reach the state: once it left the configuration
			// nothing is left to apply and the destroy does not name it.
			delete(run.config, "authorization_caching")
			if diff := run.plan(); diff != nil && !diff.Empty() {
				t.Fatalf("the refused setting is in the state: %#v", diff.Attributes)
			}
			run.destroy()
			if _, kept := api.level["only_https"]; kept {
				t.Error("the destroy did not reset the level")
			}
			if named := namedFeatureSettings(api.lastWrite()); len(named) != 0 {
				t.Errorf("the destroy names the feature settings %v", named)
			}
		})
	}
}

// TestFeatureSettingsLifecycle runs both settings resources against an API with the features
// switched on. The resources own the level: values stored outside of Terraform are reset, on
// create as well. An empty keep_image_metadata is a value of its own and gives no permanent
// diff.
func TestFeatureSettingsLifecycle(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		t.Run(v.name, func(t *testing.T) {
			api := &featureSettingsAPI{t: t, enabled: true, level: map[string]any{
				"authorization_caching": true,
				"csp_nonce":             true,
				"csp_nonce_psk":         "!placeholder-1!",
			}}
			run := newFeatureSettingsRun(t, v, api)

			// The create resets what the level stores and names nothing else.
			run.applied()
			if want := []string{"authorization_caching", "csp_nonce", "csp_nonce_psk"}; !slices.Equal(namedFeatureSettings(api.lastWrite()), want) {
				t.Errorf("the create names %v, want %v", namedFeatureSettings(api.lastWrite()), want)
			}
			if want := map[string]any{"only_https": true}; !reflect.DeepEqual(api.level, want) {
				t.Fatalf("level after the create = %v, want %v", api.level, want)
			}

			run.config["authorization_caching"] = false
			run.config["csp_nonce"] = true
			run.config["csp_nonce_psk"] = "!placeholder-2!"
			run.config["ignore_jsessionid_cookie"] = true
			run.config["keep_image_metadata"] = []any{"icc", "exif"}
			run.applied()
			want := map[string]any{
				"only_https":               true,
				"authorization_caching":    false,
				"csp_nonce":                true,
				"csp_nonce_psk":            "!placeholder-2!",
				"ignore_jsessionid_cookie": true,
			}
			metadata, _ := api.level["keep_image_metadata"].([]any)
			delete(api.level, "keep_image_metadata")
			if !reflect.DeepEqual(api.level, want) || len(metadata) != 2 || !slices.Contains(metadata, any("exif")) || !slices.Contains(metadata, any("icc")) {
				t.Fatalf("level after the update = %v with keep_image_metadata %v", api.level, metadata)
			}
			api.level["keep_image_metadata"] = metadata
			if got := run.state.Attributes["csp_nonce_psk"]; got != "!placeholder-2!" {
				t.Errorf("csp_nonce_psk in the state = %q", got)
			}

			// [] keeps no metadata. It is stored and read back as [].
			run.config["keep_image_metadata"] = []any{}
			run.applied()
			if got, ok := api.level["keep_image_metadata"].([]any); !ok || len(got) != 0 {
				t.Fatalf("keep_image_metadata on the level = %#v, want []", api.level["keep_image_metadata"])
			}
			run.refresh()
			if diff := run.plan(); diff != nil && !diff.Empty() {
				t.Fatalf("the empty keep_image_metadata gives a diff after the refresh: %#v", diff.Attributes)
			}

			// Settings that leave the config are reset, the others are kept.
			delete(run.config, "keep_image_metadata")
			delete(run.config, "csp_nonce")
			run.config["csp_nonce_psk"] = ""
			run.applied()
			for _, name := range []string{"keep_image_metadata", "csp_nonce", "csp_nonce_psk"} {
				if value, named := api.lastWrite()[name]; !named || value != nil {
					t.Errorf("%s is sent as %#v (named %t), want null", name, value, named)
				}
				if _, stored := api.level[name]; stored {
					t.Errorf("%s is still stored", name)
				}
			}
			if api.level["authorization_caching"] != false || api.level["ignore_jsessionid_cookie"] != true {
				t.Errorf("the configured settings changed: %v", api.level)
			}

			// A level that no longer stores them is not reset again.
			run.config["only_https"] = false
			run.applied()
			if want := []string{"authorization_caching", "ignore_jsessionid_cookie"}; !slices.Equal(namedFeatureSettings(api.lastWrite()), want) {
				t.Errorf("the update names %v, want %v", namedFeatureSettings(api.lastWrite()), want)
			}

			// A value stored outside of Terraform shows up after the refresh and is reset.
			api.level["csp_nonce_psk"] = "!placeholder-3!"
			run.refresh()
			if diff := run.plan(); diff == nil || diff.Empty() {
				t.Fatal("the plan does not show the value stored outside of Terraform")
			}
			run.applied()
			if _, stored := api.level["csp_nonce_psk"]; stored {
				t.Error("the value stored outside of Terraform was not reset")
			}

			run.destroy()
			if len(api.level) != 0 {
				t.Errorf("level after the destroy = %v, want none", api.level)
			}
			if want := []string{"authorization_caching", "ignore_jsessionid_cookie"}; !slices.Equal(namedFeatureSettings(api.lastWrite()), want) {
				t.Errorf("the destroy names %v, want %v", namedFeatureSettings(api.lastWrite()), want)
			}
		})
	}
}

// TestFeatureSettingsReplacedLevel covers a change of subdomain_name or tag_id over the
// provider protocol. The settings of another subdomain or tag are another object, so the
// plan replaces the resource. The destroy resets the old level. The create has no prior
// state: it looks up the domain of the new name, resets what the new level stores and names
// nothing else.
func TestFeatureSettingsReplacedLevel(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		for _, v := range featureSettingsVariants() {
			t.Run(v.name+map[bool]string{true: "/features on", false: "/features off"}[enabled], func(t *testing.T) {
				api := &featureSettingsAPI{t: t, enabled: enabled, level: map[string]any{}, other: map[string]any{"csp_nonce": true}}
				p := newProtocolResource(t, v.typeName, domainTestClient(t, api))

				values := maps.Clone(v.base)
				values["only_https"] = true
				if enabled {
					// Stored on the old level only.
					values["authorization_caching"] = true
				}
				none := tftypes.NewValue(p.schema.ValueType(), nil)
				config := p.object(values)
				state := p.apply(none, p.plan(none, config), config)

				delete(values, "authorization_caching")
				maps.Copy(values, v.other)
				config = p.object(values)
				resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
					TypeName: p.name, PriorState: p.encode(state), ProposedNewState: p.encode(p.proposed(state, config)), Config: p.encode(config), PriorPrivate: p.private,
				})
				if err != nil {
					t.Fatal(err)
				}
				p.decode("plan", resp.PlannedState, resp.Diagnostics)
				replaced := false
				for _, path := range resp.RequiresReplace {
					replaced = replaced || strings.Contains(path.String(), v.key)
				}
				if !replaced {
					t.Fatalf("the plan does not replace the resource because of %s: %v", v.key, resp.RequiresReplace)
				}

				// Terraform destroys the old object and plans the new one without a prior state.
				if destroyed := p.apply(state, none, none); !destroyed.IsNull() {
					t.Errorf("the destroy left a state: %s", destroyed)
				}
				if len(api.level) != 0 {
					t.Errorf("the old level still stores %v", api.level)
				}
				state = p.apply(none, p.plan(none, config), config)

				want, level := []string{}, map[string]any{"only_https": true, "csp_nonce": true}
				if enabled {
					want, level = []string{"csp_nonce"}, map[string]any{"only_https": true}
				}
				if named := namedFeatureSettings(api.lastWrite()); !slices.Equal(named, want) {
					t.Errorf("the create names %v, want %v", named, want)
				}
				if !reflect.DeepEqual(api.other, level) {
					t.Errorf("the new level stores %v, want %v", api.other, level)
				}
				if len(api.level) != 0 {
					t.Errorf("the create wrote to the old level: %v", api.level)
				}
				if names := p.changed(state, p.plan(state, config)); len(names) != 0 {
					t.Errorf("the plan after the replacement still changes %v", names)
				}
			})
		}
	}
}

// TestSettingsLevelSpelling covers another spelling of the level a settings resource is on:
// a trailing dot and another case name the same subdomain. Such a change must not replace
// the resource, the destroy would reset the settings that are in use.
func TestSettingsLevelSpelling(t *testing.T) {
	for _, tc := range []struct{ name, stored, spelled string }{
		{"general domain", "ALL-1", "all-1."},
		{"subdomain", "www.example.net", "WWW.Example.net."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &featureSettingsAPI{t: t, level: map[string]any{}, other: map[string]any{}}
			p := newProtocolResource(t, "myrasec_settings", domainTestClient(t, api))

			none := tftypes.NewValue(p.schema.ValueType(), nil)
			config := p.object(map[string]any{"subdomain_name": tc.stored, "only_https": true})
			state := p.apply(none, p.plan(none, config), config)
			written := len(api.writes)

			// plan fails the test when the resource is replaced.
			config = p.object(map[string]any{"subdomain_name": tc.spelled, "only_https": true})
			planned := p.plan(state, config)
			if names := p.changed(state, planned); len(names) != 0 {
				t.Errorf("the plan for %q changes %v", tc.spelled, names)
			}
			if got := valueText(t, p.attributes(planned)["subdomain_name"]); got != tc.stored {
				t.Errorf("subdomain_name in the plan = %q, want %q", got, tc.stored)
			}
			if len(api.writes) != written {
				t.Errorf("the plan wrote to the API: %v", api.writes[written:])
			}
		})
	}
}

// TestSettingsImportKeepsTheLevel covers the plan after an import. The import has to fill
// the attribute that names the level: with another value in the state the first plan would
// replace the resource and the destroy would reset the imported settings.
func TestSettingsImportKeepsTheLevel(t *testing.T) {
	for _, tc := range []struct {
		name     string
		typeName string
		id       string
		key      string
		level    any
	}{
		{"subdomain", "myrasec_settings", "ALL-1", "subdomain_name", "ALL-1"},
		{"tag", "myrasec_tag_settings", "7", "tag_id", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &featureSettingsAPI{t: t, enabled: true, level: map[string]any{"only_https": true, "authorization_caching": true}}
			p := newProtocolResource(t, tc.typeName, domainTestClient(t, api))

			resp, err := p.server.ImportResourceState(context.Background(), &tfprotov5.ImportResourceStateRequest{TypeName: p.name, ID: tc.id})
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.ImportedResources) != 1 {
				t.Fatalf("the import returned %d resources: %v", len(resp.ImportedResources), resp.Diagnostics)
			}
			p.private = resp.ImportedResources[0].Private
			state := p.read(p.decode("import", resp.ImportedResources[0].State, resp.Diagnostics))

			// plan fails the test when the resource is replaced.
			config := p.object(map[string]any{tc.key: tc.level, "only_https": true, "authorization_caching": true})
			if names := p.changed(state, p.plan(state, config)); len(names) != 0 {
				t.Errorf("the plan after the import changes %v", names)
			}
			if len(api.writes) != 0 {
				t.Errorf("the import wrote to the API: %v", api.writes)
			}
		})
	}
}

// TestTagSettingsImportID covers import IDs that name no tag. The read knows the tag only
// from tag_id, so the import refuses what it cannot take the tag from.
func TestTagSettingsImportID(t *testing.T) {
	for _, id := range []string{"settings", "0", "-7", "+7", " 7", "7:1", "7.0"} {
		api := &featureSettingsAPI{t: t, level: map[string]any{}}
		p := newProtocolResource(t, "myrasec_tag_settings", domainTestClient(t, api))

		resp, err := p.server.ImportResourceState(context.Background(), &tfprotov5.ImportResourceStateRequest{TypeName: p.name, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		refused := false
		for _, diagnostic := range resp.Diagnostics {
			refused = refused || (diagnostic.Severity == tfprotov5.DiagnosticSeverityError && strings.Contains(diagnostic.Summary+diagnostic.Detail, "error parsing the tag ID"))
		}
		if !refused || len(resp.ImportedResources) != 0 {
			t.Errorf("the import ID %q was not refused: %v", id, resp.Diagnostics)
		}
	}
}

// TestFeatureSettingsCreateReadFails covers the read a create starts with when the API
// refuses it or fails. The create reports it, writes nothing and stores no resource: a write
// that does not know what the level stores would leave its feature settings behind.
func TestFeatureSettingsCreateReadFails(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
			t.Run(fmt.Sprintf("%s/%d", v.name, status), func(t *testing.T) {
				api := &featureSettingsAPI{t: t, enabled: true, level: map[string]any{"csp_nonce": true}, readStatus: status}
				run := newFeatureSettingsRun(t, v, api)

				diags := run.apply()
				if !diags.HasError() {
					t.Fatal("the create succeeded although the read of the level failed")
				}
				if summary := diags[0].Summary; !strings.HasPrefix(summary, "Error fetching") || !strings.Contains(summary, "settings") {
					t.Errorf("the error is not the one of the read: %s: %s", summary, diags[0].Detail)
				}
				if len(api.writes) != 0 {
					t.Errorf("the create wrote without the read: %v", api.writes)
				}
				if run.state != nil && run.state.ID != "" {
					t.Errorf("the failed create stored the resource %s", run.state.ID)
				}
				if !reflect.DeepEqual(api.level, map[string]any{"csp_nonce": true}) {
					t.Errorf("the level changed: %v", api.level)
				}
			})
		}
	}
}

// TestFeatureSettingsCreateReadCancelled covers a run that is cancelled while the create
// reads the level. The API holds its answer until the provider has given up the request, so a
// read that does not follow the context of the run never returns here in time.
func TestFeatureSettingsCreateReadCancelled(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		t.Run(v.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			api := &featureSettingsAPI{t: t, enabled: true, level: map[string]any{"csp_nonce": true}}
			reads := 0
			api.onRead = func(r *http.Request) {
				reads++
				cancel()
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("the read was not given up when the run was cancelled")
				}
			}
			run := newFeatureSettingsRun(t, v, api)

			state, diags := run.r.Apply(ctx, run.state, run.plan(), run.meta)
			if !diags.HasError() || !strings.Contains(diags[0].Detail, context.Canceled.Error()) {
				t.Fatalf("the create did not end with the cancelled run: %v", diags)
			}
			if reads != 1 {
				t.Errorf("reads of the level = %d, want 1", reads)
			}
			if len(api.writes) != 0 {
				t.Errorf("the cancelled create wrote: %v", api.writes)
			}
			if state != nil && state.ID != "" {
				t.Errorf("the cancelled create stored the resource %s", state.ID)
			}
		})
	}
}

// TestFeatureSettingsPayload covers the payload of an update and of a destroy without the
// plan around it: what is configured is sent, what is unset is only sent as null when the
// prior state lists it in available_attributes.
func TestFeatureSettingsPayload(t *testing.T) {
	builders := map[string]func(*schema.ResourceData, bool) (map[string]any, error){
		"subdomain": buildSettings,
		"tag":       buildTagSettings,
	}
	stored := func(names ...string) map[string]string {
		attributes := map[string]string{"available_attributes.#": "0"}
		for _, name := range names {
			attributes["available_attributes."+schemaHashString(name)] = name
		}
		attributes["available_attributes.#"] = schemaHashStringCount(len(names))
		return attributes
	}

	cases := []struct {
		name   string
		state  map[string]string
		config map[string]cty.Value
		clean  bool
		want   map[string]any
	}{
		{name: "unset and not stored", state: stored(), want: map[string]any{}},
		{name: "destroy of a level that stores none", state: stored(), clean: true, want: map[string]any{}},
		{
			name:  "unset and stored",
			state: stored("csp_nonce", "keep_image_metadata"),
			want:  map[string]any{"csp_nonce": nil, "keep_image_metadata": nil},
		},
		{
			name:  "destroy of a level that stores some",
			state: stored("authorization_caching", "csp_nonce_psk"),
			clean: true,
			want:  map[string]any{"authorization_caching": nil, "csp_nonce_psk": nil},
		},
		{
			name:  "configured",
			state: stored(),
			config: map[string]cty.Value{
				"authorization_caching":    cty.False,
				"csp_nonce":                cty.True,
				"csp_nonce_psk":            cty.StringVal("!placeholder-1!"),
				"ignore_jsessionid_cookie": cty.True,
				"keep_image_metadata":      cty.SetVal([]cty.Value{cty.StringVal("xmp")}),
			},
			want: map[string]any{
				"authorization_caching":    false,
				"csp_nonce":                true,
				"csp_nonce_psk":            "!placeholder-1!",
				"ignore_jsessionid_cookie": true,
				"keep_image_metadata":      []string{"xmp"},
			},
		},
		{
			name:   "empty list is a value",
			state:  stored(),
			config: map[string]cty.Value{"keep_image_metadata": cty.SetValEmpty(cty.String)},
			want:   map[string]any{"keep_image_metadata": []string{}},
		},
		{
			name:   "empty placeholder that is not stored",
			state:  stored(),
			config: map[string]cty.Value{"csp_nonce_psk": cty.StringVal("")},
			want:   map[string]any{},
		},
		{
			name:   "empty placeholder that is stored",
			state:  stored("csp_nonce_psk"),
			config: map[string]cty.Value{"csp_nonce_psk": cty.StringVal("")},
			want:   map[string]any{"csp_nonce_psk": nil},
		},
	}

	for _, v := range featureSettingsVariants() {
		for _, tc := range cases {
			t.Run(v.name+"/"+tc.name, func(t *testing.T) {
				attributes := map[string]string{}
				for name, value := range tc.state {
					attributes[name] = value
				}
				// buildSettings takes the value from the resource data and the decision
				// whether it is configured from the raw config, so both carry it.
				for name, value := range tc.config {
					switch {
					case value.Type() == cty.Bool:
						attributes[name] = map[bool]string{true: "true", false: "false"}[value.True()]
					case value.Type() == cty.String:
						attributes[name] = value.AsString()
					default:
						attributes[name+".#"] = schemaHashStringCount(value.LengthInt())
						for _, element := range value.AsValueSlice() {
							attributes[name+"."+schemaHashString(element.AsString())] = element.AsString()
						}
					}
				}
				payload, err := builders[v.name](configuredResourceData(v.resource(), attributes, tc.config), tc.clean)
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]any{}
				for _, name := range featureSettingNames {
					if value, named := payload[name]; named {
						got[name] = value
					}
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("feature settings in the payload = %#v, want %#v", got, tc.want)
				}
				// Every other setting is still named, as null when it is not configured.
				if value, named := payload["image_optimization"]; !named || value != nil {
					t.Errorf("image_optimization = %#v (named %t), want null", value, named)
				}
				// The one exception is the certificate and key pair: nothing here configures
				// or stores it, so the resource does not manage it and leaves it out.
				for _, name := range []string{settingsCertificate, settingsPrivateKey} {
					if value, named := payload[name]; named {
						t.Errorf("%s = %#v, want it left out", name, value)
					}
				}
			})
		}
	}
}

func schemaHashStringCount(n int) string {
	return map[int]string{0: "0", 1: "1", 2: "2", 3: "3"}[n]
}

// TestFeatureSettingsSchema checks the attributes of both resources and of both data
// sources and the validation of the configured values.
func TestFeatureSettingsSchema(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		r := v.resource()
		for _, name := range featureSettingNames {
			attribute := r.Schema[name]
			if attribute == nil || !attribute.Optional || attribute.Computed {
				t.Fatalf("%s: %s is not an optional attribute", v.name, name)
			}
			if attribute.Sensitive != (name == "csp_nonce_psk") {
				t.Errorf("%s: %s sensitive = %t", v.name, name, attribute.Sensitive)
			}
		}
		if err := r.InternalValidate(nil, true); err != nil {
			t.Errorf("%s: %v", v.name, err)
		}

		invalid := map[string]any{
			"keep_image_metadata": []any{"exif", "iptc"},
			"csp_nonce_psk":       "!Secret-Placeholder!",
		}
		for name, value := range invalid {
			config := map[string]any{name: value}
			for base, baseValue := range v.base {
				config[base] = baseValue
			}
			diags := r.Validate(terraform.NewResourceConfigRaw(config))
			if !diags.HasError() {
				t.Errorf("%s: an invalid %s is accepted", v.name, name)
			}
			for _, diagnostic := range diags {
				if strings.Contains(diagnostic.Summary+diagnostic.Detail, "Secret-Placeholder") {
					t.Errorf("%s: the validation error contains the placeholder: %s %s", v.name, diagnostic.Summary, diagnostic.Detail)
				}
			}
		}

		valid := map[string]any{"keep_image_metadata": []any{"exif", "icc", "xmp"}, "csp_nonce_psk": "!a_valid,place-holder1!"}
		for base, baseValue := range v.base {
			valid[base] = baseValue
		}
		if diags := r.Validate(terraform.NewResourceConfigRaw(valid)); diags.HasError() {
			t.Errorf("%s: valid values are refused: %v", v.name, diags)
		}
		valid["csp_nonce_psk"] = ""
		valid["keep_image_metadata"] = []any{}
		if diags := r.Validate(terraform.NewResourceConfigRaw(valid)); diags.HasError() {
			t.Errorf("%s: empty values are refused: %v", v.name, diags)
		}
	}

	for _, dataSource := range []*schema.Resource{dataSourceMyrasecSettings(), dataSourceMyrasecTagSettings()} {
		nested := dataSource.Schema["settings"].Elem.(*schema.Resource).Schema
		for _, name := range featureSettingNames {
			attribute := nested[name]
			if attribute == nil || !attribute.Computed {
				t.Fatalf("data source: %s is not a computed attribute", name)
			}
			if attribute.Sensitive != (name == "csp_nonce_psk") {
				t.Errorf("data source: %s sensitive = %t", name, attribute.Sensitive)
			}
		}
	}
}

// TestFeatureSettingsRefresh checks what a read puts into the state: the stored values with
// their names in available_attributes, nothing for a level that stores none. A placeholder
// the API sends in an unexpected shape is ignored without writing it to the log.
func TestFeatureSettingsRefresh(t *testing.T) {
	refreshes := map[string]func(*schema.ResourceData, map[string]any){
		"subdomain": func(d *schema.ResourceData, level map[string]any) {
			response := map[string]any{"domain": level}
			setSettingsData(d, &response, "ALL-1", 1)
		},
		"tag": func(d *schema.ResourceData, level map[string]any) {
			response := map[string]any{"settings": level}
			setTagSettingsData(d, &response, 7)
		},
	}

	for _, v := range featureSettingsVariants() {
		t.Run(v.name, func(t *testing.T) {
			d := v.resource().Data(&terraform.InstanceState{ID: "1"})
			refreshes[v.name](d, map[string]any{
				"authorization_caching":    false,
				"csp_nonce":                true,
				"csp_nonce_psk":            "!placeholder-1!",
				"ignore_jsessionid_cookie": true,
				"keep_image_metadata":      []any{},
				"only_https":               true,
			})
			available := d.Get("available_attributes").(*schema.Set)
			for _, name := range featureSettingNames {
				if !available.Contains(name) {
					t.Errorf("available_attributes misses %s", name)
				}
			}
			if d.Get("csp_nonce") != true || d.Get("csp_nonce_psk") != "!placeholder-1!" || d.Get("ignore_jsessionid_cookie") != true {
				t.Errorf("the stored values are not in the state: %v", d.State().Attributes)
			}

			d = v.resource().Data(&terraform.InstanceState{ID: "1"})
			refreshes[v.name](d, map[string]any{"only_https": true})
			available = d.Get("available_attributes").(*schema.Set)
			for _, name := range featureSettingNames {
				if available.Contains(name) {
					t.Errorf("available_attributes holds %s although the level does not store it", name)
				}
			}

			var logs bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(previous)
			d = v.resource().Data(&terraform.InstanceState{ID: "1"})
			refreshes[v.name](d, map[string]any{"csp_nonce_psk": []any{"!leaked-placeholder!"}, "only_https": "no boolean"})
			if !strings.Contains(logs.String(), "csp_nonce_psk") || !strings.Contains(logs.String(), "only_https") {
				t.Fatalf("the ignored values are not logged: %s", logs.String())
			}
			if strings.Contains(logs.String(), "leaked-placeholder") {
				t.Errorf("the log holds the placeholder: %s", logs.String())
			}
			// The level stores something: it stays listed, so it can be replaced or reset.
			if !d.Get("available_attributes").(*schema.Set).Contains("csp_nonce_psk") || d.Get("csp_nonce_psk") != "" {
				t.Errorf("the ignored placeholder is not listed without its value: %v", d.State().Attributes)
			}
		})
	}
}

// TestFeatureSettingsDataSources checks that both settings data sources expose the feature
// settings and that an answer without them reads as the zero values. The placeholder is
// never handed out: Terraform does not treat a value nested in a computed list as sensitive.
// An empty placeholder is no placeholder and must not read as a redacted one.
func TestFeatureSettingsDataSources(t *testing.T) {
	stored := map[string]any{
		"authorization_caching":    true,
		"csp_nonce":                true,
		"csp_nonce_psk":            "!placeholder-1!",
		"ignore_jsessionid_cookie": true,
		"keep_image_metadata":      []any{"exif", "xmp"},
	}
	emptied := maps.Clone(stored)
	emptied["csp_nonce_psk"] = ""
	for _, settings := range []map[string]any{stored, emptied, {}} {
		client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		cases := []struct {
			name       string
			dataSource *schema.Resource
			filter     map[string]any
		}{
			{"domain", dataSourceMyrasecSettings(), map[string]any{"subdomain_name": "ALL-1"}},
			{"tag", dataSourceMyrasecTagSettings(), map[string]any{"tag_id": 7}},
		}
		for _, tc := range cases {
			d := schema.TestResourceDataRaw(t, tc.dataSource.Schema, map[string]any{"filter": []any{tc.filter}})
			if diags := tc.dataSource.ReadContext(context.Background(), d, client); diags.HasError() {
				t.Fatalf("%s: %v", tc.name, diags)
			}
			isStored := len(settings) > 0
			for _, name := range []string{"authorization_caching", "csp_nonce", "ignore_jsessionid_cookie"} {
				if got := d.Get("settings.0." + name); got != isStored {
					t.Errorf("%s: %s = %#v, want %t", tc.name, name, got, isStored)
				}
			}
			wantPSK := ""
			if placeholder, _ := settings["csp_nonce_psk"].(string); placeholder != "" {
				wantPSK = redactedPrivateKey
			}
			if got := d.Get("settings.0.csp_nonce_psk"); got != wantPSK {
				t.Errorf("%s: csp_nonce_psk = %#v, want %q", tc.name, got, wantPSK)
			}
			if got := d.State().Attributes["settings.0.csp_nonce_psk"]; got != wantPSK {
				t.Errorf("%s: csp_nonce_psk in the state = %#v, want %q", tc.name, got, wantPSK)
			}
			for name, value := range d.State().Attributes {
				if strings.Contains(value, "placeholder-1") {
					t.Errorf("%s: %s holds the placeholder", tc.name, name)
				}
			}
			metadata := d.Get("settings.0.keep_image_metadata").(*schema.Set)
			if isStored != (metadata.Len() == 2 && metadata.Contains("exif") && metadata.Contains("xmp")) || (!isStored && metadata.Len() != 0) {
				t.Errorf("%s: keep_image_metadata = %v", tc.name, metadata.List())
			}
		}
	}
}

// TestFeatureSettingsRefusedUpdateOverTheProtocol runs a refused update the way Terraform
// does. The other tests call the functions of the resource and do not see what the SDK does
// with the state afterwards: it takes every set from the plan also when the update failed,
// available_attributes included. So only the settings that are no set keep their value.
// The refresh before the next plan rebuilds available_attributes. Once the refused settings
// left the configuration the next request names none of them.
func TestFeatureSettingsRefusedUpdateOverTheProtocol(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resource string
		level    map[string]any
	}{
		{"subdomain", "myrasec_settings", map[string]any{"subdomain_name": "ALL-1"}},
		{"tag", "myrasec_tag_settings", map[string]any{"tag_id": 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &featureSettingsAPI{t: t, level: map[string]any{}}
			p := newProtocolResource(t, tc.resource, domainTestClient(t, api))

			values := maps.Clone(tc.level)
			values["only_https"] = true
			none := tftypes.NewValue(p.schema.ValueType(), nil)
			config := p.object(values)
			state := p.apply(none, p.plan(none, config), config)

			// The API has the features switched off and refuses the whole request.
			values["only_https"] = false
			values["authorization_caching"] = true
			values["keep_image_metadata"] = []tftypes.Value{tftypes.NewValue(tftypes.String, "exif")}
			config = p.object(values)
			resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(p.plan(state, config)), Config: p.encode(config), PlannedPrivate: p.private,
			})
			if err != nil {
				t.Fatal(err)
			}
			refused := false
			for _, diagnostic := range resp.Diagnostics {
				refused = refused || (diagnostic.Severity == tfprotov5.DiagnosticSeverityError && strings.Contains(diagnostic.Detail, "Unknown attribute"))
			}
			if !refused {
				t.Fatalf("expected the refusal of the API, got %v", resp.Diagnostics)
			}
			state, err = resp.NewState.Unmarshal(p.schema.ValueType())
			if err != nil {
				t.Fatal(err)
			}
			p.private = resp.Private

			stored := p.attributes(state)
			if got := valueText(t, stored["only_https"]); got != "true" {
				t.Errorf("only_https after the refused update = %s, want the value before it", got)
			}
			if got := valueText(t, stored["authorization_caching"]); got == "true" {
				t.Error("the refused authorization_caching reached the state")
			}

			// The read resets the refused set the SDK took from the plan, on both levels. So
			// the next plan holds every refused change again.
			state = p.read(state)
			var metadata []tftypes.Value
			if refreshed := p.attributes(state)["keep_image_metadata"]; !refreshed.IsNull() {
				if err := refreshed.As(&metadata); err != nil {
					t.Fatal(err)
				}
			}
			if len(metadata) != 0 {
				t.Errorf("keep_image_metadata after the refresh = %v, want it without the refused value", metadata)
			}
			changed := p.changed(state, p.plan(state, config))
			for _, name := range []string{"authorization_caching", "keep_image_metadata", "only_https"} {
				if !slices.Contains(changed, name) {
					t.Errorf("the plan after the refused update does not change %s: %v", name, changed)
				}
			}

			delete(values, "authorization_caching")
			delete(values, "keep_image_metadata")
			config = p.object(values)
			state = p.apply(state, p.plan(state, config), config)
			if named := namedFeatureSettings(api.lastWrite()); len(named) != 0 {
				t.Errorf("the request after the refused update names %v", named)
			}
			if api.level["only_https"] != false {
				t.Errorf("only_https on the level = %v, want false", api.level["only_https"])
			}
			if names := p.changed(state, p.plan(state, config)); len(names) != 0 {
				t.Errorf("the plan after the apply still changes %v", names)
			}
		})
	}
}
