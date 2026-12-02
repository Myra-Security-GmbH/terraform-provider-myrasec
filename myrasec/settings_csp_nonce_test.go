package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/go-cty/cty"
	ctyjson "github.com/hashicorp/go-cty/cty/json"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

type cspNonceVectors struct {
	Pattern string `json:"pattern"`
	Valid   []struct {
		Value string `json:"value"`
	} `json:"valid"`
	Invalid []struct {
		Value string `json:"value"`
	} `json:"invalid"`
}

func loadCSPNonceVectors(t *testing.T) cspNonceVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/csp-nonce-psk-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors cspNonceVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Valid) == 0 || len(vectors.Invalid) == 0 {
		t.Fatal("the vectors file has no valid or no invalid values")
	}
	return vectors
}

func TestValidateCSPNoncePSKVectors(t *testing.T) {
	vectors := loadCSPNonceVectors(t)
	if vectors.Pattern != myrasec.CSPNoncePSKPattern {
		t.Fatalf("vectors pattern %q differs from the SDK pattern %q", vectors.Pattern, myrasec.CSPNoncePSKPattern)
	}
	for i, vector := range vectors.Valid {
		if _, errs := validateCSPNoncePSK(vector.Value, settingsCSPNoncePSK); len(errs) > 0 {
			t.Errorf("valid vector %d refused: %v", i, errs)
		}
	}
	for i, vector := range vectors.Invalid {
		_, errs := validateCSPNoncePSK(vector.Value, settingsCSPNoncePSK)
		if len(errs) != 1 {
			t.Errorf("invalid vector %d accepted", i)
			continue
		}
		message := errs[0].Error()
		if !strings.Contains(message, settingsCSPNoncePSK) {
			t.Errorf("invalid vector %d: error does not name the attribute: %s", i, message)
		}
		if vector.Value != "" && strings.Contains(message, vector.Value) {
			t.Errorf("invalid vector %d: error contains the value", i)
		}
	}
	if _, errs := validateCSPNoncePSK(1, settingsCSPNoncePSK); len(errs) != 1 {
		t.Error("a non-string value was accepted")
	}
}

func TestCSPNonceSchema(t *testing.T) {
	resource := resourceMyrasecSettings().Schema
	if s := resource[settingsCSPNonce]; s == nil || s.Type != schema.TypeBool || !s.Optional || s.Computed {
		t.Errorf("resource csp_nonce schema = %#v", s)
	}
	if s := resource[settingsCSPNoncePSK]; s == nil || s.Type != schema.TypeString || !s.Optional || s.Computed || !s.Sensitive || s.ValidateFunc == nil {
		t.Errorf("resource csp_nonce_psk schema = %#v", s)
	}
	data := dataSourceMyrasecSettings().Schema["settings"].Elem.(*schema.Resource).Schema
	if s := data[settingsCSPNonce]; s == nil || s.Type != schema.TypeBool || !s.Computed {
		t.Errorf("data source csp_nonce schema = %#v", s)
	}
	if s := data[settingsCSPNoncePSK]; s == nil || s.Type != schema.TypeString || !s.Computed || !s.Sensitive {
		t.Errorf("data source csp_nonce_psk schema = %#v", s)
	}
}

func TestBuildSettingsPayloadCSPNonce(t *testing.T) {
	const psk = "!vectors,valid-example-0002!"
	tests := []struct {
		name       string
		attributes map[string]string
		config     map[string]cty.Value
		clean      bool
		want       map[string]any
	}{
		{
			name: "not configured and not tracked",
			want: map[string]any{},
		},
		{
			name:       "both configured",
			attributes: map[string]string{settingsCSPNonce: "true", settingsCSPNoncePSK: psk},
			config:     map[string]cty.Value{settingsCSPNonce: cty.True, settingsCSPNoncePSK: cty.StringVal(psk)},
			want:       map[string]any{settingsCSPNonce: true, settingsCSPNoncePSK: psk},
		},
		{
			name:       "explicit false",
			attributes: map[string]string{settingsCSPNonce: "false"},
			config:     map[string]cty.Value{settingsCSPNonce: cty.False},
			want:       map[string]any{settingsCSPNonce: false},
		},
		{
			name:       "only the PSK configured",
			attributes: map[string]string{settingsCSPNoncePSK: psk},
			config:     map[string]cty.Value{settingsCSPNoncePSK: cty.StringVal(psk)},
			want:       map[string]any{settingsCSPNoncePSK: psk},
		},
		{
			name:       "removed from the configuration",
			attributes: map[string]string{"available_attributes.#": "2", "available_attributes.0": settingsCSPNonce, "available_attributes.1": settingsCSPNoncePSK},
			want:       map[string]any{settingsCSPNonce: nil, settingsCSPNoncePSK: nil},
		},
		{
			name:       "destroy of tracked settings",
			attributes: map[string]string{settingsCSPNonce: "true", "available_attributes.#": "1", "available_attributes.0": settingsCSPNonce},
			clean:      true,
			want:       map[string]any{settingsCSPNonce: nil},
		},
		{
			name:  "destroy of untracked settings",
			clean: true,
			want:  map[string]any{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attributes := map[string]string{"subdomain_name": "www.example.test"}
			for k, v := range tt.attributes {
				attributes[k] = v
			}
			config := map[string]cty.Value{"subdomain_name": cty.StringVal("www.example.test")}
			for k, v := range tt.config {
				config[k] = v
			}
			payload, err := buildSettings(configuredResourceData(resourceMyrasecSettings(), attributes, config), tt.clean)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
				want, wantPresent := tt.want[name]
				got, present := payload[name]
				if present != wantPresent || got != want {
					t.Errorf("%s = %#v (present %v), want %#v (present %v)", name, got, present, want, wantPresent)
				}
			}
		})
	}
}

func TestSetSettingsDataCSPNonce(t *testing.T) {
	const psk = "!vectors,valid-example-0002!"
	tests := []struct {
		name        string
		domain      map[string]any
		parent      map[string]any
		wantNonce   any
		wantPSK     string
		wantTracked []string
	}{
		{
			name:      "inherited values only",
			domain:    map[string]any{"only_https": true},
			parent:    map[string]any{settingsCSPNonce: true, settingsCSPNoncePSK: psk},
			wantNonce: false,
		},
		{
			name:        "explicit values on the level",
			domain:      map[string]any{settingsCSPNonce: false, settingsCSPNoncePSK: psk},
			parent:      map[string]any{settingsCSPNonce: true},
			wantNonce:   false,
			wantPSK:     psk,
			wantTracked: []string{settingsCSPNonce, settingsCSPNoncePSK},
		},
		{
			name:      "feature not offered by the API",
			domain:    map[string]any{"only_https": true},
			wantNonce: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := resourceMyrasecSettings().Data(&terraform.InstanceState{ID: "1"})
			response := map[string]any{"domain": tt.domain, "parent": tt.parent}
			setSettingsData(d, &response, "www.example.test", 1)
			if got := d.Get(settingsCSPNonce); got != tt.wantNonce {
				t.Errorf("csp_nonce = %#v, want %#v", got, tt.wantNonce)
			}
			if got := d.Get(settingsCSPNoncePSK); got != tt.wantPSK {
				t.Errorf("csp_nonce_psk = %#v, want %#v", got, tt.wantPSK)
			}
			tracked := d.Get("available_attributes").(*schema.Set)
			for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
				want := false
				for _, w := range tt.wantTracked {
					want = want || w == name
				}
				if tracked.Contains(name) != want {
					t.Errorf("available_attributes contains %s = %v, want %v", name, tracked.Contains(name), want)
				}
			}
		})
	}
}

func TestSettingsCSPNoncePlanApplyRefresh(t *testing.T) {
	const psk = "!vectors-valid-example-0001-long-form!"
	const rotated = "!vectors,valid-example-0002!"
	r := resourceMyrasecSettings()
	ctx := context.Background()
	remote := map[string]any{}
	var payload map[string]any
	apply := func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		var err error
		payload, err = buildSettings(d, false)
		if err != nil {
			return diag.FromErr(err)
		}
		for name, value := range payload {
			if value == nil {
				delete(remote, name)
			} else {
				remote[name] = value
			}
		}
		wireBytes, _ := json.Marshal(remote)
		var wire map[string]any
		if err := json.Unmarshal(wireBytes, &wire); err != nil {
			return diag.FromErr(err)
		}
		d.SetId("1")
		response := map[string]any{"domain": wire, "parent": map[string]any{settingsCSPNonce: true, settingsCSPNoncePSK: "!inherited-example!"}}
		setSettingsData(d, &response, "www.example.test", 1)
		return nil
	}
	r.CreateContext = apply
	r.UpdateContext = apply
	r.ReadContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics { return nil }

	config := map[string]any{"subdomain_name": "www.example.test", "only_https": true}
	var state *terraform.InstanceState
	plan := func() *terraform.InstanceDiff {
		t.Helper()
		rawBytes, _ := json.Marshal(config)
		var raw ctyjson.SimpleJSONValue
		if err := raw.UnmarshalJSON(rawBytes); err != nil {
			t.Fatal(err)
		}
		value, err := r.CoreConfigSchema().CoerceValue(raw.Value)
		if err != nil {
			t.Fatal(err)
		}
		if state == nil {
			state = &terraform.InstanceState{}
		}
		state.RawConfig = value
		diff, err := r.Diff(ctx, state, terraform.NewResourceConfigRaw(config), nil)
		if err != nil {
			t.Fatal(err)
		}
		return diff
	}
	runApply := func() {
		t.Helper()
		diff := plan()
		if diff == nil || diff.Empty() {
			t.Fatal("expected a planned change")
		}
		var diagnostics diag.Diagnostics
		state, diagnostics = r.Apply(ctx, state, diff, nil)
		if diagnostics.HasError() {
			t.Fatal(diagnostics)
		}
	}
	converges := func() {
		t.Helper()
		if diff := plan(); diff != nil && !diff.Empty() {
			t.Fatalf("plan did not converge: %#v", diff.Attributes)
		}
	}
	cspPayload := func() map[string]any {
		got := map[string]any{}
		for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
			if value, ok := payload[name]; ok {
				got[name] = value
			}
		}
		return got
	}
	assertPayload := func(want map[string]any) {
		t.Helper()
		got := cspPayload()
		if len(got) != len(want) {
			t.Fatalf("CSP payload = %#v, want %#v", got, want)
		}
		for name, value := range want {
			if got[name] != value {
				t.Fatalf("CSP payload = %#v, want %#v", got, want)
			}
		}
	}

	runApply()
	assertPayload(map[string]any{})
	converges()

	config[settingsCSPNonce] = true
	config[settingsCSPNoncePSK] = psk
	runApply()
	assertPayload(map[string]any{settingsCSPNonce: true, settingsCSPNoncePSK: psk})
	converges()

	config[settingsCSPNoncePSK] = rotated
	diff := plan()
	if len(diff.Attributes) != 1 || diff.Attributes[settingsCSPNoncePSK] == nil {
		t.Fatalf("rotation planned more than the PSK: %#v", diff.Attributes)
	}
	if !diff.Attributes[settingsCSPNoncePSK].Sensitive {
		t.Error("the planned PSK change is not marked sensitive")
	}
	runApply()
	assertPayload(map[string]any{settingsCSPNonce: true, settingsCSPNoncePSK: rotated})
	if remote["only_https"] != true || remote[settingsCSPNoncePSK] != rotated {
		t.Fatalf("remote after rotation = %#v", remote)
	}
	converges()

	config[settingsCSPNonce] = false
	delete(config, settingsCSPNoncePSK)
	runApply()
	assertPayload(map[string]any{settingsCSPNonce: false, settingsCSPNoncePSK: nil})
	if _, ok := remote[settingsCSPNoncePSK]; ok || remote[settingsCSPNonce] != false {
		t.Fatalf("remote after switching off = %#v", remote)
	}
	converges()

	delete(config, settingsCSPNonce)
	runApply()
	assertPayload(map[string]any{settingsCSPNonce: nil})
	if _, ok := remote[settingsCSPNonce]; ok {
		t.Fatalf("override kept after removal: %#v", remote)
	}
	converges()
	if state.Attributes[settingsCSPNoncePSK] != "" {
		t.Fatalf("inherited PSK materialised in state: %#v", state.Attributes)
	}
}

func TestSettingsDataSourceCSPNonce(t *testing.T) {
	const psk = "!vectors,valid-example-0002!"
	tests := []struct {
		name      string
		settings  map[string]any
		wantNonce bool
		wantPSK   string
	}{
		{"values present", map[string]any{"only_https": true, settingsCSPNonce: true, settingsCSPNoncePSK: psk}, true, psk},
		{"values absent", map[string]any{"only_https": true}, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/domains/1":
					accessResponse(w, []any{map[string]any{"id": 1, "name": "example.com"}})
				case "/domain/1/ALL-1/settings":
					_ = json.NewEncoder(w).Encode(tt.settings)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			dataSource := dataSourceMyrasecSettings()
			d := schema.TestResourceDataRaw(t, dataSource.Schema, map[string]any{"filter": []any{map[string]any{"subdomain_name": "ALL-1"}}})
			if diags := dataSource.ReadContext(context.Background(), d, client); diags.HasError() {
				t.Fatal(diags)
			}
			if got := d.Get("settings.0." + settingsCSPNonce); got != tt.wantNonce {
				t.Errorf("csp_nonce = %#v, want %#v", got, tt.wantNonce)
			}
			if got := d.Get("settings.0." + settingsCSPNoncePSK); got != tt.wantPSK {
				t.Errorf("csp_nonce_psk = %#v, want %#v", got, tt.wantPSK)
			}
		})
	}
}

func TestSetTagSettingsDataSkipsSubdomainOnlySettings(t *testing.T) {
	d := resourceMyrasecTagSettings().Data(&terraform.InstanceState{ID: "1"})
	response := map[string]any{"settings": map[string]any{"only_https": true, settingsCSPNonce: true, settingsCSPNoncePSK: "!vectors,valid-example-0002!"}}
	setTagSettingsData(d, &response, 1)
	tracked := d.Get("available_attributes").(*schema.Set)
	if !tracked.Contains("only_https") {
		t.Errorf("available_attributes = %v, want only_https", tracked.List())
	}
	for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
		if tracked.Contains(name) {
			t.Errorf("available_attributes tracks %s, which the tag settings resource has no attribute for", name)
		}
	}
}

type cspNonceSettingsServer struct {
	t      *testing.T
	domain map[string]any
	parent map[string]any
	writes []map[string]any
}

func (s *cspNonceSettingsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path != "/domain/1/ALL-1/settings" {
		s.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"domain": s.domain, "parent": s.parent})
	case http.MethodPost:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			s.t.Errorf("update body: %v", err)
		}
		s.writes = append(s.writes, body)
		for name, value := range body {
			if value == nil {
				delete(s.domain, name)
			} else {
				s.domain[name] = value
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{map[string]any{}}})
	default:
		s.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

func TestSettingsCSPNonceImportUpdateDestroy(t *testing.T) {
	const psk = "!vectors,valid-example-0002!"
	tests := []struct {
		name     string
		domain   map[string]any
		explicit bool
	}{
		{"explicit values on the level", map[string]any{"only_https": true, settingsCSPNonce: true, settingsCSPNoncePSK: psk}, true},
		{"inherited values only", map[string]any{"only_https": true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &cspNonceSettingsServer{t: t, domain: tt.domain, parent: map[string]any{settingsCSPNonce: true, settingsCSPNoncePSK: psk}}
			client := domainTestClient(t, srv)
			r := resourceMyrasecSettings()
			ctx := context.Background()

			imported := r.Data(&terraform.InstanceState{ID: "ALL-1"})
			if diags := resourceMyrasecSettingsRead(ctx, imported, client); diags.HasError() {
				t.Fatal(diags)
			}
			if got := imported.Get("available_attributes").(*schema.Set).Contains(settingsCSPNoncePSK); got != tt.explicit {
				t.Fatalf("imported available_attributes tracks the PSK = %v, want %v", got, tt.explicit)
			}
			cleanPayload, err := buildSettings(imported, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
				if value, ok := cleanPayload[name]; ok != tt.explicit || value != nil {
					t.Errorf("destroy right after the import sends %s = %#v (present %v), want present %v as null", name, value, ok, tt.explicit)
				}
			}

			config := map[string]any{"subdomain_name": "ALL-1", "only_https": true}
			state := imported.State()
			rawBytes, _ := json.Marshal(config)
			var raw ctyjson.SimpleJSONValue
			if err := raw.UnmarshalJSON(rawBytes); err != nil {
				t.Fatal(err)
			}
			value, err := r.CoreConfigSchema().CoerceValue(raw.Value)
			if err != nil {
				t.Fatal(err)
			}
			state.RawConfig = value
			diff, err := r.Diff(ctx, state, terraform.NewResourceConfigRaw(config), client)
			if err != nil {
				t.Fatal(err)
			}
			if diff != nil && !diff.Empty() {
				var diags diag.Diagnostics
				state, diags = r.Apply(ctx, state, diff, client)
				if diags.HasError() {
					t.Fatal(diags)
				}
			}
			if tt.explicit {
				if len(srv.writes) != 1 {
					t.Fatalf("updates = %d, want 1", len(srv.writes))
				}
				for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
					if value, ok := srv.writes[0][name]; !ok || value != nil {
						t.Errorf("update after removal sends %s = %#v (present %v), want null", name, value, ok)
					}
				}
			} else if len(srv.writes) != 0 {
				t.Fatalf("inherited values planned an update: %#v", srv.writes)
			}

			srv.domain[settingsCSPNonce] = true
			state.RawConfig = cty.NullVal(r.CoreConfigSchema().ImpliedType())
			writes := len(srv.writes)
			if _, diags := r.Apply(ctx, state, &terraform.InstanceDiff{Destroy: true}, client); diags.HasError() {
				t.Fatal(diags)
			}
			if len(srv.writes) != writes+1 {
				t.Fatalf("destroy writes = %d, want 1", len(srv.writes)-writes)
			}
			for _, name := range []string{settingsCSPNonce, settingsCSPNoncePSK} {
				if _, ok := srv.writes[writes][name]; ok {
					t.Errorf("destroy of untracked settings sends %s", name)
				}
			}
		})
	}
}
