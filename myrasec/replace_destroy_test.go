package myrasec

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// replaceDestroyAPI answers every request of a destroy with an empty success and records the
// requests that write, with their body.
type replaceDestroyAPI struct {
	mu     sync.Mutex
	writes []string
}

func (a *replaceDestroyAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	// The lookup of a domain by its name: the old domain has the ID 1, the new one 2.
	if r.Method == http.MethodGet && r.URL.Path == "/domains" {
		search := r.URL.Query().Get("search")
		id := 1
		if strings.Contains(search, "example.net") {
			id = 2
		}
		accessResponse(w, []any{map[string]any{"id": id, "name": strings.TrimSuffix(search, ".")}})
		return
	}
	if r.Method != http.MethodGet {
		a.mu.Lock()
		a.writes = append(a.writes, r.Method+" "+r.URL.Path+" "+string(body))
		a.mu.Unlock()
	}
	// The reset of settings answers with the settings it wrote.
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/settings") {
		accessResponse(w, []any{map[string]any{}})
		return
	}
	accessResponse(w, []any{})
}

func (a *replaceDestroyAPI) sent() []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	return append([]string(nil), a.writes...)
}

// TestReplaceDestroysTheOldObject runs the destroy of a replacement over the plugin protocol.
// Like Terraform it plans the new object on the other subdomain or domain with a null prior
// state, then destroys the old object with the prior state and the private data of that plan.
// For an attribute with a state function the plugin SDK reads the new value from the private
// data. The states of the domain level objects hold no domain ID, so their domain is looked up
// by its name.
// The destroy must still reach the old subdomain or domain: a destroy that reached the new one
// would leave the old object in place. For the settings it would reset the new subdomain.
func TestReplaceDestroysTheOldObject(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		resource string
		// key is the attribute that moves, from the old to the new value
		key      string
		old, new string
		values   map[string]any
	}{
		{resource: "myrasec_settings", key: "subdomain_name", old: "www.example.com", new: "shop.example.com", values: map[string]any{"proxy_connect_timeout": 45}},
		{resource: "myrasec_cache_setting", key: "subdomain_name", old: "www.example.com", new: "shop.example.com", values: map[string]any{"type": "prefix", "path": "/assets", "ttl": 300, "not_found_ttl": 60, "sort": 1}},
		{resource: "myrasec_redirect", key: "subdomain_name", old: "www.example.com", new: "shop.example.com", values: map[string]any{"type": "permanent", "matching_type": "exact", "source": "/old", "destination": "/new", "sort": 1}},
		{resource: "myrasec_maintenance", key: "subdomain_name", old: "www.example.com", new: "shop.example.com", values: map[string]any{"start": "2030-01-01T00:00:00+00:00", "end": "2030-01-02T00:00:00+00:00", "content": "<html></html>"}},
		{resource: "myrasec_ip_filter", key: "subdomain_name", old: "www.example.com", new: "shop.example.com", values: map[string]any{"type": "BLACKLIST", "value": "192.0.2.10/32"}},
		{resource: "myrasec_error_page", key: "subdomain_name", old: "www.example.com", new: "shop.example.com", values: map[string]any{"error_code": 404, "content": "<html></html>"}},
		{resource: "myrasec_dns_record", key: "domain_name", old: "example.com", new: "example.net", values: map[string]any{"name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300}},
		{resource: "myrasec_maintenance_template", key: "domain_name", old: "example.com", new: "example.net", values: map[string]any{"name": "Back soon", "content": "<html></html>"}},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			t.Parallel()
			api := &replaceDestroyAPI{}
			p := newProtocolResource(t, tc.resource, domainTestClient(t, api))

			values := map[string]any{tc.key: tc.old}
			for name, value := range tc.values {
				values[name] = value
			}
			config := p.object(values)
			stateValues := map[string]any{"id": "7"}
			if strings.Contains(tc.key, "subdomain") {
				stateValues["domain_id"] = 1
			}
			for name, value := range values {
				stateValues[name] = value
			}
			prior := p.proposed(p.object(stateValues), config)

			values[tc.key] = tc.new
			moved := p.object(values)
			replace, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(prior), ProposedNewState: p.encode(p.proposed(prior, moved)), Config: p.encode(moved),
			})
			if err != nil || len(replace.Diagnostics) != 0 {
				t.Fatalf("plan: %v %v", err, replace.Diagnostics)
			}
			if !requiresReplaceOf(replace.RequiresReplace, tc.key) {
				t.Fatalf("the move of %s does not replace the resource: %v", tc.key, replace.RequiresReplace)
			}
			none := tftypes.NewValue(p.schema.ValueType(), nil)
			plan, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(none), ProposedNewState: p.encode(moved), Config: p.encode(moved),
			})
			if err != nil || len(plan.Diagnostics) != 0 {
				t.Fatalf("plan of the new object: %v %v", err, plan.Diagnostics)
			}

			resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(prior), PlannedState: p.encode(none), Config: p.encode(none), PlannedPrivate: plan.PlannedPrivate,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov5.DiagnosticSeverityError {
					t.Fatalf("the destroy failed: %s: %s", d.Summary, d.Detail)
				}
			}

			writes := api.sent()
			if len(writes) == 0 {
				t.Fatal("the destroy sent no request")
			}
			for _, write := range writes {
				if strings.Contains(write, tc.new) || strings.Contains(write, "/2/") || (strings.Contains(tc.key, "subdomain") && !strings.Contains(write, tc.old) && !strings.Contains(write, "/domain/1/")) {
					t.Errorf("request %q, want the old %s %s", write, tc.key, tc.old)
				}
			}
		})
	}
}

// TestStoredValues pins that the stored values come from the prior state and that a resource
// data without one falls back to d.Get.
func TestStoredValues(t *testing.T) {
	t.Parallel()

	r := resourceMyrasecSSLCertificate()
	state := &terraform.InstanceState{ID: "7", Attributes: map[string]string{"id": "7", "domain_name": "example.com", "subdomains.#": "1", "subdomains.0": "www.example.com"}}
	state.RawState = cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("7"), "domain_name": cty.StringVal("example.com"), "subdomains": cty.SetVal([]cty.Value{cty.StringVal("www.example.com")})})
	diff := &terraform.InstanceDiff{Destroy: true, Attributes: map[string]*terraform.ResourceAttrDiff{
		"domain_name":        {NewExtra: "example.net"},
		"subdomains.#":       {NewExtra: 1},
		"subdomains.1234567": {New: "shop.example.net", NewExtra: "SHOP.example.net"},
	}}
	d, err := schema.InternalMap(r.SchemaMap()).Data(state, diff)
	if err != nil {
		t.Fatal(err)
	}
	if got := storedString(d, "domain_name"); got != "example.com" {
		t.Errorf("storedString = %q, want example.com", got)
	}
	if got := storedStrings(d, "subdomains"); len(got) != 1 || got[0] != "www.example.com" {
		t.Errorf("storedStrings = %v, want [www.example.com]", got)
	}

	plain := r.TestResourceData()
	_ = plain.Set("domain_name", "example.org")
	_ = plain.Set("subdomains", []any{"api.example.org"})
	if got := storedString(plain, "domain_name"); got != "example.org" {
		t.Errorf("storedString without a state = %q, want example.org", got)
	}
	if got := storedStrings(plain, "subdomains"); len(got) != 1 || got[0] != "api.example.org" {
		t.Errorf("storedStrings without a state = %v, want [api.example.org]", got)
	}
}

// requiresReplaceOf reports whether the plan replaces the resource because of the attribute
func requiresReplaceOf(paths []*tftypes.AttributePath, key string) bool {
	for _, path := range paths {
		if path.Equal(tftypes.NewAttributePath().WithAttributeName(key)) {
			return true
		}
	}
	return false
}
