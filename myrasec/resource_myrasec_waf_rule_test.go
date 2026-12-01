package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// TestWAFRuleReadFlags pins the attributes the read copies from the API: the expiry date
// (unset dates become an empty string, set dates keep their offset) and the sync flag.
func TestWAFRuleReadFlags(t *testing.T) {
	for _, tc := range []struct {
		name       string
		expireDate any
		want       string
	}{
		{name: "unset expiry", expireDate: nil, want: ""},
		{name: "set expiry", expireDate: "2027-01-01T00:00:00+0100", want: "2027-01-01T00:00:00+01:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/domain/1/waf-rules" || r.URL.Query().Get("subDomain") != "www.example.com." {
					t.Errorf("unexpected request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
				}
				rule := map[string]any{
					"id": 7, "name": "rule", "direction": "in", "sort": 1, "sync": true,
					"processNext": false, "enabled": true, "ruleType": "domain", "subDomainName": "www.example.com.",
					"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z", "expireDate": tc.expireDate,
					"conditions": []any{}, "actions": []any{},
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{rule}})
			}))

			d := resourceMyrasecWAFRule().TestResourceData()
			d.SetId("7")
			for k, v := range map[string]any{"subdomain_name": "www.example.com", "domain_id": 1, "expire_date": "2020-01-01T00:00:00Z"} {
				if err := d.Set(k, v); err != nil {
					t.Fatal(err)
				}
			}
			if diags := resourceMyrasecWAFRuleRead(context.Background(), d, client); diags.HasError() {
				t.Fatal(diags)
			}
			if got := d.Get("expire_date"); got != tc.want {
				t.Errorf("expire_date = %q, want %q", got, tc.want)
			}
			if d.Get("sync") != true {
				t.Errorf("sync=%v, want true", d.Get("sync"))
			}
		})
	}
}

func TestBuildWAFRuleSendsFlags(t *testing.T) {
	d := resourceMyrasecWAFRule().TestResourceData()
	for k, v := range map[string]any{"subdomain_name": "www.example.com", "name": "rule", "direction": "in", "sync": true} {
		if err := d.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	rule, err := buildWAFRule(d)
	if err != nil {
		t.Fatal(err)
	}
	if !rule.Sync {
		t.Errorf("sync=%v, want true", rule.Sync)
	}
}

// TestWAFRuleReadGoneClearsID covers a rule that was deleted outside Terraform: the read drops
// it from the state without an error so the next apply recreates it.
func TestWAFRuleReadGoneClearsID(t *testing.T) {
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{}})
	}))

	d := resourceMyrasecWAFRule().TestResourceData()
	d.SetId("7")
	for k, v := range map[string]any{"subdomain_name": "www.example.com", "domain_id": 1} {
		if err := d.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if diags := resourceMyrasecWAFRuleRead(context.Background(), d, client); diags.HasError() {
		t.Fatal(diags)
	}
	if d.Id() != "" {
		t.Errorf("ID %q was kept for a rule the API no longer lists", d.Id())
	}
}

// TestTagWAFRuleImportMissing covers the import of a rule the API does not list: the import
// fails instead of creating a state entry for a rule that does not exist.
func TestTagWAFRuleImportMissing(t *testing.T) {
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/tags/5":
			_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{tagJSON(5)}})
		case "/tag/5/waf-rules":
			_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{}})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))

	r := resourceMyrasecTagWAFRule()
	d := r.TestResourceData()
	d.SetId("5:999")
	result, err := r.Importer.StateContext(context.Background(), d, client)
	if err == nil {
		t.Fatalf("import of a missing rule succeeded: %v", result)
	}
}

// TestWAFRuleUUID checks that the UUID the API assigns to a rule reaches the state of both
// rule resources and the lists of both rule data sources.
func TestWAFRuleUUID(t *testing.T) {
	const uuid = "0b5a3c1e-6d2f-4a8b-9c7d-1e2f3a4b5c6d"
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rule := map[string]any{
			"id": 7, "uuid": uuid, "name": "rule", "direction": "in", "sort": 1, "enabled": true,
			"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z",
			"conditions": []any{}, "actions": []any{},
		}
		switch r.URL.Path {
		case "/domains/1":
			accessResponse(w, []any{map[string]any{"id": 1, "name": "example.com"}})
		case "/tags/1":
			accessResponse(w, []any{map[string]any{"id": 1, "name": "tag", "type": "WAF"}})
		case "/domain/1/waf-rules":
			rule["ruleType"], rule["subDomainName"] = "domain", "ALL-1."
			accessResponse(w, []any{rule})
		case "/tag/1/waf-rules":
			rule["ruleType"], rule["tagId"] = "tag", 1
			accessResponse(w, []any{rule})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()

	domainRule := resourceMyrasecWAFRule().TestResourceData()
	domainRule.SetId("7")
	tagRule := resourceMyrasecTagWAFRule().TestResourceData()
	tagRule.SetId("7")
	for d, values := range map[*schema.ResourceData]map[string]any{
		domainRule: {"subdomain_name": "ALL-1", "domain_id": 1},
		tagRule:    {"tag_id": 1},
	} {
		for k, v := range values {
			if err := d.Set(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if diags := resourceMyrasecWAFRuleRead(ctx, domainRule, client); diags.HasError() {
		t.Fatal(diags)
	}
	if diags := resourceMyrasecTagWAFRuleRead(ctx, tagRule, client); diags.HasError() {
		t.Fatal(diags)
	}
	if domainRule.Id() != "7" || domainRule.Get("uuid") != uuid {
		t.Errorf("domain rule: id=%q uuid=%q", domainRule.Id(), domainRule.Get("uuid"))
	}
	if tagRule.Id() != "7" || tagRule.Get("uuid") != uuid {
		t.Errorf("tag rule: id=%q uuid=%q", tagRule.Id(), tagRule.Get("uuid"))
	}

	for name, tc := range map[string]struct {
		dataSource *schema.Resource
		filter     map[string]any
	}{
		"domain rules": {dataSourceMyrasecWAFRules(), map[string]any{"subdomain_name": "ALL-1"}},
		"tag rules":    {dataSourceMyrasecTagWAFRules(), map[string]any{"tag_id": 1}},
	} {
		d := schema.TestResourceDataRaw(t, tc.dataSource.Schema, map[string]any{"filter": []any{tc.filter}})
		if diags := tc.dataSource.ReadContext(ctx, d, client); diags.HasError() {
			t.Fatalf("%s: %v", name, diags)
		}
		if d.Get("waf_rules.#") != 1 || d.Get("waf_rules.0.uuid") != uuid {
			t.Errorf("%s: %v", name, d.State())
		}
	}
}
