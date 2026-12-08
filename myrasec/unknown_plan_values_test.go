package myrasec

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// planErrors plans the creation of an object from the configuration over the plugin protocol
// and returns the summaries and details of its errors.
func planErrors(t *testing.T, p *protocolResource, config tftypes.Value) []string {
	t.Helper()

	none := tftypes.NewValue(p.schema.ValueType(), nil)
	resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
		TypeName: p.name, PriorState: p.encode(none), ProposedNewState: p.encode(config), Config: p.encode(config),
	})
	if err != nil {
		t.Fatal(err)
	}
	var errs []string
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov5.DiagnosticSeverityError {
			errs = append(errs, d.Summary+": "+d.Detail)
		}
	}
	return errs
}

// listBlockValue builds the elements of a list block of the resource. Every attribute an
// element does not name is null.
func listBlockValue(p *protocolResource, block string, elements ...map[string]any) tftypes.Value {
	listType := p.schema.ValueType().(tftypes.Object).AttributeTypes[block].(tftypes.List)
	elementType := listType.ElementType.(tftypes.Object)

	values := make([]tftypes.Value, 0, len(elements))
	for _, element := range elements {
		attributes := map[string]tftypes.Value{}
		for name, attributeType := range elementType.AttributeTypes {
			attributes[name] = tftypes.NewValue(attributeType, element[name])
		}
		values = append(values, tftypes.NewValue(elementType, attributes))
	}

	return tftypes.NewValue(listType, values)
}

// TestPlanWithValuesNotKnownYet plans objects whose values come from a resource of the same
// run, which are not known in the plan. A check that needs such a value waits for the apply,
// which plans the object again once the value is known: the plan must not fail. A check of
// values that are known still fails the plan.
func TestPlanWithValuesNotKnownYet(t *testing.T) {
	t.Parallel()

	unknown := tftypes.UnknownValue
	// The domains of the reverse zone 192.0.2.0/24 are reversed, every other one is not.
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		search := r.URL.Query().Get("search")
		if strings.Contains(search, "in-addr.arpa") {
			accessResponse(w, []any{map[string]any{"id": 2, "name": "2.0.192.in-addr.arpa", "reversed": true}})
			return
		}
		accessResponse(w, []any{map[string]any{"id": 1, "name": "example.com", "reversed": false}})
	}))

	t.Run("DNS records", func(t *testing.T) {
		t.Parallel()
		p := newProtocolResource(t, "myrasec_dns_record", client)
		record := func(recordType string, value any) tftypes.Value {
			values := map[string]any{"domain_name": "example.com", "name": "www", "record_type": recordType, "value": value, "ttl": 300}
			if recordType == "MX" {
				values["priority"] = 10
			}
			return p.object(values)
		}

		for _, recordType := range []string{"A", "AAAA", "CNAME", "NS", "MX"} {
			if errs := planErrors(t, p, record(recordType, unknown)); len(errs) != 0 {
				t.Errorf("%s with a value not known yet: %v", recordType, errs)
			}
		}
		for recordType, value := range map[string]string{"A": "not-an-address", "AAAA": "192.0.2.1", "CNAME": "192.0.2.1", "MX": "not valid"} {
			if errs := planErrors(t, p, record(recordType, value)); len(errs) != 1 {
				t.Errorf("%s with the known value %q: %v, want one error", recordType, value, errs)
			}
		}
		for name, values := range map[string]map[string]any{
			// Read as an empty type it would be refused in a reversed domain.
			"a type": {"domain_name": "2.0.192.in-addr.arpa", "name": "10", "record_type": unknown, "value": "www.example.com.", "ttl": 300},
			// Read as an empty name the lookup finds a domain that is not reversed.
			"a domain": {"domain_name": unknown, "name": "10", "record_type": "PTR", "value": "www.example.com.", "ttl": 300},
		} {
			if errs := planErrors(t, p, p.object(values)); len(errs) != 0 {
				t.Errorf("%s not known yet: %v", name, errs)
			}
		}
		// A known value is checked without the domain.
		if errs := planErrors(t, p, p.object(map[string]any{"domain_name": unknown, "name": "www", "record_type": "A", "value": "not-an-address", "ttl": 300})); len(errs) != 1 {
			t.Errorf("a known address with a domain not known yet: %v, want one error", errs)
		}
	})

	for _, resource := range []string{"myrasec_waf_rule", "myrasec_tag_waf_rule"} {
		t.Run(resource, func(t *testing.T) {
			t.Parallel()
			p := newProtocolResource(t, resource, client)
			rule := func(conditions []map[string]any, actions []map[string]any, extra map[string]any) tftypes.Value {
				values := map[string]any{"name": "rule", "direction": "in", "sort": 1, "process_next": false}
				if resource == "myrasec_waf_rule" {
					values["subdomain_name"] = "www.example.com"
				} else {
					values["tag_id"] = 7
				}
				for name, value := range extra {
					values[name] = value
				}
				attributes := p.attributes(p.object(values))
				attributes["conditions"] = listBlockValue(p, "conditions", conditions...)
				attributes["actions"] = listBlockValue(p, "actions", actions...)
				return tftypes.NewValue(p.schema.ValueType(), attributes)
			}
			header := []map[string]any{{"matching_type": "EXACT", "name": "header", "key": unknown, "value": unknown}}
			url := []map[string]any{{"matching_type": "PREFIX", "name": "url", "value": "/path"}}

			for name, config := range map[string]tftypes.Value{
				"a condition key and value": rule(header, []map[string]any{{"type": "log"}}, nil),
				"the value of an action":    rule(url, []map[string]any{{"type": "remove_header", "value": unknown}}, nil),
				"the score of an action":    rule(url, []map[string]any{{"type": "score", "custom_key": "+", "value": unknown}}, nil),
				"the key of an action":      rule(url, []map[string]any{{"type": "origin_rate_limit", "custom_key": unknown, "value": "10"}}, nil),
				"the type of an action":     rule(url, []map[string]any{{"type": unknown, "value": "x"}}, nil),
				"the direction of the rule": rule(url, []map[string]any{{"type": "block"}}, map[string]any{"direction": unknown, "process_next": true}),
				"a condition key":           rule([]map[string]any{{"matching_type": "EXACT", "name": "header", "key": unknown, "value": "x"}}, []map[string]any{{"type": "log"}}, nil),
				"a score condition":         rule([]map[string]any{{"matching_type": "EXACT", "name": "score", "value": unknown}}, []map[string]any{{"type": "log"}}, nil),
				"a condition value":         rule([]map[string]any{{"matching_type": "EXACT", "name": "header", "key": "X-Test", "value": unknown}}, []map[string]any{{"type": "log"}}, nil),
			} {
				if errs := planErrors(t, p, config); len(errs) != 0 {
					t.Errorf("%s not known yet: %v", name, errs)
				}
			}

			for name, tc := range map[string]struct {
				config tftypes.Value
				want   string
			}{
				"an empty action value":                      {rule(url, []map[string]any{{"type": "remove_header", "value": ""}}, nil), "value is required for action remove_header"},
				"an empty condition key":                     {rule([]map[string]any{{"matching_type": "EXACT", "name": "header", "key": "", "value": "x"}}, []map[string]any{{"type": "log"}}, nil), "key is required for condition header"},
				"a score that is no number":                  {rule(url, []map[string]any{{"type": "score", "custom_key": "+", "value": "many"}}, nil), "score values has to be a number"},
				"an empty score condition":                   {rule([]map[string]any{{"matching_type": "EXACT", "name": "score", "value": ""}}, []map[string]any{{"type": "log"}}, nil), "value is required for condition score"},
				"a forbidden action":                         {rule(url, []map[string]any{{"type": "block"}}, map[string]any{"process_next": true}), "is not allowed when process_next is true"},
				"an empty value next to a key not known yet": {rule(url, []map[string]any{{"type": "origin_rate_limit", "custom_key": unknown, "value": ""}}, nil), "custom_key and value are required"},
				"an empty key next to a value not known yet": {rule([]map[string]any{{"matching_type": "EXACT", "name": "header", "key": "", "value": unknown}}, []map[string]any{{"type": "log"}}, nil), "key is required for condition header"},
			} {
				if errs := planErrors(t, p, tc.config); len(errs) != 1 || !strings.Contains(errs[0], tc.want) {
					t.Errorf("%s: %v, want %q", name, errs, tc.want)
				}
			}
		})
	}
}
