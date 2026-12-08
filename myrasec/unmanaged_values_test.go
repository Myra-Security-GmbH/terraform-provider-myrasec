package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// objectAPI stands in for the API routes of one object. A write takes over the submitted
// attributes. Like the API it falls back to a default for the attributes listed in resets
// when a write leaves them out (nil removes the value), which is how a value gets lost that
// the provider does not send back.
type objectAPI struct {
	t          *testing.T
	path       string
	createPath string
	object     map[string]any
	lookups    map[string][]any
	resets     map[string]any
	// createIgnores are the attributes a create does not read
	createIgnores []string
	failUpdate    bool
	writes        []map[string]any
}

func (a *objectAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if list, ok := a.lookups[r.URL.Path]; ok && r.Method == http.MethodGet {
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			list = []any{}
		}
		accessResponse(w, list)
		return
	}

	switch {
	case r.Method == http.MethodGet && r.URL.Path == a.path:
	case r.Method == http.MethodPut && r.URL.Path == a.path:
		body := accessRequest(a.t, r)
		a.writes = append(a.writes, body)
		if a.failUpdate {
			accessError(w, http.StatusInternalServerError, "update refused")
			return
		}
		a.store(body, nil)
	case r.Method == http.MethodPost && a.createPath != "" && r.URL.Path == a.createPath:
		body := accessRequest(a.t, r)
		a.writes = append(a.writes, body)
		a.store(body, a.createIgnores)
	default:
		a.t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		http.NotFound(w, r)
		return
	}

	accessResponse(w, []any{a.object})
}

// store takes over a write. The attributes in ignored stay as they are, whatever was sent.
func (a *objectAPI) store(body map[string]any, ignored []string) {
	for name, value := range body {
		if !slices.Contains(ignored, name) {
			a.object[name] = value
		}
	}
	for name, fallback := range a.resets {
		if _, sent := body[name]; sent || slices.Contains(ignored, name) {
			continue
		}
		if fallback == nil {
			delete(a.object, name)
		} else {
			a.object[name] = fallback
		}
	}
}

// protocolResource drives a resource through the provider protocol the way Terraform does.
// The plan of the SDK works on three separate values: the configuration, the prior state and
// the merge of both that Terraform proposes. The apply plans a second time from the planned
// state. A test that calls the functions of the resource directly sees neither.
type protocolResource struct {
	t       *testing.T
	server  *schema.GRPCProviderServer
	name    string
	schema  *tfprotov5.Schema
	private []byte
	// warnings holds the summaries of the warnings the last step returned
	warnings []string
}

func newProtocolResource(t *testing.T, name string, client *myrasec.API) *protocolResource {
	t.Helper()

	// The stand-in APIs of the tests that use this helper do not know the request for the
	// user of the credentials, which the guard against an unknown API base URL sends before
	// a destroy and after a read that drops the resource. The guard has tests of its own:
	// here the base URL of the client counts as known, like after a probe the API answered.
	provider, guard := newProvider()
	guard.know(client)
	provider.SetMeta(client)
	server := schema.NewGRPCProviderServer(provider)

	schemas, err := server.GetProviderSchema(context.Background(), &tfprotov5.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("reading the provider schema failed: %v", err)
	}
	resourceSchema, ok := schemas.ResourceSchemas[name]
	if !ok {
		t.Fatalf("the provider has no resource %s", name)
	}

	return &protocolResource{t: t, server: server, name: name, schema: resourceSchema}
}

// object builds a value of the resource. An attribute that is missing in values is null and
// a missing list or set block is empty, which is what Terraform sends for a configuration
// without them.
func (p *protocolResource) object(values map[string]any) tftypes.Value {
	p.t.Helper()

	typ := p.schema.ValueType().(tftypes.Object)
	attributes := make(map[string]tftypes.Value, len(typ.AttributeTypes))
	for name, attributeType := range typ.AttributeTypes {
		attributes[name] = tftypes.NewValue(attributeType, nil)
	}
	for _, block := range p.schema.Block.BlockTypes {
		if block.Nesting == tfprotov5.SchemaNestedBlockNestingModeList || block.Nesting == tfprotov5.SchemaNestedBlockNestingModeSet {
			attributes[block.TypeName] = tftypes.NewValue(typ.AttributeTypes[block.TypeName], []tftypes.Value{})
		}
	}
	for name, value := range values {
		attributeType, ok := typ.AttributeTypes[name]
		if !ok {
			p.t.Fatalf("%s has no attribute %s", p.name, name)
		}
		attributes[name] = tftypes.NewValue(attributeType, value)
	}

	return tftypes.NewValue(typ, attributes)
}

// attributes returns the attributes of a value of the resource. The map is a copy: As hands
// out the map the value itself holds, so a change to it would change the value as well.
func (p *protocolResource) attributes(value tftypes.Value) map[string]tftypes.Value {
	p.t.Helper()

	attributes := map[string]tftypes.Value{}
	if err := value.As(&attributes); err != nil {
		p.t.Fatalf("reading a value of %s failed: %v", p.name, err)
	}

	return maps.Clone(attributes)
}

// proposed stands in for the merge Terraform does before it asks for a plan: the values of
// the configuration plus the prior value for every computed attribute the configuration
// leaves out.
func (p *protocolResource) proposed(prior, config tftypes.Value) tftypes.Value {
	p.t.Helper()

	if prior.IsNull() {
		return config
	}

	priorValues, proposedValues := p.attributes(prior), p.attributes(config)
	for _, attribute := range p.schema.Block.Attributes {
		if attribute.Computed && proposedValues[attribute.Name].IsNull() {
			proposedValues[attribute.Name] = priorValues[attribute.Name]
		}
	}

	return tftypes.NewValue(p.schema.ValueType(), proposedValues)
}

// ignoring stands in for ignore_changes. Terraform replaces the listed attributes of the
// configuration with their prior values before it asks for a plan. The apply still gets the
// configuration as it is written.
func (p *protocolResource) ignoring(config, prior tftypes.Value, names []string) tftypes.Value {
	p.t.Helper()

	if len(names) == 0 || prior.IsNull() {
		return config
	}

	priorValues, values := p.attributes(prior), p.attributes(config)
	for _, name := range names {
		values[name] = priorValues[name]
	}

	return tftypes.NewValue(p.schema.ValueType(), values)
}

func (p *protocolResource) encode(value tftypes.Value) *tfprotov5.DynamicValue {
	p.t.Helper()

	encoded, err := tfprotov5.NewDynamicValue(p.schema.ValueType(), value)
	if err != nil {
		p.t.Fatalf("encoding a value of %s failed: %v", p.name, err)
	}

	return &encoded
}

func (p *protocolResource) decode(step string, value *tfprotov5.DynamicValue, diagnostics []*tfprotov5.Diagnostic) tftypes.Value {
	p.t.Helper()

	p.warnings = nil
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == tfprotov5.DiagnosticSeverityError {
			p.t.Fatalf("the %s of %s failed: %s: %s", step, p.name, diagnostic.Summary, diagnostic.Detail)
		}
		p.warnings = append(p.warnings, diagnostic.Summary)
	}
	decoded, err := value.Unmarshal(p.schema.ValueType())
	if err != nil {
		p.t.Fatalf("decoding the answer to the %s of %s failed: %v", step, p.name, err)
	}

	return decoded
}

func (p *protocolResource) read(state tftypes.Value) tftypes.Value {
	p.t.Helper()

	resp, err := p.server.ReadResource(context.Background(), &tfprotov5.ReadResourceRequest{
		TypeName:     p.name,
		CurrentState: p.encode(state),
		Private:      p.private,
	})
	if err != nil {
		p.t.Fatalf("the read of %s failed: %v", p.name, err)
	}
	p.private = resp.Private

	return p.decode("read", resp.NewState, resp.Diagnostics)
}

func (p *protocolResource) plan(prior, config tftypes.Value) tftypes.Value {
	p.t.Helper()

	resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
		TypeName:         p.name,
		PriorState:       p.encode(prior),
		ProposedNewState: p.encode(p.proposed(prior, config)),
		Config:           p.encode(config),
		PriorPrivate:     p.private,
	})
	if err != nil {
		p.t.Fatalf("the plan of %s failed: %v", p.name, err)
	}
	// The SDK lists the ID of a new object there, so this only says something for an update
	if !prior.IsNull() && len(resp.RequiresReplace) > 0 {
		p.t.Fatalf("the plan of %s replaces the resource because of %v", p.name, resp.RequiresReplace)
	}
	p.private = resp.PlannedPrivate

	return p.decode("plan", resp.PlannedState, resp.Diagnostics)
}

func (p *protocolResource) apply(prior, planned, config tftypes.Value) tftypes.Value {
	p.t.Helper()

	resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName:       p.name,
		PriorState:     p.encode(prior),
		PlannedState:   p.encode(planned),
		Config:         p.encode(config),
		PlannedPrivate: p.private,
	})
	if err != nil {
		p.t.Fatalf("the apply of %s failed: %v", p.name, err)
	}
	p.private = resp.Private

	return p.decode("apply", resp.NewState, resp.Diagnostics)
}

// changed returns the names of the attributes that differ between two values of the resource
func (p *protocolResource) changed(before, after tftypes.Value) []string {
	p.t.Helper()

	var names []string
	afterValues := p.attributes(after)
	for name, value := range p.attributes(before) {
		if !value.Equal(afterValues[name]) {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	return names
}

const unknownValue = "(known after apply)"

// valueText renders a string or bool value for a comparison
func valueText(t *testing.T, value tftypes.Value) string {
	t.Helper()

	switch {
	case !value.IsKnown():
		return unknownValue
	case value.IsNull():
		return "(null)"
	case value.Type().Is(tftypes.Bool):
		var b bool
		if err := value.As(&b); err != nil {
			t.Fatal(err)
		}
		return strconv.FormatBool(b)
	case value.Type().Is(tftypes.String):
		var s string
		if err := value.As(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	t.Fatalf("no text for a value of the type %s", value.Type())

	return ""
}

// unmanagedValueCase describes an object that holds values set outside of Terraform (for
// example in the web interface) and a state written before the provider knew them.
type unmanagedValueCase struct {
	name     string
	resource string
	api      func(t *testing.T) *objectAPI
	state    map[string]any
	// values are the attributes under test, the API uses the same names for them
	values []string
	// stored are the values the object holds, as the state reports them after a refresh
	stored map[string]string
	// change is a configuration that changes a managed attribute and sets none of the
	// values. sent is what the update has to send back.
	change map[string]any
	sent   map[string]any
	// replace is a configuration that changes nothing but the values. planned is the plan
	// for them, replaced the state after the apply and replacedSent what the update sends.
	// A value that is missing in replacedSent must not be sent at all: that is how the API
	// is told to reset it.
	replace      map[string]any
	planned      map[string]string
	replaced     map[string]string
	replacedSent map[string]any
}

var unmanagedValueCases = []unmanagedValueCase{
	{
		name:     "domain",
		resource: "myrasec_domain",
		api: func(t *testing.T) *objectAPI {
			return &objectAPI{
				t: t, path: "/domains/1", resets: map[string]any{"environment": "live", "template": nil},
				object: map[string]any{
					"id": 1, "name": "example.com", "autoUpdate": true, "environment": "test", "template": "landing",
					"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z",
				},
			}
		},
		state:        map[string]any{"id": "1", "domain_id": 1, "name": "example.com", "auto_update": true, "auto_dns": false},
		values:       []string{"environment", "template"},
		stored:       map[string]string{"environment": "test", "template": "landing"},
		change:       map[string]any{"name": "example.com", "auto_update": false},
		sent:         map[string]any{"environment": "test", "template": "landing"},
		replace:      map[string]any{"name": "example.com", "environment": "live", "template": ""},
		planned:      map[string]string{"environment": "live", "template": unknownValue},
		replaced:     map[string]string{"environment": "live", "template": ""},
		replacedSent: map[string]any{"environment": "live"},
	},
	{
		name:     "tag",
		resource: "myrasec_tag",
		api: func(t *testing.T) *objectAPI {
			return &objectAPI{
				t: t, path: "/tags/7", resets: map[string]any{"comment": nil},
				object: map[string]any{
					"id": 7, "name": "cache", "type": "CACHE", "sort": 0, "global": false, "comment": "set in the web interface",
					"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z", "assignments": []any{},
				},
			}
		},
		state:        map[string]any{"id": "7", "tag_id": 7, "name": "cache", "type": "CACHE"},
		values:       []string{"comment"},
		stored:       map[string]string{"comment": "set in the web interface"},
		change:       map[string]any{"name": "cache renamed", "type": "CACHE"},
		sent:         map[string]any{"comment": "set in the web interface"},
		replace:      map[string]any{"name": "cache", "type": "CACHE", "comment": ""},
		planned:      map[string]string{"comment": unknownValue},
		replaced:     map[string]string{"comment": ""},
		replacedSent: map[string]any{},
	},
	{
		name:     "DNS record",
		resource: "myrasec_dns_record",
		api: func(t *testing.T) *objectAPI {
			return &objectAPI{
				t: t, path: "/domain/1/dns-records/5", resets: map[string]any{"paused": false},
				lookups: map[string][]any{"/domains": {map[string]any{"id": 1, "name": "example.com", "reversed": false}}},
				object: map[string]any{
					"id": 5, "name": "www.example.com", "value": "192.0.2.10", "recordType": "A", "ttl": 300,
					"active": true, "enabled": true, "paused": true,
					"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z",
				},
			}
		},
		state: map[string]any{
			"id": "5", "record_id": 5, "domain_id": 1, "domain_name": "example.com", "name": "www.example.com",
			"value": "192.0.2.10", "record_type": "A", "ttl": 300, "active": true, "enabled": true,
		},
		values:       []string{"paused"},
		stored:       map[string]string{"paused": "true"},
		change:       map[string]any{"domain_name": "example.com", "name": "www", "value": "192.0.2.10", "record_type": "A", "ttl": 600},
		sent:         map[string]any{"paused": true},
		replace:      map[string]any{"domain_name": "example.com", "name": "www", "value": "192.0.2.10", "record_type": "A", "ttl": 300, "paused": false},
		planned:      map[string]string{"paused": "false"},
		replaced:     map[string]string{"paused": "false"},
		replacedSent: map[string]any{},
	},
}

// update refreshes the state of the case, plans the passed configuration and applies the
// plan. ignored names the attributes the configuration lists in ignore_changes. It returns
// the state before the plan, the planned state, the state after the apply and the update
// request.
func (tc unmanagedValueCase) update(t *testing.T, values map[string]any, ignored ...string) (prior, planned, applied map[string]tftypes.Value, sent map[string]any) {
	t.Helper()

	return tc.updateResolving(t, values, values, ignored...)
}

// updateResolving is update for a configuration Terraform does not know completely while it
// plans. unresolved is the configuration of the plan, it holds tftypes.UnknownValue for the
// values that are still open. resolved is the same configuration with every value known.
//
// Terraform plans a second time during the apply, with the resolved configuration, and
// applies that final plan. A value the first plan knows must be the same in the final one.
// A final plan without a change is not applied: the returned request is nil then and the
// state stays as it was. The returned plan is the first one, the one Terraform shows.
func (tc unmanagedValueCase) updateResolving(t *testing.T, unresolved, resolved map[string]any, ignored ...string) (prior, planned, applied map[string]tftypes.Value, sent map[string]any) {
	t.Helper()

	api := tc.api(t)
	p := newProtocolResource(t, tc.resource, domainTestClient(t, api))

	state := p.read(p.object(tc.state))
	refreshed := p.private
	prior = p.attributes(state)
	for _, name := range tc.values {
		if got := valueText(t, prior[name]); got != tc.stored[name] {
			t.Fatalf("%s after the refresh = %q, want %q", name, got, tc.stored[name])
		}
	}

	config := p.object(resolved)
	plan := p.plan(state, p.ignoring(p.object(unresolved), state, ignored))
	if len(p.changed(state, plan)) == 0 {
		t.Fatal("the plan holds no change, Terraform would not apply anything")
	}
	planned = p.attributes(plan)

	// The plan of the apply starts from the refreshed state again, not from the first plan
	p.private = refreshed
	final := p.plan(state, p.ignoring(config, state, ignored))
	for name, value := range p.attributes(final) {
		if first := planned[name]; first.IsFullyKnown() && !first.Equal(value) {
			t.Fatalf("the final plan changes %s from %s to %s, Terraform refuses such a plan", name, first, value)
		}
	}
	if len(p.changed(state, final)) == 0 {
		if len(api.writes) != 0 {
			t.Fatalf("the plans sent %d write requests, want none", len(api.writes))
		}
		return prior, planned, prior, nil
	}

	state = p.apply(state, final, config)
	if len(api.writes) != 1 {
		t.Fatalf("the apply sent %d write requests, want 1", len(api.writes))
	}

	// The same configuration must not plan a change a second time
	if names := p.changed(state, p.plan(state, p.ignoring(config, state, ignored))); len(names) > 0 {
		t.Errorf("the plan after the apply still changes %v", names)
	}

	return prior, planned, p.attributes(state), api.writes[0]
}

// TestUpdateKeepsValuesTheConfigurationDoesNotSet covers an object with values that were set
// outside of Terraform. The API resets them on an update that leaves them out, so an update
// of another attribute has to send them back.
func TestUpdateKeepsValuesTheConfigurationDoesNotSet(t *testing.T) {
	for _, tc := range unmanagedValueCases {
		t.Run(tc.name, func(t *testing.T) {
			prior, planned, applied, sent := tc.update(t, tc.change)

			for _, name := range tc.values {
				if !planned[name].Equal(prior[name]) {
					t.Errorf("the plan changes %s to %q", name, valueText(t, planned[name]))
				}
				if got := sent[name]; got != tc.sent[name] {
					t.Errorf("the update sent %s = %v, want %v", name, got, tc.sent[name])
				}
				if got := valueText(t, applied[name]); got != tc.stored[name] {
					t.Errorf("%s after the update = %q, want %q", name, got, tc.stored[name])
				}
			}
		})
	}
}

// TestUpdateKeepsValuesListedInIgnoreChanges covers a configuration that sets the values and
// lists them in ignore_changes, the usual way to hand a value over to the web interface.
// Terraform plans with the stored values then, but the apply gets the configuration as it is
// written. The update has to send what the plan holds, not what the configuration says.
func TestUpdateKeepsValuesListedInIgnoreChanges(t *testing.T) {
	for _, tc := range unmanagedValueCases {
		t.Run(tc.name, func(t *testing.T) {
			written := maps.Clone(tc.change)
			for _, name := range tc.values {
				written[name] = tc.replace[name]
			}
			prior, planned, applied, sent := tc.update(t, written, tc.values...)

			for _, name := range tc.values {
				if !planned[name].Equal(prior[name]) {
					t.Errorf("the plan changes %s to %q", name, valueText(t, planned[name]))
				}
				if got := sent[name]; got != tc.sent[name] {
					t.Errorf("the update sent %s = %v, want %v", name, got, tc.sent[name])
				}
				if got := valueText(t, applied[name]); got != tc.stored[name] {
					t.Errorf("%s after the update = %q, want %q", name, got, tc.stored[name])
				}
			}
		})
	}
}

// TestUpdateAppliesValuesTheConfigurationSets covers the other direction: a value in the
// configuration replaces the stored one, also when it is false or an empty string and
// nothing else changes. The SDK plans the empty string as a value known after the apply.
func TestUpdateAppliesValuesTheConfigurationSets(t *testing.T) {
	for _, tc := range unmanagedValueCases {
		t.Run(tc.name, func(t *testing.T) {
			_, planned, applied, sent := tc.update(t, tc.replace)

			for _, name := range tc.values {
				if got := valueText(t, planned[name]); got != tc.planned[name] {
					t.Errorf("the plan for %s is %q, want %q", name, got, tc.planned[name])
				}
				want, wanted := tc.replacedSent[name]
				got, ok := sent[name]
				if ok != wanted || got != want {
					t.Errorf("the update sent %s = %v (sent: %t), want %v (sent: %t)", name, got, ok, want, wanted)
				}
				if got := valueText(t, applied[name]); got != tc.replaced[name] {
					t.Errorf("%s after the update = %q, want %q", name, got, tc.replaced[name])
				}
			}
		})
	}
}

// TestUpdateAppliesValuesKnownAfterThePlan covers a configuration that takes a value from a
// resource created in the same run. Terraform does not know the value while it plans, so the
// plan has to cope with a configuration value that is unknown. During the apply Terraform
// plans again with the resolved value and the update sends what that plan holds. A value
// that resolves to the stored one is no change: without another change there is no update.
// A value that resolves to an empty string is planned as a removal.
func TestUpdateAppliesValuesKnownAfterThePlan(t *testing.T) {
	cases := []struct {
		name      string
		attribute string
		// otherChange says that the configuration of the case changes another attribute as
		// well, so there is an update whatever the value resolves to
		otherChange bool
	}{
		{name: "domain", attribute: "template", otherChange: true},
		{name: "tag", attribute: "comment"},
	}

	for _, c := range cases {
		index := slices.IndexFunc(unmanagedValueCases, func(tc unmanagedValueCase) bool { return tc.name == c.name })
		if index < 0 {
			t.Fatalf("there is no case %q", c.name)
		}
		tc, attribute := unmanagedValueCases[index], c.attribute

		resolutions := []struct {
			name   string
			value  string
			update bool
		}{
			{name: "another value", value: "resolved during the apply", update: true},
			{name: "the stored value", value: tc.stored[attribute], update: c.otherChange},
			{name: "an empty string", value: "", update: true},
		}
		for _, resolution := range resolutions {
			t.Run(tc.name+"/"+resolution.name, func(t *testing.T) {
				unresolved, resolved := maps.Clone(tc.replace), maps.Clone(tc.replace)
				unresolved[attribute] = tftypes.UnknownValue
				resolved[attribute] = resolution.value

				_, planned, applied, sent := tc.updateResolving(t, unresolved, resolved)

				if got := valueText(t, planned[attribute]); got != unknownValue {
					t.Errorf("the plan for %s is %q, want %q", attribute, got, unknownValue)
				}
				if updated := sent != nil; updated != resolution.update {
					t.Fatalf("an update was sent: %t, want %t", updated, resolution.update)
				}
				if resolution.update {
					// The API removes a value that is left out, an empty string is never sent
					got, ok := sent[attribute]
					if wanted := resolution.value != ""; ok != wanted || (wanted && got != resolution.value) {
						t.Errorf("the update sent %s = %v (sent: %t), want %q (sent: %t)", attribute, got, ok, resolution.value, wanted)
					}
				}
				if got := valueText(t, applied[attribute]); got != resolution.value {
					t.Errorf("%s after the update = %q, want %q", attribute, got, resolution.value)
				}
			})
		}
	}
}

// TestDNSRecordPausedOnlyForProxiedRecordTypes covers a record type the API reports no
// paused flag for. A value in the configuration plans no change that could never be
// applied. A value left in the state is not sent.
func TestDNSRecordPausedOnlyForProxiedRecordTypes(t *testing.T) {
	api := &objectAPI{t: t, lookups: map[string][]any{"/domains": {map[string]any{"id": 1, "name": "example.com", "reversed": false}}}}
	client := domainTestClient(t, api)
	r := resourceMyrasecDNSRecord()

	state := &terraform.InstanceState{ID: "5", Attributes: map[string]string{
		"id": "5", "record_id": "5", "domain_id": "1", "domain_name": "example.com", "name": "example.com",
		"value": "v=spf1 -all", "record_type": "TXT", "ttl": "300", "active": "true", "enabled": "true", "paused": "false",
	}}
	config := terraform.NewResourceConfigRaw(map[string]any{
		"domain_name": "example.com", "name": "example.com", "value": "v=spf1 -all", "record_type": "TXT", "ttl": 300, "paused": true,
	})

	diff, err := r.Diff(context.Background(), state, config, client)
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if diff != nil && !diff.Empty() {
		t.Errorf("the plan changes a TXT record because of paused: %v", diff.Attributes)
	}

	state.Attributes["paused"] = "true"
	record, err := buildDNSRecord(r.Data(state))
	if err != nil {
		t.Fatal(err)
	}
	if record.Paused {
		t.Error("paused is sent for a TXT record")
	}

	state.Attributes["record_type"] = "CNAME"
	record, err = buildDNSRecord(r.Data(state))
	if err != nil {
		t.Fatal(err)
	}
	if !record.Paused {
		t.Error("paused is not sent for a CNAME record")
	}
}

// TestDomainCreateSetsTheEnvironment covers the environment of a new domain. The API reads
// it on update only and creates every domain as "live", so the create has to send an update
// when the configuration asks for another environment. When that update fails the domain
// still exists: the create reports a warning and the environment the domain has. An error
// would make Terraform mark the new domain as tainted and destroy it with the next apply.
func TestDomainCreateSetsTheEnvironment(t *testing.T) {
	tests := []struct {
		name        string
		environment string
		failUpdate  bool
		wantUpdate  bool
		wantWarning bool
		want        string
	}{
		{name: "not set", want: "live"},
		{name: "live", environment: "live", want: "live"},
		{name: "test", environment: "test", wantUpdate: true, want: "test"},
		{name: "test, update refused", environment: "test", failUpdate: true, wantUpdate: true, wantWarning: true, want: "live"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &objectAPI{
				t: t, path: "/domains/1", createPath: "/domains", failUpdate: tt.failUpdate,
				resets: map[string]any{"environment": "live", "template": nil}, createIgnores: []string{"environment"},
				object: map[string]any{"id": 1, "environment": "live", "created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z"},
			}
			p := newProtocolResource(t, "myrasec_domain", domainTestClient(t, api))

			values := map[string]any{"name": "example.com", "template": "landing"}
			if tt.environment != "" {
				values["environment"] = tt.environment
			}
			config := p.object(values)
			none := tftypes.NewValue(p.schema.ValueType(), nil)

			// The apply fails the test on an error, so a state here is one Terraform does not taint
			state := p.attributes(p.apply(none, p.plan(none, config), config))
			if got := valueText(t, state["id"]); got != "1" {
				t.Fatalf("the ID after the create is %q, want 1", got)
			}

			warned := slices.ContainsFunc(p.warnings, func(summary string) bool { return strings.Contains(summary, "environment") })
			if warned != tt.wantWarning {
				t.Errorf("warning about the environment = %t, want %t: %v", warned, tt.wantWarning, p.warnings)
			}

			if got := len(api.writes) - 1; (got == 1) != tt.wantUpdate || got > 1 {
				t.Fatalf("the create sent %d update requests, update wanted: %t", got, tt.wantUpdate)
			}
			if api.writes[0]["template"] != "landing" {
				t.Errorf("the create request sent template = %v, want landing", api.writes[0]["template"])
			}
			if tt.wantUpdate {
				update := api.writes[1]
				if update["environment"] != tt.environment || update["template"] != "landing" {
					t.Errorf("the update sent environment = %v and template = %v, want %s and landing", update["environment"], update["template"], tt.environment)
				}
			}

			if got := valueText(t, state["environment"]); got != tt.want {
				t.Errorf("environment after the create = %q, want %q", got, tt.want)
			}
			if got := valueText(t, state["template"]); got != "landing" {
				t.Errorf("template after the create = %q, want landing", got)
			}
		})
	}
}

func TestDomainEnvironmentAndTemplateValidation(t *testing.T) {
	tests := []struct {
		name      string
		attribute string
		value     string
		wantError bool
	}{
		{name: "environment live", attribute: "environment", value: "live"},
		{name: "environment test", attribute: "environment", value: "test"},
		{name: "unknown environment", attribute: "environment", value: "staging", wantError: true},
		{name: "environment in upper case", attribute: "environment", value: "LIVE", wantError: true},
		{name: "empty template", attribute: "template", value: ""},
		{name: "longest template", attribute: "template", value: strings.Repeat("a", 128)},
		{name: "template too long", attribute: "template", value: strings.Repeat("a", 129), wantError: true},
		// The limit counts characters, a text with umlauts takes two bytes for each of them
		{name: "longest template with umlauts", attribute: "template", value: strings.Repeat("\u00e4", 128)},
		{name: "template with umlauts too long", attribute: "template", value: strings.Repeat("\u00e4", 129), wantError: true},
	}

	r := resourceMyrasecDomain()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diags := r.Validate(terraform.NewResourceConfigRaw(map[string]any{"name": "example.com", tt.attribute: tt.value}))
			if diags.HasError() != tt.wantError {
				t.Errorf("validation error = %t, want %t: %v", diags.HasError(), tt.wantError, diags)
			}
		})
	}
}

// TestDataSourcesReportTheUnmanagedValues covers the same values on the data sources.
func TestDataSourcesReportTheUnmanagedValues(t *testing.T) {
	domain := map[string]any{"id": 1, "name": "example.com", "environment": "test", "template": "landing"}
	tag := map[string]any{
		"id": 7, "name": "cache", "type": "CACHE", "comment": "set in the web interface", "assignments": []any{},
		"created": "2026-10-01T00:00:00Z", "modified": "2026-10-01T00:00:00Z",
	}
	record := map[string]any{
		"id": 5, "name": "www.example.com", "value": "192.0.2.10", "recordType": "A", "ttl": 300, "active": true, "enabled": true, "paused": true,
		"created": "2026-10-01T00:00:00+0000", "modified": "2026-10-01T00:00:00+0000",
	}

	tests := []struct {
		name       string
		dataSource *schema.Resource
		api        *objectAPI
		filter     map[string]any
		want       map[string]any
	}{
		{
			name:       "domains",
			dataSource: dataSourceMyrasecDomains(),
			api:        &objectAPI{lookups: map[string][]any{"/domains": {domain}}},
			filter:     map[string]any{"name": "example.com"},
			want:       map[string]any{"domains.0.environment": "test", "domains.0.template": "landing"},
		},
		{
			name:       "tags",
			dataSource: dataSourceMyrasecTags(),
			api:        &objectAPI{path: "/tags/7", object: tag, lookups: map[string][]any{"/tags": {tag}}},
			filter:     map[string]any{"name": "cache"},
			want:       map[string]any{"tags.0.comment": "set in the web interface"},
		},
		{
			name:       "DNS records",
			dataSource: dataSourceMyrasecDNSRecords(),
			api:        &objectAPI{lookups: map[string][]any{"/domains": {domain}, "/domain/1/dns-records": {record}}},
			filter:     map[string]any{"domain_name": "example.com"},
			want:       map[string]any{"records.0.paused": true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.api.t = t
			client := domainTestClient(t, tt.api)

			d := schema.TestResourceDataRaw(t, tt.dataSource.Schema, map[string]any{"filter": []any{tt.filter}})
			if diags := tt.dataSource.ReadContext(context.Background(), d, client); diags.HasError() {
				t.Fatal(diags)
			}
			for key, want := range tt.want {
				if got := d.Get(key); got != want {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
		})
	}
}
