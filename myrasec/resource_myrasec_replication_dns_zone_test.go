package myrasec

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const replicationZonesPath = "/replication-dns/zones"

// replicationZoneAPI is an in-memory stand-in for the replication DNS zone routes. Like the
// API it never returns the TSIG secret, replaces the settings of a zone on an update, keeps
// the stored secret when an update with a key name sends none, drops algorithm and secret
// with the key name and ignores a new zone name. The rows hold the secret under "secret" and
// the refresh interval override under "override".
type replicationZoneAPI struct {
	t        *testing.T
	rows     []map[string]any
	requests []string
	bodies   []map[string]any
	queries  []string
	version  int
	// privileged answers like the API does for the users it returns the refresh interval
	// override to: an update without the override removes it.
	privileged bool
	// refuseUpdates answers every update with a refusal.
	refuseUpdates bool
	// readStatus answers the read of a single zone with this status when it is set.
	readStatus int
}

func (a *replicationZoneAPI) count(request string) int {
	count := 0
	for _, r := range a.requests {
		if r == request {
			count++
		}
	}
	return count
}

func (a *replicationZoneAPI) lastBody() map[string]any {
	a.t.Helper()
	if len(a.bodies) == 0 {
		a.t.Fatal("no request with a body arrived")
	}
	return a.bodies[len(a.bodies)-1]
}

func (a *replicationZoneAPI) nextVersion() string {
	a.version++
	return time.Date(2026, 10, 1, 0, 0, a.version, 0, time.UTC).Format(compactOffsetDateTime)
}

func (a *replicationZoneAPI) row(id int) (int, map[string]any) {
	for i, row := range a.rows {
		if row["id"] == id {
			return i, row
		}
	}
	return -1, nil
}

// add stores a zone like one that was created outside of Terraform.
func (a *replicationZoneAPI) add(id int, name string, values map[string]any) map[string]any {
	version := a.nextVersion()
	row := map[string]any{
		"id": id, "zoneName": name, "replicationMethod": "IXFR", "masters": []any{"192.0.2.1"},
		"created": version, "modified": version,
	}
	maps.Copy(row, values)
	a.rows = append(a.rows, row)
	return row
}

// view returns the zone the way the API sends it.
func (a *replicationZoneAPI) view(row map[string]any) map[string]any {
	view := map[string]any{"label": row["zoneName"]}
	for _, key := range []string{"id", "zoneName", "replicationMethod", "masters", "tsigKeyName", "tsigKeyAlgorithm", "created", "modified"} {
		if value, ok := row[key]; ok {
			view[key] = value
		}
	}
	if override, ok := row["override"]; ok && a.privileged {
		view["overrideSoaRefresh"] = override
	}
	return view
}

func replicationZoneRefusal(w http.ResponseWriter, status int, attribute string, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": true, "violationList": []any{map[string]any{"propertyPath": attribute, "message": message}}})
}

// write applies a create or update request to the row. A refused request leaves the row as
// it was.
func (a *replicationZoneAPI) write(w http.ResponseWriter, row map[string]any, body map[string]any, create bool) bool {
	if name, _ := body["zoneName"].(string); name == "" {
		replicationZoneRefusal(w, http.StatusBadRequest, "zoneName", "The zone name is required.")
		return false
	}

	var masters []any
	sent, _ := body["masters"].([]any)
	for _, master := range sent {
		if master != "" && !slices.Contains(masters, master) {
			masters = append(masters, master)
		}
	}
	if len(masters) == 0 {
		replicationZoneRefusal(w, http.StatusBadRequest, "masters", "At least one master is required.")
		return false
	}

	keyName, _ := body["tsigKeyName"].(string)
	algorithm, _ := body["tsigKeyAlgorithm"].(string)
	secret, _ := body["tsigKey"].(string)
	if keyName != "" && algorithm == "" {
		replicationZoneRefusal(w, http.StatusBadRequest, "tsigKeyAlgorithm", "An algorithm is required with a TSIG key.")
		return false
	}
	if keyName != "" && secret == "" && create {
		replicationZoneRefusal(w, http.StatusBadRequest, "tsigKey", "A secret is required with a TSIG key.")
		return false
	}

	if create {
		row["zoneName"] = body["zoneName"]
	}

	row["replicationMethod"] = "IXFR"
	if method, _ := body["replicationMethod"].(string); method != "" {
		row["replicationMethod"] = method
	}

	// The API keeps the masters it already stores in their order and appends the new ones.
	var stored []any
	previous, _ := row["masters"].([]any)
	for _, master := range previous {
		if slices.Contains(masters, master) {
			stored = append(stored, master)
		}
	}
	for _, master := range masters {
		if !slices.Contains(stored, master) {
			stored = append(stored, master)
		}
	}
	row["masters"] = stored

	if keyName == "" {
		delete(row, "tsigKeyName")
		delete(row, "tsigKeyAlgorithm")
		delete(row, "secret")
	} else {
		row["tsigKeyName"], row["tsigKeyAlgorithm"] = keyName, algorithm
		if secret != "" {
			row["secret"] = secret
		}
	}

	if a.privileged {
		delete(row, "override")
		if override, ok := body["overrideSoaRefresh"]; ok {
			row["override"] = override
		}
	}

	row["modified"] = a.nextVersion()
	return true
}

func (a *replicationZoneAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)

	if r.URL.Path == replicationZonesPath && r.Method == http.MethodGet {
		query := r.URL.Query()
		a.queries = append(a.queries, "search="+query.Get("search")+" replicationMethod="+query.Get("replicationMethod"))
		page, _ := strconv.Atoi(query.Get("page"))
		size, _ := strconv.Atoi(query.Get("pageSize"))
		if page < 1 || size < 1 {
			a.t.Errorf("list without paging: %s", r.URL.RawQuery)
			page, size = 1, len(a.rows)+1
		}
		listed := make([]any, 0)
		for _, row := range a.rows {
			if !strings.Contains(row["zoneName"].(string), query.Get("search")) {
				continue
			}
			if method := query.Get("replicationMethod"); method != "" && method != row["replicationMethod"] {
				continue
			}
			listed = append(listed, a.view(row))
		}
		from := min((page-1)*size, len(listed))
		accessResponse(w, listed[from:min(from+size, len(listed))])
		return
	}

	if r.URL.Path == replicationZonesPath && r.Method == http.MethodPost {
		body := accessRequest(a.t, r)
		a.bodies = append(a.bodies, body)
		name, _ := body["zoneName"].(string)
		for _, row := range a.rows {
			if strings.EqualFold(row["zoneName"].(string), name) {
				replicationZoneRefusal(w, http.StatusBadRequest, "zoneName", "The zone name is already in use.")
				return
			}
		}
		row := map[string]any{"id": len(a.rows) + 7, "created": a.nextVersion()}
		if !a.write(w, row, body, true) {
			return
		}
		a.rows = append(a.rows, row)
		w.WriteHeader(http.StatusCreated)
		accessResponse(w, []any{a.view(row)})
		return
	}

	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, replicationZonesPath+"/"))
	index, row := a.row(id)
	if err != nil || !slices.Contains([]string{http.MethodGet, http.MethodPut, http.MethodDelete}, r.Method) {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if row == nil {
		accessError(w, http.StatusNotFound, "Not Found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		if a.readStatus != 0 {
			accessError(w, a.readStatus, "refused")
			return
		}
		accessResponse(w, []any{a.view(row)})
	case http.MethodDelete:
		if r.ContentLength > 0 {
			a.t.Errorf("the delete carries a body of %d bytes", r.ContentLength)
		}
		a.rows = append(a.rows[:index], a.rows[index+1:]...)
		accessResponse(w, []any{})
	case http.MethodPut:
		body := accessRequest(a.t, r)
		a.bodies = append(a.bodies, body)
		if a.refuseUpdates {
			replicationZoneRefusal(w, http.StatusBadRequest, "masters", "This value is not a valid IP address.")
			return
		}
		if !a.write(w, row, body, false) {
			return
		}
		accessResponse(w, []any{a.view(row)})
	}
}

// replicationZoneConfig returns the configuration of a zone with two masters, completed and
// overwritten by the passed attributes.
func replicationZoneConfig(attributes map[string]any) map[string]any {
	config := map[string]any{"zone_name": "example.com", "masters": []any{"2001:db8::1", "192.0.2.1"}}
	maps.Copy(config, attributes)
	return config
}

// replicationZoneKey returns the three attributes of a TSIG key with the passed secret.
func replicationZoneKey(secret string) map[string]any {
	return map[string]any{"tsig_key_name": "transfer", "tsig_key_algorithm": "hmac-sha256", "tsig_key": secret}
}

func planReplicationZone(client any, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceDiff, error) {
	return resourceMyrasecReplicationDNSZone().Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
}

// applyReplicationZone plans the config against the state and applies the plan, like one
// terraform apply without the refresh.
func applyReplicationZone(t *testing.T, client any, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceState, error) {
	t.Helper()
	diff, err := planReplicationZone(client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil {
		t.Fatal("expected a change to apply")
	}
	next, diags := resourceMyrasecReplicationDNSZone().Apply(context.Background(), state, diff, client)
	if diags.HasError() {
		return next, diagnosticsError(diags)
	}
	return next, nil
}

func refreshReplicationZone(t *testing.T, client any, state *terraform.InstanceState) *terraform.InstanceState {
	t.Helper()
	refreshed, diags := resourceMyrasecReplicationDNSZone().RefreshWithoutUpgrade(context.Background(), state, client)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return refreshed
}

func requireNoReplicationZoneDiff(t *testing.T, client any, state *terraform.InstanceState, config map[string]any) {
	t.Helper()
	diff, err := planReplicationZone(client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil && len(diff.Attributes) > 0 {
		t.Fatalf("plan is not empty: %v", diff.Attributes)
	}
}

// replicationZoneMasters returns the masters of a state, sorted.
func replicationZoneMasters(state *terraform.InstanceState) []string {
	var masters []string
	for key, value := range state.Attributes {
		if strings.HasPrefix(key, "masters.") && key != "masters.#" {
			masters = append(masters, value)
		}
	}
	slices.Sort(masters)
	return masters
}

func TestReplicationDNSZoneSchema(t *testing.T) {
	r := resourceMyrasecReplicationDNSZone()
	if err := r.InternalValidate(nil, true); err != nil {
		t.Fatalf("resource schema invalid: %v", err)
	}
	if err := dataSourceMyrasecReplicationDNSZones().InternalValidate(nil, false); err != nil {
		t.Fatalf("data source schema invalid: %v", err)
	}

	provider := Provider()
	if provider.ResourcesMap["myrasec_replication_dns_zone"] == nil || provider.DataSourcesMap["myrasec_replication_dns_zones"] == nil {
		t.Fatal("the provider does not register the replication DNS zone resource and data source")
	}

	if !r.Schema["zone_name"].ForceNew || !r.Schema["tsig_key"].Sensitive {
		t.Error("zone_name has to replace the zone and tsig_key has to be sensitive")
	}

	// The longest name the API accepts has 253 characters. Its labels before the last one
	// have 63 at most, the last one is only bound by the length of the whole name.
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("b", 61)
	longLast := "example." + strings.Repeat("b", 64)
	longestLast := "example." + strings.Repeat("b", 245)

	refused := []map[string]any{
		{"zone_name": ""},
		{"zone_name": " "},
		{"zone_name": "."},
		{"zone_name": "example"},
		{"zone_name": "example..com"},
		{"zone_name": ".example.com"},
		{"zone_name": " example.com"},
		{"zone_name": "example.com "},
		{"zone_name": "example.com. "},
		{"zone_name": "example.com\n"},
		{"zone_name": "-www.example.com"},
		{"zone_name": "www-.example.com"},
		{"zone_name": "www_1.example.com"},
		{"zone_name": "*.example.com"},
		{"zone_name": "example.c0m"},
		{"zone_name": "example.c"},
		{"zone_name": "192.0.2.1"},
		{"zone_name": label + "a.example.com"},
		{"zone_name": longest + "b"},
		{"zone_name": longestLast + "b"},
		{"zone_name": label + "a." + longLast},
		{"replication_method": "ixfr"},
		{"replication_method": "NOTIFY"},
		{"masters": []any{}},
		{"masters": []any{"ns1.example.com"}},
		{"masters": []any{"192.0.2.1/32"}},
		{"masters": []any{"192.0.2.1", ""}},
		{"tsig_key_algorithm": "hmac-sha3"},
	}
	for _, attributes := range refused {
		config := replicationZoneConfig(attributes)
		if diags := r.Validate(terraform.NewResourceConfigRaw(config)); !diags.HasError() {
			t.Errorf("accepted %v", attributes)
		}
	}

	for _, method := range replicationMethods {
		config := replicationZoneConfig(map[string]any{"replication_method": method})
		if diags := r.Validate(terraform.NewResourceConfigRaw(config)); diags.HasError() {
			t.Errorf("refused %s: %v", method, diags)
		}
	}

	// The name is checked the way it is sent: the case stays, trailing dots are removed.
	for _, name := range []string{"example.com", "Example.COM", "example.com.", "EXAMPLE.Com.", "example.com..", "a.b-c.example.org", "1.example.net", "xn--bcher-kva.example.com", label + ".example.com", longest, longest + ".", longLast, longestLast} {
		config := replicationZoneConfig(map[string]any{"zone_name": name})
		if diags := r.Validate(terraform.NewResourceConfigRaw(config)); diags.HasError() {
			t.Errorf("refused the name %s: %v", name, diags)
		}
	}

	// A name that is not known yet cannot be checked.
	config := replicationZoneConfig(map[string]any{"zone_name": unknownVariableValue})
	if diags := r.Validate(terraform.NewResourceConfigRaw(config)); diags.HasError() {
		t.Errorf("refused a name that is not known yet: %v", diags)
	}
}

// TestReplicationDNSZoneNameCheckedBeforeThePlan covers another zone_name the API would
// refuse. Terraform deletes the zone and only then creates the new one, so the refusal of the
// API would come after the zone is gone. Terraform asks the provider to validate the
// configuration before it plans: the name has to fail there, without a request to the API.
func TestReplicationDNSZoneNameCheckedBeforeThePlan(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	api.add(8, "example.com", nil)
	p := newProtocolResource(t, "myrasec_replication_dns_zone", domainTestClient(t, api))
	state := p.read(p.object(map[string]any{"id": "8"}))

	validate := func(name string) []string {
		config := replicationZoneValue(p, name, []string{"192.0.2.1"}, nil)
		resp, err := p.server.ValidateResourceTypeConfig(context.Background(), &tfprotov5.ValidateResourceTypeConfigRequest{TypeName: p.name, Config: p.encode(config)})
		if err != nil {
			t.Fatal(err)
		}
		return replicationZoneProtocolErrors(resp.Diagnostics)
	}

	for _, name := range []string{"example..com", "example", "example.c0m"} {
		if failed := validate(name); len(failed) != 1 || !strings.Contains(failed[0], "zone_name must be a fully qualified domain name") {
			t.Errorf("the name %s: errors %v, want one for zone_name", name, failed)
		}
	}

	// A valid other name passes and replaces the zone.
	if failed := validate("example.org"); len(failed) != 0 {
		t.Fatalf("the name example.org is refused: %v", failed)
	}
	config := replicationZoneValue(p, "example.org", []string{"192.0.2.1"}, nil)
	resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
		TypeName: p.name, PriorState: p.encode(state), ProposedNewState: p.encode(p.proposed(state, config)), Config: p.encode(config), PriorPrivate: p.private,
	})
	if err != nil {
		t.Fatal(err)
	}
	if failed := replicationZoneProtocolErrors(resp.Diagnostics); len(failed) != 0 || len(resp.RequiresReplace) == 0 {
		t.Fatalf("another valid name does not replace the zone: %v %v", failed, resp.RequiresReplace)
	}

	if len(api.rows) != 1 || !slices.Equal(api.requests, []string{"GET " + replicationZonesPath + "/8"}) {
		t.Errorf("the checks reached the API: %v, zones %v", api.requests, api.rows)
	}
}

// TestReplicationDNSZoneLifecycle walks a zone with a TSIG key through create, refresh,
// update, the removal of the key and destroy and checks every request the API receives.
func TestReplicationDNSZoneLifecycle(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)

	config := replicationZoneConfig(replicationZoneKey("secret-one"))
	state, err := applyReplicationZone(t, client, nil, config)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"zoneName": "example.com", "replicationMethod": "IXFR", "masters": []any{"192.0.2.1", "2001:db8::1"},
		"tsigKeyName": "transfer", "tsigKeyAlgorithm": "hmac-sha256", "tsigKey": "secret-one",
	}
	if !reflect.DeepEqual(api.lastBody(), want) {
		t.Fatalf("create sent %v, want %v", api.lastBody(), want)
	}
	if state.ID != "7" || state.Attributes["zone_id"] != "7" || state.Attributes["zone_name"] != "example.com" ||
		state.Attributes["replication_method"] != "IXFR" || state.Attributes["tsig_key_name"] != "transfer" ||
		state.Attributes["tsig_key_algorithm"] != "hmac-sha256" || state.Attributes["tsig_key"] != "secret-one" ||
		state.Attributes["created"] != "2026-10-01T00:00:01Z" || state.Attributes["modified"] != "2026-10-01T00:00:02Z" {
		t.Fatalf("state after the create %v", state.Attributes)
	}
	if masters := replicationZoneMasters(state); !reflect.DeepEqual(masters, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("masters after the create %v", masters)
	}

	state = refreshReplicationZone(t, client, state)
	if state.Attributes["tsig_key"] != "secret-one" {
		t.Fatalf("the refresh lost the secret: %v", state.Attributes)
	}
	requireNoReplicationZoneDiff(t, client, state, config)

	// An update sends the whole zone: the stored name and the secret with it.
	config = replicationZoneConfig(replicationZoneKey("secret-one"))
	config["masters"] = []any{"192.0.2.2"}
	config["replication_method"] = "AXFR"
	state, err = applyReplicationZone(t, client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	want = map[string]any{
		"id": float64(7), "zoneName": "example.com", "replicationMethod": "AXFR", "masters": []any{"192.0.2.2"},
		"tsigKeyName": "transfer", "tsigKeyAlgorithm": "hmac-sha256", "tsigKey": "secret-one",
	}
	if !reflect.DeepEqual(api.lastBody(), want) {
		t.Fatalf("update sent %v, want %v", api.lastBody(), want)
	}
	if masters := replicationZoneMasters(state); !reflect.DeepEqual(masters, []string{"192.0.2.2"}) || state.Attributes["replication_method"] != "AXFR" {
		t.Fatalf("state after the update %v", state.Attributes)
	}
	state = refreshReplicationZone(t, client, state)
	requireNoReplicationZoneDiff(t, client, state, config)

	// A new secret is a change of its own.
	config["tsig_key"] = "secret-two"
	state, err = applyReplicationZone(t, client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	if api.rows[0]["secret"] != "secret-two" || state.Attributes["tsig_key"] != "secret-two" {
		t.Fatalf("the secret was not replaced: zone %v, state %v", api.rows[0], state.Attributes)
	}

	// Without the key the request names none of its parts and the API drops the secret.
	config = replicationZoneConfig(map[string]any{"masters": []any{"192.0.2.2"}, "replication_method": "AXFR"})
	state, err = applyReplicationZone(t, client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	want = map[string]any{"id": float64(7), "zoneName": "example.com", "replicationMethod": "AXFR", "masters": []any{"192.0.2.2"}}
	if !reflect.DeepEqual(api.lastBody(), want) {
		t.Fatalf("removal of the key sent %v, want %v", api.lastBody(), want)
	}
	if _, stored := api.rows[0]["secret"]; stored || state.Attributes["tsig_key"] != "" || state.Attributes["tsig_key_name"] != "" {
		t.Fatalf("the key was not removed: zone %v, state %v", api.rows[0], state.Attributes)
	}
	state = refreshReplicationZone(t, client, state)
	requireNoReplicationZoneDiff(t, client, state, config)

	if _, diags := resourceMyrasecReplicationDNSZone().Apply(context.Background(), state, &terraform.InstanceDiff{Destroy: true}, client); diags.HasError() {
		t.Fatal(diags)
	}
	if len(api.rows) != 0 || api.count("DELETE "+replicationZonesPath+"/7") != 1 {
		t.Fatalf("the zone was not deleted: %v, requests %v", api.rows, api.requests)
	}
}

// TestReplicationDNSZoneName covers the name of the zone: a trailing dot is not sent, the
// case the API stores does not show up as a change and another name replaces the zone.
func TestReplicationDNSZoneName(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)

	config := replicationZoneConfig(map[string]any{"zone_name": "Example.COM."})
	state, err := applyReplicationZone(t, client, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	if api.lastBody()["zoneName"] != "Example.COM" || state.Attributes["zone_name"] != "Example.COM" {
		t.Fatalf("create sent %v, state %v", api.lastBody(), state.Attributes)
	}

	state = refreshReplicationZone(t, client, state)
	for _, name := range []string{"Example.COM.", "example.com", "EXAMPLE.com."} {
		requireNoReplicationZoneDiff(t, client, state, replicationZoneConfig(map[string]any{"zone_name": name}))
	}

	diff, err := planReplicationZone(client, state, replicationZoneConfig(map[string]any{"zone_name": "example.org"}))
	if err != nil || diff == nil || !diff.RequiresNew() {
		t.Fatalf("another name does not replace the zone: %v %v", diff, err)
	}

	// An update sends the name the API stores, whatever the configuration spells.
	config = replicationZoneConfig(map[string]any{"zone_name": "example.com", "masters": []any{"192.0.2.9"}})
	if _, err := applyReplicationZone(t, client, state, config); err != nil {
		t.Fatal(err)
	}
	if api.lastBody()["zoneName"] != "Example.COM" {
		t.Fatalf("update sent the name %v", api.lastBody()["zoneName"])
	}

	// A name that is in use is refused by the API, the error names the attribute.
	_, err = applyReplicationZone(t, client, nil, replicationZoneConfig(nil))
	if err == nil || !strings.Contains(err.Error(), "zoneName") || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("create of a zone whose name is in use: %v", err)
	}
}

// TestReplicationDNSZoneTSIGRules covers the plan-time check of the TSIG key. The API does
// not check on update that a key has a secret.
func TestReplicationDNSZoneTSIGRules(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)

	cases := []struct {
		name       string
		attributes map[string]any
		want       string
	}{
		{"algorithm without a name", map[string]any{"tsig_key_algorithm": "hmac-sha256"}, "need a tsig_key_name"},
		{"secret without a name", map[string]any{"tsig_key": "secret-one"}, "need a tsig_key_name"},
		{"name without an algorithm", map[string]any{"tsig_key_name": "transfer", "tsig_key": "secret-one"}, "tsig_key_algorithm is required"},
		{"name without a secret", map[string]any{"tsig_key_name": "transfer", "tsig_key_algorithm": "hmac-sha256"}, "tsig_key is required"},
	}

	plain, err := applyReplicationZone(t, client, nil, replicationZoneConfig(nil))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		for prior, state := range map[string]*terraform.InstanceState{"new zone": nil, "zone without a key": plain} {
			_, err := planReplicationZone(client, state, replicationZoneConfig(tc.attributes))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: got %v, want an error with %q", tc.name, prior, err, tc.want)
			}
		}
	}

	// A value that is only known at apply time can turn out set or empty. The plan is
	// refused when neither passes the rules, whatever the other unknown values are.
	unknown := unknownVariableValue
	for _, tc := range []struct {
		name       string
		attributes map[string]any
		want       string
	}{
		{"an unknown secret", map[string]any{"tsig_key_name": "transfer", "tsig_key_algorithm": "hmac-sha256", "tsig_key": unknown}, ""},
		{"an unknown key", map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown, "tsig_key": unknown}, ""},
		{"an unknown name and algorithm", map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown}, ""},
		{"an unknown name alone", map[string]any{"tsig_key_name": unknown}, ""},
		{"an unknown algorithm alone", map[string]any{"tsig_key_algorithm": unknown}, ""},
		{"an unknown name with an algorithm and a secret", map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": "hmac-sha256", "tsig_key": "secret-one"}, ""},
		{"an unknown algorithm with a secret and no name", map[string]any{"tsig_key_algorithm": unknown, "tsig_key": "secret-one"}, "need a tsig_key_name"},
		{"an unknown secret with an algorithm and no name", map[string]any{"tsig_key_algorithm": "hmac-sha256", "tsig_key": unknown}, "need a tsig_key_name"},
		{"an unknown secret with a name and no algorithm", map[string]any{"tsig_key_name": "transfer", "tsig_key": unknown}, "tsig_key_algorithm is required"},
		{"an unknown algorithm with a name and no secret", map[string]any{"tsig_key_name": "transfer", "tsig_key_algorithm": unknown}, "tsig_key is required when a TSIG key is added"},
		{"an unknown name with an algorithm and no secret", map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": "hmac-sha256"}, "tsig_key is required when a TSIG key is added"},
		{"an unknown name with a secret and no algorithm", map[string]any{"tsig_key_name": unknown, "tsig_key": "secret-one"}, "tsig_key_algorithm is required"},
	} {
		for prior, state := range map[string]*terraform.InstanceState{"new zone": nil, "zone without a key": plain} {
			_, err := planReplicationZone(client, state, replicationZoneConfig(tc.attributes))
			if tc.want == "" && err != nil {
				t.Errorf("%s, %s: refused with %v", tc.name, prior, err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%s, %s: got %v, want an error with %q", tc.name, prior, err, tc.want)
			}
		}
	}

	if len(api.requests) != 1 {
		t.Errorf("the refused plans reached the API: %v", api.requests)
	}
}

// TestReplicationDNSZoneImportedKey covers a zone that has a TSIG key the configuration does
// not know the secret of: the zone can be managed without it, the API keeps what it stores.
func TestReplicationDNSZoneImportedKey(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecReplicationDNSZone()

	row := api.add(8, "example.com", map[string]any{"tsigKeyName": "transfer", "tsigKeyAlgorithm": "hmac-sha256", "secret": "stored-secret"})

	d := r.TestResourceData()
	d.SetId("8")
	imported, err := r.Importer.StateContext(context.Background(), d, client)
	if err != nil || len(imported) != 1 {
		t.Fatalf("import: %v %v", imported, err)
	}
	state := imported[0].State()
	if strings.Contains(fmt.Sprint(state.Attributes), "stored-secret") || state.Attributes["tsig_key"] != "" {
		t.Fatalf("the import knows the secret: %v", state.Attributes)
	}

	config := replicationZoneConfig(map[string]any{"masters": []any{"192.0.2.1"}, "tsig_key_name": "transfer", "tsig_key_algorithm": "hmac-sha256"})
	requireNoReplicationZoneDiff(t, client, state, config)

	config["masters"] = []any{"192.0.2.1", "192.0.2.2"}
	state, err = applyReplicationZone(t, client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, sent := api.lastBody()["tsigKey"]; sent || row["secret"] != "stored-secret" {
		t.Fatalf("the stored secret was not kept: request %v, zone %v", api.lastBody(), row)
	}
	if !reflect.DeepEqual(row["masters"], []any{"192.0.2.1", "192.0.2.2"}) {
		t.Fatalf("masters %v", row["masters"])
	}

	// Once the key is gone it cannot come back without a secret. The update refuses a
	// plan that was made before: the API would store the key name without a secret.
	config["masters"] = []any{"192.0.2.3"}
	diff, err := planReplicationZone(client, state, config)
	if err != nil || diff == nil {
		t.Fatalf("plan of the masters: %v %v", diff, err)
	}
	delete(row, "tsigKeyName")
	delete(row, "tsigKeyAlgorithm")
	delete(row, "secret")
	updates := api.count("PUT " + replicationZonesPath + "/8")
	_, diags := r.Apply(context.Background(), state, diff, client)
	if !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), "no longer has a TSIG key") {
		t.Fatalf("a key without a secret is sent to a zone that lost its key: %v", diags)
	}
	if api.count("PUT "+replicationZonesPath+"/8") != updates || row["tsigKeyName"] != nil {
		t.Fatalf("the refused update reached the API: %v, zone %v", api.requests, row)
	}

	state = refreshReplicationZone(t, client, state)
	if _, err := planReplicationZone(client, state, config); err == nil || !strings.Contains(err.Error(), "tsig_key is required") {
		t.Fatalf("a key without a secret is planned for a zone without a key: %v", err)
	}
}

// TestReplicationDNSZoneKeyRemovedOutsideTerraform covers a key that was removed in another
// way. The API dropped the secret with it, so the update that brings the key back has to
// send the secret although the secret itself did not change.
func TestReplicationDNSZoneKeyRemovedOutsideTerraform(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)

	config := replicationZoneConfig(replicationZoneKey("secret-one"))
	state, err := applyReplicationZone(t, client, nil, config)
	if err != nil {
		t.Fatal(err)
	}

	row := api.rows[0]
	delete(row, "tsigKeyName")
	delete(row, "tsigKeyAlgorithm")
	delete(row, "secret")

	state = refreshReplicationZone(t, client, state)
	diff, err := planReplicationZone(client, state, config)
	if err != nil || diff == nil || diff.Attributes["tsig_key_name"] == nil || diff.Attributes["tsig_key"] != nil {
		t.Fatalf("plan after the key was removed: %v %v", diff, err)
	}

	if _, err := applyReplicationZone(t, client, state, config); err != nil {
		t.Fatal(err)
	}
	if row["tsigKeyName"] != "transfer" || row["tsigKeyAlgorithm"] != "hmac-sha256" || row["secret"] != "secret-one" {
		t.Fatalf("the key came back without its secret: %v", row)
	}
}

// TestReplicationDNSZoneRefreshIntervalOverride covers the setting this resource does not
// manage. The API removes it when an update of a user who may set it leaves it out, so the
// update sends back what the zone stores.
func TestReplicationDNSZoneRefreshIntervalOverride(t *testing.T) {
	for _, privileged := range []bool{true, false} {
		api := &replicationZoneAPI{t: t, privileged: privileged}
		client := domainTestClient(t, api)

		config := replicationZoneConfig(nil)
		state, err := applyReplicationZone(t, client, nil, config)
		if err != nil {
			t.Fatal(err)
		}
		if _, sent := api.lastBody()["overrideSoaRefresh"]; sent {
			t.Fatalf("create sent an override: %v", api.lastBody())
		}

		row := api.rows[0]
		row["override"] = 600

		config["masters"] = []any{"192.0.2.3"}
		if _, err := applyReplicationZone(t, client, state, config); err != nil {
			t.Fatal(err)
		}
		override, sent := api.lastBody()["overrideSoaRefresh"]
		if privileged && (override != float64(600) || row["override"] != float64(600)) {
			t.Fatalf("the override was not sent back: request %v, zone %v", api.lastBody(), row)
		}
		if !privileged && (sent || row["override"] != 600) {
			t.Fatalf("an override the API does not show was sent: request %v, zone %v", api.lastBody(), row)
		}
		if api.count("GET "+replicationZonesPath+"/7") != 1 {
			t.Fatalf("the update did not read the zone first: %v", api.requests)
		}
	}
}

// TestReplicationDNSZoneUpdateReadsFresh checks that the read before an update does not come
// from the response cache of the client: the override it sends back has to be the stored one.
func TestReplicationDNSZoneUpdateReadsFresh(t *testing.T) {
	api := &replicationZoneAPI{t: t, privileged: true}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	client, err := (Config{APIToken: "token", Language: "en", APIBaseURL: server.URL + "/%s", APICacheTTL: 30}).Client()
	if err != nil {
		t.Fatal(err)
	}

	config := replicationZoneConfig(nil)
	state, err := applyReplicationZone(t, client, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	// The refresh leaves an answer without an override in the cache.
	state = refreshReplicationZone(t, client, state)
	api.rows[0]["override"] = 600

	config["masters"] = []any{"192.0.2.3"}
	if _, err := applyReplicationZone(t, client, state, config); err != nil {
		t.Fatal(err)
	}
	if api.rows[0]["override"] != float64(600) {
		t.Fatalf("the update worked with a cached zone and removed the override: %v", api.rows[0])
	}
}

// TestReplicationDNSZoneUpdateReadFails covers the read an update starts with when the API
// refuses it or fails: the update reports it, sends nothing and leaves the state the
// resource returns as it was, the secret included. What Terraform stores after a failed
// update is covered by TestReplicationDNSZoneRefusedUpdateOverTheProtocol.
func TestReplicationDNSZoneUpdateReadFails(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		api := &replicationZoneAPI{t: t}
		client := domainTestClient(t, api)

		state, err := applyReplicationZone(t, client, nil, replicationZoneConfig(replicationZoneKey("secret-one")))
		if err != nil {
			t.Fatal(err)
		}

		api.readStatus = status
		config := replicationZoneConfig(replicationZoneKey("secret-two"))
		config["masters"] = []any{"192.0.2.2"}
		next, err := applyReplicationZone(t, client, state, config)
		if err == nil || !strings.Contains(err.Error(), "loading replication DNS zone 7") {
			t.Fatalf("status %d: expected the failed read, got %v", status, err)
		}
		if strings.Contains(err.Error(), "secret-") {
			t.Fatalf("status %d: the error holds the secret: %v", status, err)
		}
		if api.count("PUT "+replicationZonesPath+"/7") != 0 {
			t.Fatalf("status %d: the update was sent: %v", status, api.requests)
		}
		if next == nil || next.ID != "7" || next.Attributes["tsig_key"] != "secret-one" || !reflect.DeepEqual(replicationZoneMasters(next), []string{"192.0.2.1", "2001:db8::1"}) {
			t.Fatalf("status %d: state after the failed read %v", status, next)
		}
	}
}

// TestReplicationDNSZoneKeyWithoutName checks the request itself, whatever the plan let
// through: without a key name no part of a key is sent, the secret least of all.
func TestReplicationDNSZoneKeyWithoutName(t *testing.T) {
	r := resourceMyrasecReplicationDNSZone()
	d := schema.TestResourceDataRaw(t, r.Schema, replicationZoneConfig(map[string]any{"tsig_key_algorithm": "hmac-sha256", "tsig_key": "secret-one"}))
	zone := buildReplicationDNSZone(d)
	if zone.TSIGKeyName != "" || zone.TSIGKeyAlgorithm != "" || zone.TSIGKey != "" {
		t.Fatalf("parts of a key without a name are sent: %q %q %q", zone.TSIGKeyName, zone.TSIGKeyAlgorithm, zone.TSIGKey)
	}

	d = schema.TestResourceDataRaw(t, r.Schema, replicationZoneConfig(replicationZoneKey("secret-one")))
	zone = buildReplicationDNSZone(d)
	if zone.TSIGKeyName != "transfer" || zone.TSIGKeyAlgorithm != "hmac-sha256" || zone.TSIGKey != "secret-one" {
		t.Fatalf("the key is not sent: %q %q %q", zone.TSIGKeyName, zone.TSIGKeyAlgorithm, zone.TSIGKey)
	}
}

// TestReplicationDNSZoneRefusedUpdate checks that a refused update leaves the state the
// resource returns as it was. The secret matters most: with the new one in the state the
// next plan would be empty although the API still holds the old one. What Terraform stores
// after it is covered by TestReplicationDNSZoneRefusedUpdateOverTheProtocol.
func TestReplicationDNSZoneRefusedUpdate(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)

	state, err := applyReplicationZone(t, client, nil, replicationZoneConfig(replicationZoneKey("secret-one")))
	if err != nil {
		t.Fatal(err)
	}

	api.refuseUpdates = true
	config := replicationZoneConfig(replicationZoneKey("secret-two"))
	config["masters"] = []any{"192.0.2.2"}
	next, err := applyReplicationZone(t, client, state, config)
	if err == nil || !strings.Contains(err.Error(), "updating replication DNS zone 7") || !strings.Contains(err.Error(), "masters") {
		t.Fatalf("expected the refusal of the API, got %v", err)
	}
	if strings.Contains(err.Error(), "secret-") {
		t.Fatalf("the error holds the secret: %v", err)
	}
	if next == nil || next.Attributes["tsig_key"] != "secret-one" || !reflect.DeepEqual(replicationZoneMasters(next), []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("state after the refused update %v", next)
	}

	diff, err := planReplicationZone(client, next, config)
	if err != nil || diff == nil || diff.Attributes["tsig_key"] == nil {
		t.Fatalf("the plan after the refused update does not hold the secret: %v %v", diff, err)
	}
}

// replicationZoneProtocolErrors returns the errors of an answer of the provider protocol.
func replicationZoneProtocolErrors(diagnostics []*tfprotov5.Diagnostic) []string {
	var failed []string
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == tfprotov5.DiagnosticSeverityError {
			failed = append(failed, diagnostic.Summary+" "+diagnostic.Detail)
		}
	}
	return failed
}

// replicationZoneValue builds a value of the zone resource for the provider protocol.
func replicationZoneValue(p *protocolResource, name any, masters []string, attributes map[string]any) tftypes.Value {
	set := make([]tftypes.Value, 0, len(masters))
	for _, master := range masters {
		set = append(set, tftypes.NewValue(tftypes.String, master))
	}
	values := map[string]any{"zone_name": name, "masters": set}
	maps.Copy(values, attributes)
	return p.object(values)
}

// TestReplicationDNSZoneRefusedUpdateOverTheProtocol runs a refused update the way Terraform
// does. The secret the API refused does not reach the state. The masters do: the SDK takes a
// set from the plan also when the update failed. The refresh before the next plan reads the
// masters of the API back, so the next plan sends both changes again.
func TestReplicationDNSZoneRefusedUpdateOverTheProtocol(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	p := newProtocolResource(t, "myrasec_replication_dns_zone", domainTestClient(t, api))

	none := tftypes.NewValue(p.schema.ValueType(), nil)
	config := replicationZoneValue(p, "example.com", []string{"192.0.2.1", "2001:db8::1"}, replicationZoneKey("secret-one"))
	state := p.apply(none, p.plan(none, config), config)

	api.refuseUpdates = true
	config = replicationZoneValue(p, "example.com", []string{"192.0.2.2"}, replicationZoneKey("secret-two"))
	resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(p.plan(state, config)), Config: p.encode(config), PlannedPrivate: p.private,
	})
	if err != nil {
		t.Fatal(err)
	}
	failed := replicationZoneProtocolErrors(resp.Diagnostics)
	if len(failed) != 1 || !strings.Contains(failed[0], "updating replication DNS zone 7") {
		t.Fatalf("expected the refusal of the API, got %v", failed)
	}
	state, err = resp.NewState.Unmarshal(p.schema.ValueType())
	if err != nil {
		t.Fatal(err)
	}
	p.private = resp.Private
	if secret := valueText(t, p.attributes(state)["tsig_key"]); secret != "secret-one" {
		t.Fatalf("the state holds the secret %q after the refused update", secret)
	}

	state = p.read(state)
	if names := p.changed(state, p.plan(state, config)); !slices.Equal(names, []string{"masters", "tsig_key"}) {
		t.Fatalf("the plan after the refused update changes %v, want the masters and the secret", names)
	}
}

// TestReplicationDNSZoneReplacedWithoutSecret covers another zone_name for a zone that is
// managed without its secret. The new zone cannot take over the stored secret, so the plan
// refuses the replacement and names the reason. That matters most while parts of the key are
// not known yet: Terraform plans the new zone once more during the apply, after it deleted
// the old one. A refusal there leaves no zone at all. So a part that is not known yet counts
// as set. The test speaks the provider protocol: the plan of the SDK the other tests call
// plans the new zone in the same step.
func TestReplicationDNSZoneReplacedWithoutSecret(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	api.add(8, "Example.com", map[string]any{"tsigKeyName": "transfer", "tsigKeyAlgorithm": "hmac-sha256", "secret": "stored-secret"})
	p := newProtocolResource(t, "myrasec_replication_dns_zone", domainTestClient(t, api))
	state := p.read(p.object(map[string]any{"id": "8"}))

	key := map[string]any{"tsig_key_name": "transfer", "tsig_key_algorithm": "hmac-sha256"}
	unknown := tftypes.UnknownValue
	for _, tc := range []struct {
		name     string
		zoneName any
		// key overwrites parts of the key above.
		key      map[string]any
		secret   any
		refused  bool
		replaced bool
		// assumed tells that the refusal says it took a part of the key as set.
		assumed bool
	}{
		{name: "the same name", zoneName: "Example.com"},
		{name: "another case and a trailing dot", zoneName: "example.COM."},
		{name: "another name", zoneName: "example.org", refused: true},
		{name: "a name that is not known yet", zoneName: unknown, refused: true},
		{name: "another name with the secret", zoneName: "example.org", secret: "secret-one", replaced: true},
		{name: "a name that is not known yet with the secret", zoneName: unknown, secret: "secret-one", replaced: true},
		// A part of the key that is not known yet counts as set and a key needs the secret.
		// Left to the plan during the apply the refusal would come after Terraform deleted
		// the zone.
		{name: "another name, the algorithm not known yet", zoneName: "example.org", key: map[string]any{"tsig_key_algorithm": unknown}, refused: true, assumed: true},
		{name: "a name and an algorithm that are not known yet", zoneName: unknown, key: map[string]any{"tsig_key_algorithm": unknown}, refused: true, assumed: true},
		{name: "another name, the key name not known yet", zoneName: "example.org", key: map[string]any{"tsig_key_name": unknown}, refused: true, assumed: true},
		// Only a key name and an algorithm that both turn out empty would need no secret.
		// That cannot be told before the zone is deleted.
		{name: "another name, key name and algorithm not known yet", zoneName: "example.org", key: map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown}, refused: true, assumed: true},
		{name: "the same name, the algorithm not known yet", zoneName: "Example.com", key: map[string]any{"tsig_key_algorithm": unknown}},
		{name: "the same name, the key name not known yet", zoneName: "Example.com", key: map[string]any{"tsig_key_name": unknown}},
		// A secret that is not known yet can still turn out set.
		{name: "another name, algorithm and secret not known yet", zoneName: "example.org", key: map[string]any{"tsig_key_algorithm": unknown}, secret: unknown, replaced: true},
		{name: "another name, the whole key not known yet", zoneName: "example.org", key: map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown}, secret: unknown, replaced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attributes := maps.Clone(key)
			maps.Copy(attributes, tc.key)
			if tc.secret != nil {
				attributes["tsig_key"] = tc.secret
			}
			config := replicationZoneValue(p, tc.zoneName, []string{"192.0.2.1"}, attributes)
			resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
				TypeName: p.name, PriorState: p.encode(state), ProposedNewState: p.encode(p.proposed(state, config)), Config: p.encode(config), PriorPrivate: p.private,
			})
			if err != nil {
				t.Fatal(err)
			}

			failed := replicationZoneProtocolErrors(resp.Diagnostics)
			if tc.refused != (len(failed) == 1 && strings.Contains(failed[0], "tsig_key is required when zone_name changes")) || (!tc.refused && len(failed) != 0) {
				t.Errorf("errors of the plan = %v, want a refusal: %v", failed, tc.refused)
			}
			if tc.refused && len(failed) == 1 && strings.Contains(failed[0], "count as set") != tc.assumed {
				t.Errorf("the refusal %q names an assumed value, want %v", failed[0], tc.assumed)
			}
			replaced := false
			for _, attribute := range resp.RequiresReplace {
				replaced = replaced || attribute.Equal(tftypes.NewAttributePath().WithAttributeName("zone_name"))
			}
			if replaced != tc.replaced {
				t.Errorf("the plan replaces the zone: %v, want %v (%v)", replaced, tc.replaced, resp.RequiresReplace)
			}
		})
	}

	for _, request := range api.requests {
		if !strings.HasPrefix(request, "GET ") {
			t.Errorf("a plan sent %s", request)
		}
	}
}

// TestReplicationDNSZoneReplacedWithUnknownKey covers a zone without a key that gets another
// zone_name together with a key whose parts are not known yet. It also covers the plans
// Terraform asks for when it is told to replace a zone.
func TestReplicationDNSZoneReplacedWithUnknownKey(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	api.add(8, "example.com", nil)
	p := newProtocolResource(t, "myrasec_replication_dns_zone", domainTestClient(t, api))
	state := p.read(p.object(map[string]any{"id": "8"}))
	none := tftypes.NewValue(p.schema.ValueType(), nil)
	unknown := tftypes.UnknownValue

	plan := func(prior tftypes.Value, name string, attributes map[string]any) ([]string, bool) {
		t.Helper()
		config := replicationZoneValue(p, name, []string{"192.0.2.1"}, attributes)
		resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(prior), ProposedNewState: p.encode(p.proposed(prior, config)), Config: p.encode(config), PriorPrivate: p.private,
		})
		if err != nil {
			t.Fatal(err)
		}
		replaced := false
		for _, attribute := range resp.RequiresReplace {
			replaced = replaced || attribute.Equal(tftypes.NewAttributePath().WithAttributeName("zone_name"))
		}
		return replicationZoneProtocolErrors(resp.Diagnostics), replaced
	}

	for _, tc := range []struct {
		name       string
		zoneName   string
		attributes map[string]any
		// want is a part of the refusal, empty for a plan that passes.
		want     string
		replaced bool
	}{
		{name: "another name without a key", zoneName: "example.org", replaced: true},
		{name: "another name, key name and algorithm not known yet", zoneName: "example.org", attributes: map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown}, want: "tsig_key is required when a TSIG key is added to the zone"},
		{name: "another name, the key name not known yet", zoneName: "example.org", attributes: map[string]any{"tsig_key_name": unknown}, want: "tsig_key_algorithm is required with a tsig_key_name"},
		{name: "another name, the algorithm not known yet", zoneName: "example.org", attributes: map[string]any{"tsig_key_algorithm": unknown}, want: "need a tsig_key_name"},
		{name: "another name, key name and algorithm not known yet, with the secret", zoneName: "example.org", attributes: map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown, "tsig_key": "secret-one"}, replaced: true},
		{name: "another name, the whole key not known yet", zoneName: "example.org", attributes: map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown, "tsig_key": unknown}, replaced: true},
		// Nothing is deleted before the plan during the apply, which checks the values.
		{name: "the same name, key name and algorithm not known yet", zoneName: "example.com", attributes: map[string]any{"tsig_key_name": unknown, "tsig_key_algorithm": unknown}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failed, replaced := plan(state, tc.zoneName, tc.attributes)
			if tc.want == "" && len(failed) != 0 {
				t.Errorf("the plan is refused: %v", failed)
			}
			if tc.want != "" && (len(failed) != 1 || !strings.Contains(failed[0], tc.want) || !strings.Contains(failed[0], "count as set")) {
				t.Errorf("errors of the plan = %v, want one with %q that names the assumed values", failed, tc.want)
			}
			if replaced != tc.replaced {
				t.Errorf("the plan replaces the zone: %v, want %v", replaced, tc.replaced)
			}
		})
	}

	// A replacement Terraform is told to do (-replace) and a tainted zone: Terraform asks
	// for the plan of a new zone, without the old state, before it deletes anything. A zone
	// that is managed without its secret is refused there.
	api.add(9, "example.net", map[string]any{"tsigKeyName": "transfer", "tsigKeyAlgorithm": "hmac-sha256", "secret": "stored-secret"})
	keyed := p.read(p.object(map[string]any{"id": "9"}))
	key := map[string]any{"tsig_key_name": "transfer", "tsig_key_algorithm": "hmac-sha256"}
	if failed, replaced := plan(keyed, "example.net", key); len(failed) != 0 || replaced {
		t.Errorf("the plan of the unchanged zone: errors %v, replaced %v", failed, replaced)
	}
	failed, _ := plan(none, "example.net", key)
	if len(failed) != 1 || !strings.Contains(failed[0], "tsig_key is required when a TSIG key is added to the zone") || strings.Contains(failed[0], "count as set") {
		t.Errorf("the plan of the new zone without the secret: errors %v, want the missing secret", failed)
	}
	// With the secret it passes. So does a key that is not known yet: the provider cannot
	// tell this plan from the one of a new zone.
	for _, attributes := range []map[string]any{replicationZoneKey("secret-one"), {"tsig_key_name": unknown, "tsig_key_algorithm": unknown}} {
		if failed, _ := plan(none, "example.net", attributes); len(failed) != 0 {
			t.Errorf("the plan of the new zone with %v is refused: %v", attributes, failed)
		}
	}

	for _, request := range api.requests {
		if !strings.HasPrefix(request, "GET ") {
			t.Errorf("a plan sent %s", request)
		}
	}
}

// TestReplicationDNSZoneDeletedOutsideTerraform covers a zone that no longer exists: the
// refresh drops it from the state, an update reports it and a destroy succeeds.
func TestReplicationDNSZoneDeletedOutsideTerraform(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecReplicationDNSZone()
	ctx := context.Background()

	state, err := applyReplicationZone(t, client, nil, replicationZoneConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	api.rows = nil

	config := replicationZoneConfig(map[string]any{"masters": []any{"192.0.2.2"}})
	if _, err := applyReplicationZone(t, client, state, config); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("update of a missing zone: %v", err)
	}
	if api.count("PUT "+replicationZonesPath+"/7") != 0 {
		t.Fatalf("the update of a missing zone was sent: %v", api.requests)
	}
	if _, diags := r.Apply(ctx, state, &terraform.InstanceDiff{Destroy: true}, client); diags.HasError() {
		t.Fatalf("destroy of a missing zone: %v", diags)
	}
	if api.count("DELETE "+replicationZonesPath+"/7") != 1 {
		t.Fatalf("destroy did not reach the API: %v", api.requests)
	}
	refreshed, diags := r.RefreshWithoutUpgrade(ctx, state, client)
	if diags.HasError() || (refreshed != nil && refreshed.ID != "") {
		t.Fatalf("refresh of a missing zone: %v %v", refreshed, diags)
	}
}

// TestReplicationDNSZoneKeptOnError checks that only a missing zone leaves the state: an
// answer that says nothing about the zone must not plan a new one.
func TestReplicationDNSZoneKeptOnError(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accessError(w, status, "refused")
		}))

		state := &terraform.InstanceState{ID: "7", Attributes: map[string]string{"id": "7", "zone_name": "example.com"}}
		refreshed, diags := resourceMyrasecReplicationDNSZone().RefreshWithoutUpgrade(context.Background(), state, client)
		if !diags.HasError() || refreshed == nil || refreshed.ID != "7" {
			t.Errorf("status %d: state %v, diagnostics %v", status, refreshed, diags)
		}
	}
}

func TestReplicationDNSZoneImport(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecReplicationDNSZone()
	ctx := context.Background()

	// The search of the API would find both zones for "example.com".
	api.add(7, "sub.example.com", nil)
	api.add(8, "Example.com", map[string]any{"replicationMethod": "AXFR", "masters": []any{"192.0.2.8", "2001:db8::8"}})

	for _, id := range []string{"8", " 8 ", "example.com", "EXAMPLE.COM.", "Example.com"} {
		d := r.TestResourceData()
		d.SetId(id)
		imported, err := r.Importer.StateContext(ctx, d, client)
		if err != nil || len(imported) != 1 {
			t.Fatalf("import of %q: %v %v", id, imported, err)
		}
		state := imported[0].State()
		if state.ID != "8" || state.Attributes["zone_id"] != "8" || state.Attributes["zone_name"] != "Example.com" || state.Attributes["replication_method"] != "AXFR" {
			t.Fatalf("import of %q: state %v", id, state.Attributes)
		}
		config := map[string]any{"zone_name": "example.com", "replication_method": "AXFR", "masters": []any{"192.0.2.8", "2001:db8::8"}}
		requireNoReplicationZoneDiff(t, client, state, config)
	}

	for _, id := range []string{"", "9", "0", "-8", "8:8", "example.net", "ample.com", "com"} {
		d := r.TestResourceData()
		d.SetId(id)
		if _, err := r.Importer.StateContext(ctx, d, client); err == nil {
			t.Errorf("imported %q", id)
		}
	}
}

func TestReplicationDNSZonesDataSource(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)
	ds := dataSourceMyrasecReplicationDNSZones()
	ctx := context.Background()

	api.add(7, "example.com", map[string]any{"tsigKeyName": "transfer", "tsigKeyAlgorithm": "hmac-sha256", "secret": "must-not-leak", "masters": []any{"192.0.2.1", "2001:db8::1"}})
	api.add(8, "example.org", map[string]any{"replicationMethod": "AXFR"})
	api.add(9, "sub.example.org", nil)

	all := ds.TestResourceData()
	if diags := ds.ReadContext(ctx, all, client); diags.HasError() {
		t.Fatal(diags)
	}
	if all.Get("zones.#") != 3 || all.Get("zones.0.id") != 7 || all.Get("zones.0.zone_name") != "example.com" ||
		all.Get("zones.0.replication_method") != "IXFR" || all.Get("zones.0.masters.#") != 2 ||
		all.Get("zones.0.tsig_key_name") != "transfer" || all.Get("zones.0.tsig_key_algorithm") != "hmac-sha256" ||
		all.Get("zones.0.created") != "2026-10-01T00:00:01Z" || all.Get("zones.1.tsig_key_name") != "" || all.Get("zones.2.id") != 9 {
		t.Fatalf("zones %v", all.Get("zones"))
	}
	if strings.Contains(fmt.Sprint(all.State().Attributes), "must-not-leak") {
		t.Fatal("the data source exposes a TSIG secret")
	}

	filter := map[string]any{"search": "example.org", "replication_method": "AXFR"}
	filtered := schema.TestResourceDataRaw(t, ds.Schema, map[string]any{"filter": []any{filter}})
	if diags := ds.ReadContext(ctx, filtered, client); diags.HasError() {
		t.Fatal(diags)
	}
	if filtered.Get("zones.#") != 1 || filtered.Get("zones.0.id") != 8 {
		t.Fatalf("filtered zones %v", filtered.Get("zones"))
	}
	if !reflect.DeepEqual(api.queries, []string{"search= replicationMethod=", "search=example.org replicationMethod=AXFR"}) {
		t.Fatalf("queries %v", api.queries)
	}
	if all.Id() == "" || all.Id() == filtered.Id() {
		t.Fatalf("IDs %q and %q", all.Id(), filtered.Id())
	}

	if diags := ds.Validate(terraform.NewResourceConfigRaw(map[string]any{"filter": []any{map[string]any{"replication_method": "NOTIFY"}}})); !diags.HasError() {
		t.Error("accepted an unknown replication method as filter")
	}
}

// TestReplicationDNSZonesDataSourcePages checks that the list is read to its end.
func TestReplicationDNSZonesDataSourcePages(t *testing.T) {
	api := &replicationZoneAPI{t: t}
	client := domainTestClient(t, api)
	ds := dataSourceMyrasecReplicationDNSZones()

	for i := range listPageSize + 1 {
		api.add(i+1, fmt.Sprintf("zone-%d.example.com", i), nil)
	}

	d := ds.TestResourceData()
	if diags := ds.ReadContext(context.Background(), d, client); diags.HasError() {
		t.Fatal(diags)
	}
	// Two pages in each of the two walks a list of more than one page gets.
	if d.Get("zones.#") != listPageSize+1 || api.count("GET "+replicationZonesPath) != 4 {
		t.Fatalf("%v zones in %d requests", d.Get("zones.#"), api.count("GET "+replicationZonesPath))
	}
}
