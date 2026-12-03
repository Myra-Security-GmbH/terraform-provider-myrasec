package myrasec

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// tagSettingsAPI stands in for the settings of tag 7. Like the API it only returns what the
// tag stores: a setting that is written as null is removed and left out of every answer. It
// never returns a private key.
type tagSettingsAPI struct {
	t      *testing.T
	stored map[string]any
	writes int
}

func (a *tagSettingsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/tags/7":
		accessResponse(w, []any{map[string]any{"id": 7, "name": "tag", "type": "CONFIG"}})
	case r.Method == http.MethodGet && r.URL.Path == "/tag/7/settings":
		settings := map[string]any{}
		for name, value := range a.stored {
			settings[name] = value
		}
		if _, ok := settings[settingsPrivateKey]; ok {
			settings[settingsPrivateKey] = []any{redactedPrivateKey}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"settings": settings})
	case r.Method == http.MethodPut && r.URL.Path == "/tag/7/settings":
		a.writes++
		for name, value := range accessRequest(a.t, r) {
			if value == nil {
				delete(a.stored, name)
				continue
			}
			a.stored[name] = value
		}
		accessResponse(w, []any{map[string]any{}})
	default:
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

// TestTagSettingsRefreshResetsWhatTheTagNoLongerStores removes settings from a tag outside of
// Terraform. The refresh has to take them out of the state, the next plan has to name each of
// them and the apply has to write them again with their values. Without the reset the state
// keeps the last values, the plan only names available_attributes and outputs report values
// the tag does not store. The refresh must not touch anything else: an attribute that was
// never set stays null.
func TestTagSettingsRefreshResetsWhatTheTagNoLongerStores(t *testing.T) {
	api := &tagSettingsAPI{t: t, stored: map[string]any{}}
	p := newProtocolResource(t, "myrasec_tag_settings", domainTestClient(t, api))

	config := p.object(map[string]any{
		"tag_id":       7,
		"only_https":   true,
		"host_header":  "origin.example.com",
		"hsts_max_age": 600,
		"limit_allowed_http_method": []tftypes.Value{
			tftypes.NewValue(tftypes.String, "GET"),
			tftypes.NewValue(tftypes.String, "POST"),
		},
	})
	configured := []string{"host_header", "hsts_max_age", "limit_allowed_http_method", "only_https"}

	none := tftypes.NewValue(p.schema.ValueType(), nil)
	state := p.apply(none, p.plan(none, config), config)
	if got := sortedKeys(api.stored); !slices.Equal(got, configured) {
		t.Fatalf("the create stored %v, want %v", got, configured)
	}
	created := api.snapshot()

	// Removed outside of Terraform, for example in the web interface
	removed := []string{"host_header", "hsts_max_age", "limit_allowed_http_method"}
	for _, name := range removed {
		delete(api.stored, name)
	}
	lost := append([]string{"available_attributes"}, removed...)

	refreshed := p.read(state)
	if got := p.changed(state, refreshed); !slices.Equal(got, lost) {
		t.Errorf("the refresh changed %v, want %v", got, lost)
	}
	empty := p.attributes(p.object(map[string]any{
		"host_header":               "",
		"hsts_max_age":              0,
		"limit_allowed_http_method": []tftypes.Value{},
	}))
	for _, name := range removed {
		if value := p.attributes(refreshed)[name]; !value.Equal(empty[name]) {
			t.Errorf("the refresh left %s at %s", name, value)
		}
	}

	planned := p.plan(refreshed, config)
	if got := p.changed(refreshed, planned); !slices.Equal(got, lost) {
		t.Errorf("the plan after the refresh changes %v, want %v", got, lost)
	}

	writes := api.writes
	applied := p.apply(refreshed, planned, config)
	if api.writes != writes+1 {
		t.Errorf("the apply sent %d writes, want 1", api.writes-writes)
	}
	if !reflect.DeepEqual(api.stored, created) {
		t.Errorf("the tag stores %v after the apply, want %v", api.stored, created)
	}
	// Terraform takes a set from the plan whatever the read after the apply wrote, so the
	// state the apply returns proves little. The refresh after it reads the tag again.
	again := p.read(applied)
	if got := withoutID(p.changed(state, again)); len(got) != 0 {
		t.Errorf("the state after the apply and a refresh differs from the one after the create in %v", got)
	}
	if got := p.changed(again, p.plan(again, config)); len(got) != 0 {
		t.Errorf("the plan after the apply still changes %v", got)
	}
}

// TestTagSettingsRefreshResetsARemovedCertificate removes the certificate of a certificate
// and key pair from a tag outside of Terraform. The API never returns the key, so the key
// stays in the state. The certificate has to leave it, the plan has to name it and the apply
// has to write the pair again.
func TestTagSettingsRefreshResetsARemovedCertificate(t *testing.T) {
	api := &tagSettingsAPI{t: t, stored: map[string]any{}}
	p := newProtocolResource(t, "myrasec_tag_settings", domainTestClient(t, api))

	config := p.object(map[string]any{
		"tag_id":            7,
		settingsCertificate: []tftypes.Value{tftypes.NewValue(tftypes.String, "certificate")},
		settingsPrivateKey:  []tftypes.Value{tftypes.NewValue(tftypes.String, "private key")},
	})

	none := tftypes.NewValue(p.schema.ValueType(), nil)
	state := p.apply(none, p.plan(none, config), config)
	if got, want := sortedKeys(api.stored), []string{settingsCertificate, settingsPrivateKey}; !slices.Equal(got, want) {
		t.Fatalf("the create stored %v, want %v", got, want)
	}
	created := api.snapshot()

	delete(api.stored, settingsCertificate)
	lost := []string{"available_attributes", settingsCertificate}

	refreshed := p.read(state)
	if got := p.changed(state, refreshed); !slices.Equal(got, lost) {
		t.Errorf("the refresh changed %v, want %v", got, lost)
	}
	planned := p.plan(refreshed, config)
	if got := p.changed(refreshed, planned); !slices.Equal(got, lost) {
		t.Errorf("the plan after the refresh changes %v, want %v", got, lost)
	}

	applied := p.apply(refreshed, planned, config)
	if !reflect.DeepEqual(api.stored, created) {
		t.Errorf("the tag stores %v after the apply, want %v", api.stored, created)
	}
	again := p.read(applied)
	if got := withoutID(p.changed(state, again)); len(got) != 0 {
		t.Errorf("the state after the apply and a refresh differs from the one after the create in %v", got)
	}
	if got := p.changed(again, p.plan(again, config)); len(got) != 0 {
		t.Errorf("the plan after the apply still changes %v", got)
	}
}

// snapshot copies what the tag stores, in the types a decoded request has.
func (a *tagSettingsAPI) snapshot() map[string]any {
	a.t.Helper()
	encoded, err := json.Marshal(a.stored)
	if err != nil {
		a.t.Fatal(err)
	}
	stored := map[string]any{}
	if err := json.Unmarshal(encoded, &stored); err != nil {
		a.t.Fatal(err)
	}

	return stored
}

// withoutID drops the ID from a list of changed attributes: it is the time of the last
// write and differs between two applies.
func withoutID(names []string) []string {
	return slices.DeleteFunc(names, func(name string) bool { return name == "id" })
}

func sortedKeys(values map[string]any) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)

	return names
}
