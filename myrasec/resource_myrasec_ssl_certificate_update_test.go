package myrasec

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	staleCertCreatePath = "/domain/1/certificates"
	staleSettingsPath   = "/domain/1/ALL-1/settings"
	stateCertificate    = "certificate in the state"
	stateKey            = "key in the state"
)

// sslCertificateUpdateData builds the resource data of an update of certificate 7. The state
// holds "www.example.com" and "old.example.com", the plan drops "old.example.com". changed
// lists further attributes the plan sets to another value.
func sslCertificateUpdateData(t *testing.T, r *schema.Resource, changed map[string]string) *schema.ResourceData {
	t.Helper()

	state := &terraform.InstanceState{
		ID: "7",
		Attributes: map[string]string{
			"id":                  "7",
			"certificate_id":      "7",
			"domain_name":         "example.com",
			"domain_id":           "1",
			"certificate":         stateCertificate,
			"key":                 stateKey,
			"fingerprint":         stateFingerprint,
			"configuration_name":  stateConfiguration,
			"modified":            plannedModified,
			"created":             plannedModified,
			"cert_refresh_forced": "true",
			"cert_to_refresh":     "0",
			"subdomains.#":        "2",
		},
	}
	for _, subdomain := range []string{"www.example.com", "old.example.com"} {
		state.Attributes["subdomains."+schemaHashString(subdomain)] = subdomain
	}

	diff := &terraform.InstanceDiff{Attributes: map[string]*terraform.ResourceAttrDiff{
		"subdomains.#": {Old: "2", New: "1"},
		"subdomains." + schemaHashString("old.example.com"): {Old: "old.example.com", New: "", NewRemoved: true},
		"subdomains." + schemaHashString("www.example.com"): {Old: "www.example.com", New: "www.example.com"},
	}}
	for attribute, value := range changed {
		diff.Attributes[attribute] = &terraform.ResourceAttrDiff{Old: state.Attributes[attribute], New: value}
	}

	d, err := schemaMapData(r, state, diff)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestSSLCertificateUpdateRetriesThroughTheResource runs the update of the resource itself. A
// DNS record deleted in the same apply took "old.example.com" off the certificate, so the API
// refuses the first PUT as edited in the meantime. The update has to read the certificate and
// send the PUT once more with the stored timestamp.
func TestSSLCertificateUpdateRetriesThroughTheResource(t *testing.T) {
	r := resourceMyrasecSSLCertificate()
	srv := &staleCertServer{
		t:         t,
		putStatus: []int{http.StatusBadRequest, http.StatusOK},
		getStatus: http.StatusOK,
		read:      deletedRecordServer(),
	}
	client := domainTestClient(t, srv)
	d := sslCertificateUpdateData(t, r, nil)

	diags := r.UpdateContext(context.Background(), d, client)
	for _, diagnostic := range diags {
		t.Errorf("unexpected diagnostic: %s: %s", diagnostic.Summary, diagnostic.Detail)
	}

	if want := []string{plannedModified, serverSideModified}; !slices.Equal(srv.putModified, want) {
		t.Errorf("PUT modified timestamps = %v, want %v", srv.putModified, want)
	}
	for i, subdomains := range srv.putSubdomains {
		if !slices.Equal(subdomains, []string{"www.example.com"}) {
			t.Errorf("PUT #%d sent subdomains %v, want the planned [www.example.com]", i+1, subdomains)
		}
	}
	if srv.gets != 1 {
		t.Errorf("re-reads = %d, want 1", srv.gets)
	}
	if got := d.Get("modified").(string); got != "2026-10-01T08:00:00Z" {
		t.Errorf("modified in the state = %q, want the timestamp of the second PUT", got)
	}
	if got := setToStrings(d.Get("subdomains")); !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("subdomains in the state = %v, want [www.example.com]", got)
	}
}

// TestSSLCertificateReplaceIsNotRetried covers the other branch of the update: a changed
// certificate or key replaces the certificate with a POST. The retry belongs to the PUT only. A
// replace the API refuses with the same message is reported and sent once. Before the POST
// the update reads the settings of the domain. It warns about an enabled IP lock and about
// settings it could not read.
func TestSSLCertificateReplaceIsNotRetried(t *testing.T) {
	cases := []struct {
		name    string
		changed map[string]string
		// settings is the answer to the read of the domain settings. settingsRefused answers
		// it with an error instead.
		settings        map[string]any
		settingsRefused bool
		warnings        []string
	}{
		{name: "certificate changed", changed: map[string]string{"certificate": "another certificate"}},
		{name: "key changed", changed: map[string]string{"key": "another key"}},
		{
			name:     "IP lock disabled",
			changed:  map[string]string{"certificate": "another certificate"},
			settings: map[string]any{"ip_lock": false},
		},
		{
			name:     "IP lock enabled",
			changed:  map[string]string{"certificate": "another certificate"},
			settings: map[string]any{"ip_lock": true},
			warnings: []string{"IP lock is enabled for this domain"},
		},
		{
			name:            "settings not readable",
			changed:         map[string]string{"certificate": "another certificate"},
			settingsRefused: true,
			warnings:        []string{"Could not verify the IP lock setting before refreshing the certificate"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := resourceMyrasecSSLCertificate()
			// The stand-in for the PUT and the read expects neither of them here.
			srv := &staleCertServer{t: t, getStatus: http.StatusOK, read: deletedRecordServer()}
			var replaces []map[string]any
			var order []string
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodPost && req.URL.Path == staleCertCreatePath:
					order = append(order, "replace")
					replaces = append(replaces, accessRequest(t, req))
					accessError(w, http.StatusBadRequest, staleMessage)
				case req.Method == http.MethodGet && req.URL.Path == staleSettingsPath:
					order = append(order, "settings")
					if tc.settingsRefused {
						accessError(w, http.StatusForbidden, "access denied")
						return
					}
					settings := tc.settings
					if settings == nil {
						settings = map[string]any{}
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(settings)
				default:
					srv.ServeHTTP(w, req)
				}
			}))
			d := sslCertificateUpdateData(t, r, tc.changed)

			diags := r.UpdateContext(context.Background(), d, client)

			var reported int
			var warnings []string
			for _, diagnostic := range diags {
				switch {
				case diagnostic.Severity == diag.Warning:
					warnings = append(warnings, diagnostic.Summary)
				case diagnostic.Summary == "Error updating SSL certificate" && strings.Contains(diagnostic.Detail, staleMessage):
					reported++
				default:
					t.Errorf("unexpected diagnostic: %s: %s", diagnostic.Summary, diagnostic.Detail)
				}
			}
			if reported != 1 {
				t.Errorf("the refused replace is reported %d times, want 1", reported)
			}
			if !slices.Equal(warnings, tc.warnings) {
				t.Errorf("warnings = %q, want %q", warnings, tc.warnings)
			}
			if want := []string{"settings", "replace"}; !slices.Equal(order, want) {
				t.Fatalf("requests = %v, want %v", order, want)
			}
			if got := replaces[0]["certToRefresh"]; got != float64(7) {
				t.Errorf("the replace names certificate %v, want 7", got)
			}
			// The POST creates the new certificate, the ID of the replaced one must not be in it
			if id, sent := replaces[0]["id"]; sent {
				t.Errorf("the replace sends the id %v, want none", id)
			}
			if len(srv.putModified) != 0 || srv.gets != 0 {
				t.Errorf("the replace sent %d PUTs and %d re-reads, want none", len(srv.putModified), srv.gets)
			}
		})
	}
}
