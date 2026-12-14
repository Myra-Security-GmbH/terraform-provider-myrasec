package myrasec

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// TestSSLCertificatePlanWithValuesKnownAfterApply plans certificates over the plugin protocol.
// A certificate or a key that comes from another resource of the same run is unknown in the
// plan: the plan must not fail on it, the plan of the apply checks it with the known value
// and must not differ from the first plan in a value the first one fixed. The state of an
// imported certificate holds neither certificate nor key, with ignore_changes on both Terraform
// plans those empty values and the apply sends no certificate material: the plan must not fail
// on them. With ignore_changes on only one of them the apply would upload the other one with
// an empty partner, the plan refuses that. Values an apply would send are still checked.
func TestSSLCertificatePlanWithValuesKnownAfterApply(t *testing.T) {
	t.Parallel()

	fixtures := sslCertificateCrudGenerated()
	_, client := lifecycleClient(t, nil)
	p := newProtocolResource(t, "myrasec_ssl_certificate", client)
	unknown := tftypes.UnknownValue

	none := tftypes.NewValue(p.schema.ValueType(), nil)
	imported := p.object(map[string]any{
		"id": "7", "certificate_id": 7, "domain_name": "example.com", "domain_id": 1,
		"subject": "CN=example.com", "fingerprint": "fp", "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
	})
	stored := p.object(map[string]any{
		"id": "7", "certificate_id": 7, "domain_name": "example.com", "domain_id": 1, "certificate": fixtures.certificate, "key": fixtures.ecKey,
		"subject": "CN=example.com", "fingerprint": "fp", "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
	})
	config := func(certificate, key any) tftypes.Value {
		return p.object(map[string]any{"domain_name": "example.com", "certificate": certificate, "key": key})
	}
	// plan stands in for Terraform: ignore_changes replaces the listed attributes of the
	// configuration with their prior values before the plan.
	plan := func(t *testing.T, prior, config tftypes.Value, ignored ...string) (tftypes.Value, []string) {
		t.Helper()
		config = p.ignoring(config, prior, ignored)
		resp, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(prior), ProposedNewState: p.encode(p.proposed(prior, config)), Config: p.encode(config),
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
		if len(errs) > 0 {
			return tftypes.Value{}, errs
		}
		planned, err := resp.PlannedState.Unmarshal(p.schema.ValueType())
		if err != nil {
			t.Fatal(err)
		}
		return planned, nil
	}

	priors := map[string]tftypes.Value{"create": none, "import": imported, "update": stored}
	for name, prior := range priors {
		for _, tc := range []struct {
			name             string
			certificate, key any
		}{
			{"unknown certificate and key", unknown, unknown},
			{"unknown certificate", unknown, fixtures.ecKey},
			{"unknown key", fixtures.certificate, unknown},
		} {
			t.Run(name+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				first, errs := plan(t, prior, config(tc.certificate, tc.key))
				if len(errs) > 0 {
					t.Fatalf("the plan failed: %v", errs)
				}
				final, errs := plan(t, prior, config(fixtures.certificate, fixtures.ecKey))
				if len(errs) > 0 {
					t.Fatalf("the plan of the apply failed: %v", errs)
				}
				planned := p.attributes(final)
				for attribute, value := range p.attributes(first) {
					if value.IsFullyKnown() && !value.Equal(planned[attribute]) {
						t.Errorf("%s is %v in the plan and %v in the plan of the apply", attribute, value, planned[attribute])
					}
				}
				// The plan of the apply still refuses a key of another certificate
				if _, errs := plan(t, prior, config(fixtures.certificate, fixtures.otherKey)); len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "does not match") {
					t.Errorf("the plan of the apply with a key of another certificate = %v, want the mismatch", errs)
				}
			})
		}

		t.Run(name+", known values", func(t *testing.T) {
			t.Parallel()
			for _, ignored := range [][]string{nil, {"certificate", "key"}} {
				if _, errs := plan(t, prior, config(fixtures.certificate, fixtures.ecKey), ignored...); len(errs) > 0 {
					t.Errorf("the plan with ignore_changes on %v failed: %v", ignored, errs)
				}
				for _, bad := range []struct{ certificate, key, want string }{
					{"no certificate", fixtures.ecKey, "Failed to decode PEM block for certificate"},
					{fixtures.certificate, "no key", "failed to decode PEM block for private key"},
					{fixtures.certificate, fixtures.otherKey, "does not match"},
				} {
					_, errs := plan(t, prior, config(bad.certificate, bad.key), ignored...)
					// With ignore_changes on a state, the planned values are those of the
					// state: nothing of the configuration is uploaded, so it is not checked.
					if ignored != nil && !prior.IsNull() {
						if len(errs) > 0 {
							t.Errorf("the plan with ignore_changes on %v failed on values it does not upload: %v", ignored, errs)
						}
						continue
					}
					if len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), bad.want) {
						t.Errorf("the plan with ignore_changes on %v = %v, want an error that holds %q", ignored, errs, bad.want)
					}
				}
			}
		})
	}

	// ignore_changes on only one of the two after an import
	for _, ignored := range []string{"certificate", "key"} {
		t.Run("import, ignore_changes on "+ignored+" only", func(t *testing.T) {
			t.Parallel()
			_, errs := plan(t, imported, config(fixtures.certificate, fixtures.ecKey), ignored)
			if len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "list both certificate and key in ignore_changes") {
				t.Errorf("the plan = %v, want the refusal of a one-sided ignore_changes", errs)
			}
		})
	}

	// With ignore_changes the configured values may also be unknown
	t.Run("import, unknown values and ignore_changes", func(t *testing.T) {
		t.Parallel()
		if _, errs := plan(t, imported, config(unknown, unknown), "certificate", "key"); len(errs) > 0 {
			t.Fatalf("the plan failed: %v", errs)
		}
	})
}

// TestSSLCertificatePlanAfterImport imports a certificate over the plugin protocol, refreshes
// it and plans the configuration that wrote it. The state of an import holds neither the
// certificate nor the key. With ignore_changes on both the plan must be empty. Without it the
// plan updates the certificate and key only, see TestSSLCertificateApplyAfterImport for the
// apply of that plan.
func TestSSLCertificatePlanAfterImport(t *testing.T) {
	t.Parallel()

	fixtures := sslCertificateCrudGenerated()
	_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{sslCertificateCrudSingle: lifecycleData(sslCertificateCrudJSON(nil))})
	p := newProtocolResource(t, "myrasec_ssl_certificate", client)

	resp, err := p.server.ImportResourceState(context.Background(), &tfprotov5.ImportResourceStateRequest{TypeName: p.name, ID: "example.com:7"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.ImportedResources) != 1 {
		t.Fatalf("imported = %v with %v, want one resource", resp.ImportedResources, resp.Diagnostics)
	}
	imported := p.decode("import", resp.ImportedResources[0].State, resp.Diagnostics)
	// A state imported by an earlier version holds neither of the two values
	earlier := p.attributes(imported)
	earlier["cert_refresh_forced"] = tftypes.NewValue(tftypes.Bool, nil)
	earlier["cert_to_refresh"] = tftypes.NewValue(tftypes.Number, nil)
	states := map[string]tftypes.Value{
		"imported":                       p.read(imported),
		"imported by an earlier version": p.read(tftypes.NewValue(p.schema.ValueType(), earlier)),
	}
	config := p.object(map[string]any{"domain_name": "example.com", "certificate": fixtures.certificate, "key": fixtures.ecKey})

	for _, tc := range []struct {
		name    string
		state   string
		ignored []string
		want    []string
	}{
		{name: "with ignore_changes on certificate and key", state: "imported", ignored: []string{"certificate", "key"}},
		{name: "without ignore_changes", state: "imported", want: []string{"certificate", "key"}},
		{name: "imported by an earlier version, with ignore_changes", state: "imported by an earlier version", ignored: []string{"certificate", "key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imported := states[tc.state]
			configured := p.ignoring(config, imported, tc.ignored)
			planned := p.plan(imported, configured)
			if got := p.changed(imported, planned); !slices.Equal(got, tc.want) {
				t.Errorf("the plan after the import changes %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSSLCertificateApplyAfterImport imports a certificate over the plugin protocol and
// applies a configuration with its certificate and key. The state of the import holds
// neither, so the plan sets both. The API refuses to store a certificate of a domain a second
// time: the apply must not upload the certificate it holds already, in whatever notation the
// configuration writes it. The state takes the configured certificate and key and the next
// plan is empty. Other arguments are sent with an update that carries neither certificate nor
// key: the API refuses an update whose certificate or key is not the text it stores. The
// same holds for the update a destroy starts with. Only another certificate is uploaded, as
// the replacement of the imported one.
func TestSSLCertificateApplyAfterImport(t *testing.T) {
	t.Parallel()

	const update = "PUT /domain/1/certificates/7"
	fixtures := sslCertificateCrudGenerated()

	// The key of the certificate as a "PRIVATE KEY": the same key in another text
	ecBlock, _ := pem.Decode([]byte(fixtures.ecKey))
	ecKey, err := x509.ParseECPrivateKey(ecBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8Key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	windowsCertificate := strings.ReplaceAll(fixtures.certificate, "\n", "\r\n")

	subdomains := []tftypes.Value{tftypes.NewValue(tftypes.String, "www.example.com")}

	for _, tc := range []struct {
		name             string
		certificate, key string
		// arguments are further arguments of the configuration
		arguments map[string]any
		// want are the requests of the apply
		want []string
	}{
		{name: "the imported certificate", certificate: fixtures.certificate, key: fixtures.ecKey},
		{name: "the imported certificate in another notation", certificate: windowsCertificate, key: pkcs8Key},
		{
			name: "the imported certificate with subdomains", certificate: fixtures.certificate, key: fixtures.ecKey,
			arguments: map[string]any{"subdomains": subdomains}, want: []string{update},
		},
		{
			name: "another certificate", certificate: fixtures.otherCertificate, key: fixtures.otherKey,
			want: []string{sslCertificateCrudSettings, sslCertificateCrudCreate},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// stored is the certificate the API holds. The stand-in answers one request at
			// a time, so the answers share it without a lock.
			stored := sslCertificateCrudJSON(nil)
			api, _ := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				sslCertificateCrudSingle: func(w http.ResponseWriter, r lifecycleRequest) { lifecycleData(stored)(w, r) },
				update: func(w http.ResponseWriter, r lifecycleRequest) {
					stored = sslCertificateCrudJSON(map[string]any{"subdomains": r.body["subdomains"], "modified": "2026-10-03T09:00:00+0200"})
					lifecycleData(stored)(w, r)
				},
				sslCertificateCrudSettings: lifecycleSettings(map[string]any{"ip_lock": false}),
				sslCertificateCrudCreate: lifecycleData(sslCertificateCrudJSON(map[string]any{
					"id": 8, "fingerprint": sslCertificateCrudFingerprint(fixtures.otherCertificate),
				})),
			})
			// The delete of a certificate has no body. The stand-in reads one from every
			// write, so the delete is answered and counted here.
			var deletes atomic.Int32
			client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete && r.URL.Path == "/domain/1/certificates/7" {
					deletes.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				api.ServeHTTP(w, r)
			}))
			p := newProtocolResource(t, "myrasec_ssl_certificate", client)

			resp, err := p.server.ImportResourceState(context.Background(), &tfprotov5.ImportResourceStateRequest{TypeName: p.name, ID: "example.com:7"})
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.ImportedResources) != 1 {
				t.Fatalf("imported = %v with %v, want one resource", resp.ImportedResources, resp.Diagnostics)
			}
			imported := p.read(p.decode("import", resp.ImportedResources[0].State, resp.Diagnostics))

			values := map[string]any{"domain_name": "example.com", "certificate": tc.certificate, "key": tc.key}
			for name, value := range tc.arguments {
				values[name] = value
			}
			config := p.object(values)

			planned := p.plan(imported, config)
			sent := len(api.routes())
			applied := p.apply(imported, planned, config)
			if got := slices.DeleteFunc(api.routes()[sent:], lifecycleLookup); !slices.Equal(got, tc.want) {
				t.Fatalf("requests of the apply = %v, want %v", got, tc.want)
			}

			state := p.attributes(applied)
			if got := valueText(t, state["certificate"]); got != tc.certificate {
				t.Errorf("certificate in the state = %q, want the configured one", got)
			}
			if got := valueText(t, state["key"]); got != tc.key {
				t.Errorf("key in the state differs from the configured one")
			}

			if slices.Contains(tc.want, sslCertificateCrudCreate) {
				body := api.last(sslCertificateCrudCreate).body
				if body["cert"] != tc.certificate || body["key"] != tc.key || body["certToRefresh"] != float64(7) {
					t.Errorf("the upload holds the certificate %v and replaces %v, want the configured certificate in place of 7", body["cert"], body["certToRefresh"])
				}
				if got := valueText(t, state["id"]); got != "8" {
					t.Errorf("id in the state = %q, want the one of the uploaded certificate", got)
				}
				return
			}

			if slices.Contains(tc.want, update) {
				body := api.last(update).body
				if _, ok := body["cert"]; ok {
					t.Errorf("the update carries a certificate")
				}
				if _, ok := body["key"]; ok {
					t.Errorf("the update carries a key")
				}
				if got := sslCertificateCrudStrings(t, body, "subdomains", ""); !slices.Equal(got, []string{"www.example.com"}) {
					t.Errorf("subdomains of the update = %v, want [www.example.com]", got)
				}
			}

			// The next run plans nothing
			refreshed := p.read(applied)
			if got := p.changed(refreshed, p.plan(refreshed, config)); len(got) != 0 {
				t.Errorf("the plan after the apply changes %v, want nothing", got)
			}

			// A later change of another argument is an update without certificate and key
			if tc.arguments != nil {
				return
			}
			values["subdomains"] = subdomains
			config = p.object(values)
			sent = len(api.routes())
			applied = p.apply(refreshed, p.plan(refreshed, config), config)
			if got := slices.DeleteFunc(api.routes()[sent:], lifecycleLookup); !slices.Equal(got, []string{update}) {
				t.Fatalf("requests of the later apply = %v, want %v", got, []string{update})
			}
			body := api.last(update).body
			if _, ok := body["cert"]; ok {
				t.Errorf("the later update carries a certificate")
			}
			if _, ok := body["key"]; ok {
				t.Errorf("the later update carries a key")
			}

			// The destroy takes the subdomains off with an update before it deletes
			none := tftypes.NewValue(p.schema.ValueType(), nil)
			current := p.read(applied)
			sent = len(api.routes())
			if destroyed := p.apply(current, none, none); !destroyed.IsNull() {
				t.Errorf("state after the destroy = %v, want none", destroyed)
			}
			if got := slices.DeleteFunc(api.routes()[sent:], lifecycleLookup); !slices.Equal(got, []string{update}) || deletes.Load() != 1 {
				t.Fatalf("requests of the destroy = %v and %d deletes, want %v and one delete", got, deletes.Load(), []string{update})
			}
			body = api.last(update).body
			if _, ok := body["cert"]; ok {
				t.Errorf("the update of the destroy carries a certificate")
			}
			if _, ok := body["key"]; ok {
				t.Errorf("the update of the destroy carries a key")
			}
		})
	}
}
