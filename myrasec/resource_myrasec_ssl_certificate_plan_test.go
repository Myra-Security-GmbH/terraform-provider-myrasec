package myrasec

import (
	"context"
	"slices"
	"strings"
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
// plan updates the certificate and key only: the update uploads the configured certificate.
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
