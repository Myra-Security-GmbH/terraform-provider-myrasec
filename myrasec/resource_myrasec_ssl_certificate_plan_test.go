package myrasec

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// TestSSLCertificatePlanWithUnknownValues pins the plan time check of the certificate and the
// key (SB-3439). A value interpolated from another resource or data source of the same run is
// unknown in the plan: the plan must not fail on it, the apply-time plan checks it. Known
// values are still checked.
func TestSSLCertificatePlanWithUnknownValues(t *testing.T) {
	fixtures := sslCertificateCrudGenerated()

	for _, tc := range []struct {
		name, certificate, key, wantErr string
	}{
		{name: "unknown certificate and key", certificate: unknownConfigValue, key: unknownConfigValue},
		{name: "unknown certificate", certificate: unknownConfigValue, key: fixtures.ecKey},
		{name: "unknown key", certificate: fixtures.certificate, key: unknownConfigValue},
		{name: "matching pair", certificate: fixtures.certificate, key: fixtures.ecKey},
		{name: "certificate is no PEM", certificate: "no certificate", key: fixtures.ecKey, wantErr: "Failed to decode PEM block for certificate"},
		{name: "key is no PEM", certificate: fixtures.certificate, key: "no key", wantErr: "failed to decode PEM block for private key"},
		{name: "key of another certificate", certificate: fixtures.certificate, key: fixtures.otherKey, wantErr: "does not match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := terraform.NewResourceConfigRaw(map[string]any{
				"domain_name": "example.com",
				"certificate": tc.certificate,
				"key":         tc.key,
			})

			_, err := resourceMyrasecSSLCertificate().Diff(context.Background(), nil, config, nil)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("plan failed: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("plan error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}
