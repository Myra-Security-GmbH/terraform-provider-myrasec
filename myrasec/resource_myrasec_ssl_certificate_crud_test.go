package myrasec

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	sslCertificateCrudCreate   = "POST /domain/1/certificates"
	sslCertificateCrudSingle   = "GET /domain/1/ssl/certificates/7"
	sslCertificateCrudSettings = "GET /domain/1/ALL-1/settings"
)

// sslCertificateCrudFixtures holds certificates the tests generate for themselves, with the
// private key in the forms the plan accepts. The plan parses both and compares the keys, so
// placeholders do not pass it.
type sslCertificateCrudFixtures struct {
	// certificate is self-signed for www.example.com and belongs to the ECDSA key ecKey, an
	// "EC PRIVATE KEY"
	certificate, ecKey string
	// mirroredKey is an "EC PRIVATE KEY" whose public point is the one of ecKey with the
	// opposite Y coordinate: the two keys share the X coordinate
	mirroredKey string
	// otherCertificate and otherKey are a second self-signed ECDSA pair
	otherCertificate, otherKey string
	// rsaCertificate is self-signed for www.example.org and belongs to the RSA key rsaKey,
	// an "RSA PRIVATE KEY". otherRSAKey is another RSA key.
	rsaCertificate, rsaKey, otherRSAKey string
	// ed25519Certificate belongs to the Ed25519 key ed25519Key
	ed25519Certificate, ed25519Key string
	// chainCertificate is the certificate of a chain for www.example.com and
	// shop.example.com. It belongs to the ECDSA key chainKey, a "PRIVATE KEY". issuingCA
	// issued it and intermediateCA issued issuingCA. The root that issued intermediateCA is
	// no part of the fixtures.
	chainCertificate, chainKey, issuingCA, intermediateCA string
}

var sslCertificateCrudGenerated = sync.OnceValue(func() sslCertificateCrudFixtures {
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	ecKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		return key
	}
	template := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		}
	}
	// served returns the template of a certificate for the names of a server and authority
	// the one of a certificate authority
	served := func(serial int64, names ...string) *x509.Certificate {
		certificate := template(serial, names[0])
		certificate.DNSNames, certificate.KeyUsage = names, x509.KeyUsageDigitalSignature
		certificate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		return certificate
	}
	authority := func(serial int64, name string) *x509.Certificate {
		certificate := template(serial, name)
		certificate.IsCA, certificate.BasicConstraintsValid = true, true
		certificate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		return certificate
	}
	// issue returns the certificate the issuer signs for the public key
	issue := func(certificate, issuer *x509.Certificate, public, signer any) string {
		der, err := x509.CreateCertificate(rand.Reader, certificate, issuer, public, signer)
		check(err)
		return block("CERTIFICATE", der)
	}
	// selfSigned returns a certificate that is its own issuer
	selfSigned := func(serial int64, name string, public, private any) string {
		certificate := served(serial, name)
		return issue(certificate, certificate, public, private)
	}

	var fixtures sslCertificateCrudFixtures

	key := ecKey()
	sec1, err := x509.MarshalECPrivateKey(key)
	check(err)
	fixtures.certificate, fixtures.ecKey = selfSigned(1, "www.example.com", &key.PublicKey, key), block("EC PRIVATE KEY", sec1)

	// For the private scalar d of a key and the order n of the curve, the scalar n-d belongs
	// to the public point with the same X and the opposite Y.
	scalar, err := key.Bytes()
	check(err)
	opposite := new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(scalar))
	mirrored, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), opposite.FillBytes(make([]byte, len(scalar))))
	check(err)
	sec1, err = x509.MarshalECPrivateKey(mirrored)
	check(err)
	fixtures.mirroredKey = block("EC PRIVATE KEY", sec1)

	other := ecKey()
	sec1, err = x509.MarshalECPrivateKey(other)
	check(err)
	fixtures.otherCertificate, fixtures.otherKey = selfSigned(2, "shop.example.com", &other.PublicKey, other), block("EC PRIVATE KEY", sec1)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	fixtures.rsaCertificate, fixtures.rsaKey = selfSigned(3, "www.example.org", &rsaKey.PublicKey, rsaKey), block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey))
	rsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	fixtures.otherRSAKey = block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey))

	public, private, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	check(err)
	fixtures.ed25519Certificate, fixtures.ed25519Key = selfSigned(4, "www.example.net", public, private), block("PRIVATE KEY", pkcs8)

	root, rootKey := authority(5, "Example Root CA"), ecKey()
	intermediate, intermediateKey := authority(6, "Example Intermediate CA"), ecKey()
	issuing, issuingKey := authority(7, "Example Issuing CA"), ecKey()
	chainKey := ecKey()
	pkcs8, err = x509.MarshalPKCS8PrivateKey(chainKey)
	check(err)
	fixtures.intermediateCA = issue(intermediate, root, &intermediateKey.PublicKey, rootKey)
	fixtures.issuingCA = issue(issuing, intermediate, &issuingKey.PublicKey, intermediateKey)
	fixtures.chainCertificate = issue(served(8, "www.example.com", "shop.example.com"), issuing, &chainKey.PublicKey, issuingKey)
	fixtures.chainKey = block("PRIVATE KEY", pkcs8)

	return fixtures
})

// sslCertificateCrudFingerprint returns the fingerprint the API derives from a certificate:
// its SHA256 hash in upper case with a colon between the bytes.
func sslCertificateCrudFingerprint(certificate string) string {
	der, _ := pem.Decode([]byte(certificate))
	sum := sha256.Sum256(der.Bytes)

	pairs := make([]string, len(sum))
	for i, value := range sum {
		pairs[i] = strings.ToUpper(hex.EncodeToString([]byte{value}))
	}
	return strings.Join(pairs, ":")
}

// sslCertificateCrudJSON is the certificate 7 the way the API returns it after the upload of
// the self-signed certificate of the fixtures: without the certificate itself and without the
// key, with what the API derives from the certificate. The API names the SSL configuration
// of every certificate, for one that was created without it is the default of the
// platform. It returns the subdomains without a trailing dot.
func sslCertificateCrudJSON(overrides map[string]any) map[string]any {
	certificate := map[string]any{
		"id": 7, "subject": "CN=www.example.com", "algorithm": "ecdsa-with-SHA256", "serialNumber": "01",
		"fingerprint": sslCertificateCrudFingerprint(sslCertificateCrudGenerated().certificate),
		"validFrom":   "2026-01-01T00:00:00+0000", "validTo": "2030-01-01T00:00:00+0000",
		"subjectAlternatives": []string{"www.example.com"}, "wildcard": false, "extendedValidation": false, "managed": false,
		"intermediates": []any{}, "subdomains": []string{}, "sslConfigurationName": "Myra-Global-TLS-Default",
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(certificate, overrides)
	return certificate
}

// sslCertificateCrudWant returns the attributes of the state for a read of
// sslCertificateCrudJSON, in the form of lifecycleAttributes. An empty override removes an
// attribute.
func sslCertificateCrudWant(overrides map[string]string) map[string]string {
	attributes := map[string]string{
		"id": "7", "certificate_id": "7", "domain_id": "1", "domain_name": "example.com", "subject": "CN=www.example.com",
		"algorithm": "ecdsa-with-SHA256", "serial_number": "01",
		"fingerprint": sslCertificateCrudFingerprint(sslCertificateCrudGenerated().certificate),
		"valid_from":  "2026-01-01T00:00:00Z", "valid_to": "2030-01-01T00:00:00Z", "subject_alternatives": "www.example.com",
		"wildcard": "false", "extended_validation": "false", "configuration_name": "Myra-Global-TLS-Default",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)
	maps.DeleteFunc(attributes, func(_, value string) bool { return value == "" })
	return attributes
}

// sslCertificateCrudSorted returns the sorted values joined like lifecycleAttributes joins
// them.
func sslCertificateCrudSorted(values ...string) string {
	slices.Sort(values)
	return strings.Join(values, ",")
}

// sslCertificateCrudStrings returns the sorted strings of a list of a request body. With an
// attribute the list holds objects and the strings are that attribute of each.
func sslCertificateCrudStrings(t *testing.T, body map[string]any, list, attribute string) []string {
	t.Helper()
	values := []string{}
	entries, _ := body[list].([]any)
	for _, entry := range entries {
		if object, ok := entry.(map[string]any); ok && attribute != "" {
			entry = object[attribute]
		}
		value, ok := entry.(string)
		if !ok {
			t.Fatalf("%s of the body = %v, want strings", list, body[list])
		}
		values = append(values, value)
	}
	slices.Sort(values)
	return values
}

// TestSSLCertificateCreate pins the create: the certificate, the key, the intermediate
// certificates, the subdomains and the SSL configuration are sent to the route of the
// domain. The certificate is read after the create. The API returns neither the
// certificate nor the key nor the intermediate certificates themselves, the state keeps the
// configured ones. The state takes from the answer what the API derives from the
// certificate, the subdomains and the SSL configuration.
func TestSSLCertificateCreate(t *testing.T) {
	t.Parallel()

	fixtures := sslCertificateCrudGenerated()

	for _, tc := range []struct {
		name   string
		config map[string]any
		// forced, subdomains, intermediates and configuration are what the body has to hold
		// next to the certificate and the key of the configuration
		forced        bool
		subdomains    []string
		intermediates []string
		configuration string
		// answer is what the API holds for the certificate and want the state for it
		answer map[string]any
		want   map[string]string
	}{
		{
			name:   "certificate with an EC key and the defaults",
			config: map[string]any{"domain_name": "example.com", "certificate": fixtures.certificate, "key": fixtures.ecKey},
			forced: true,
			answer: sslCertificateCrudJSON(nil),
			want: sslCertificateCrudWant(map[string]string{
				"certificate": fixtures.certificate, "key": fixtures.ecKey, "cert_refresh_forced": "true", "cert_to_refresh": "0",
			}),
		},
		{
			// The answer names the two certificates of the chain as the API derives them from
			// the uploaded ones.
			name: "chain with a key in PKCS8 form, subdomains and an SSL configuration",
			config: map[string]any{
				"domain_name": "example.com", "certificate": fixtures.chainCertificate, "key": fixtures.chainKey, "cert_refresh_forced": false,
				"subdomains":         []any{"www.example.com", "shop.example.com"},
				"intermediate":       []any{map[string]any{"certificate": fixtures.issuingCA}, map[string]any{"certificate": fixtures.intermediateCA}},
				"configuration_name": "2023-mozilla-modern",
			},
			subdomains:    []string{"shop.example.com", "www.example.com"},
			intermediates: []string{fixtures.issuingCA, fixtures.intermediateCA},
			configuration: "2023-mozilla-modern",
			answer: sslCertificateCrudJSON(map[string]any{
				"serialNumber": "08", "fingerprint": sslCertificateCrudFingerprint(fixtures.chainCertificate),
				"subjectAlternatives": []string{"www.example.com", "shop.example.com"},
				"subdomains":          []string{"www.example.com", "shop.example.com"}, "sslConfigurationName": "2023-mozilla-modern",
				"intermediates": []any{
					map[string]any{
						"subject": "CN=Example Issuing CA", "issuer": "CN=Example Intermediate CA", "serialNumber": "07",
						"algorithm": "ecdsa-with-SHA256", "fingerprint": sslCertificateCrudFingerprint(fixtures.issuingCA),
						"validFrom": "2026-01-01T00:00:00+0000", "validTo": "2030-01-01T00:00:00+0000",
					},
					map[string]any{
						"subject": "CN=Example Intermediate CA", "issuer": "CN=Example Root CA", "serialNumber": "06",
						"algorithm": "ecdsa-with-SHA256", "fingerprint": sslCertificateCrudFingerprint(fixtures.intermediateCA),
						"validFrom": "2026-01-01T00:00:00+0000", "validTo": "2030-01-01T00:00:00+0000",
					},
				},
			}),
			want: sslCertificateCrudWant(map[string]string{
				"certificate": fixtures.chainCertificate, "key": fixtures.chainKey, "cert_refresh_forced": "false", "cert_to_refresh": "0",
				"serial_number": "08", "fingerprint": sslCertificateCrudFingerprint(fixtures.chainCertificate),
				"subdomains": "shop.example.com,www.example.com", "subject_alternatives": "shop.example.com,www.example.com",
				"configuration_name": "2023-mozilla-modern",
				"intermediate":       sslCertificateCrudSorted(fixtures.issuingCA, fixtures.intermediateCA),
			}),
		},
		{
			name:   "certificate with an RSA key",
			config: map[string]any{"domain_name": "example.com", "certificate": fixtures.rsaCertificate, "key": fixtures.rsaKey},
			forced: true,
			answer: sslCertificateCrudJSON(map[string]any{
				"subject": "CN=www.example.org", "algorithm": "RSA-SHA256", "serialNumber": "03",
				"fingerprint": sslCertificateCrudFingerprint(fixtures.rsaCertificate), "subjectAlternatives": []string{"www.example.org"},
			}),
			want: sslCertificateCrudWant(map[string]string{
				"certificate": fixtures.rsaCertificate, "key": fixtures.rsaKey, "cert_refresh_forced": "true", "cert_to_refresh": "0",
				"subject": "CN=www.example.org", "algorithm": "RSA-SHA256", "serial_number": "03",
				"fingerprint": sslCertificateCrudFingerprint(fixtures.rsaCertificate), "subject_alternatives": "www.example.org",
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				sslCertificateCrudCreate: lifecycleData(tc.answer),
				sslCertificateCrudSingle: lifecycleData(tc.answer),
			})

			state, diags := lifecycleApply(t, resourceMyrasecSSLCertificate(), client, nil, tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{sslCertificateCrudCreate, sslCertificateCrudSingle}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v after the lookups of the domain", got, want)
			}

			body := api.last(sslCertificateCrudCreate).body
			if body["cert"] != tc.config["certificate"] || body["key"] != tc.config["key"] {
				t.Errorf("create body holds the certificate %v and the key %v, want the configured ones", body["cert"], body["key"])
			}
			if got := body["certRefreshForced"]; got != tc.forced {
				t.Errorf("certRefreshForced of the create body = %v, want %t", got, tc.forced)
			}
			if got := sslCertificateCrudStrings(t, body, "subdomains", ""); !slices.Equal(got, slices.Sorted(slices.Values(tc.subdomains))) {
				t.Errorf("subdomains of the create body = %v, want %v", got, tc.subdomains)
			}
			if got := sslCertificateCrudStrings(t, body, "intermediates", "cert"); !slices.Equal(got, slices.Sorted(slices.Values(tc.intermediates))) {
				t.Errorf("intermediate certificates of the create body = %v, want %v", got, tc.intermediates)
			}
			if got, _ := body["sslConfigurationName"].(string); got != tc.configuration {
				t.Errorf("sslConfigurationName of the create body = %q, want %q", got, tc.configuration)
			}
			if value, sent := body["id"]; sent {
				t.Errorf("create body holds the ID %v, want it without", value)
			}

			if got := lifecycleAttributes(state); !maps.Equal(got, tc.want) {
				t.Errorf("state = %v, want %v", got, tc.want)
			}

			// The same configuration plans no change for the created certificate.
			if changed, _ := lifecyclePlan(t, resourceMyrasecSSLCertificate(), state, tc.config); len(changed) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", changed)
			}
		})
	}

	config := map[string]any{"domain_name": "example.com", "certificate": fixtures.certificate, "key": fixtures.ecKey}

	// A certificate that takes the place of another one names it in cert_to_refresh. The
	// create reads the settings of the domain before it and warns about an enabled IP lock
	// and about settings it could not read.
	refreshing := maps.Clone(config)
	refreshing["cert_to_refresh"] = 3
	for _, tc := range []struct {
		name     string
		settings lifecycleAnswer
		warning  string
	}{
		{name: "IP lock disabled", settings: lifecycleSettings(map[string]any{"ip_lock": false})},
		{name: "IP lock not set", settings: lifecycleSettings(map[string]any{})},
		{name: "IP lock enabled", settings: lifecycleSettings(map[string]any{"ip_lock": true}), warning: "IP lock is enabled for this domain"},
		{
			name:     "settings not readable",
			settings: lifecycleRefusal(http.StatusForbidden, "access denied"),
			warning:  "Could not verify the IP lock setting before refreshing the certificate",
		},
	} {
		t.Run("replaces the certificate of cert_to_refresh/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				sslCertificateCrudSettings: tc.settings,
				sslCertificateCrudCreate:   lifecycleData(sslCertificateCrudJSON(nil)),
				sslCertificateCrudSingle:   lifecycleData(sslCertificateCrudJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecSSLCertificate(), client, nil, refreshing)
			var warnings []string
			for _, diagnostic := range diags {
				if diagnostic.Severity != diag.Warning {
					t.Fatalf("diagnostics = %v, want warnings only", diags)
				}
				warnings = append(warnings, diagnostic.Summary)
			}
			if want := slices.DeleteFunc([]string{tc.warning}, func(warning string) bool { return warning == "" }); !slices.Equal(warnings, want) {
				t.Errorf("warnings = %q, want %q", warnings, want)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{sslCertificateCrudSettings, sslCertificateCrudCreate, sslCertificateCrudSingle}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v after the lookups of the domain", got, want)
			}
			if got := api.last(sslCertificateCrudCreate).body["certToRefresh"]; got != float64(3) {
				t.Errorf("certToRefresh of the create body = %v, want 3", got)
			}
			want := sslCertificateCrudWant(map[string]string{
				"certificate": fixtures.certificate, "key": fixtures.ecKey, "cert_refresh_forced": "true", "cert_to_refresh": "3",
			})
			if got := lifecycleAttributes(state); !maps.Equal(got, want) {
				t.Errorf("state = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "The certificate has expired."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{sslCertificateCrudCreate: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecSSLCertificate(), client, nil, config)
			lifecycleWantError(t, diags, "Error creating SSL certificate", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{sslCertificateCrudCreate}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v after the lookup of the domain", got, want)
			}
		})
	}

	t.Run("the domain list is refused", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "list denied")})

		state, diags := lifecycleApply(t, resourceMyrasecSSLCertificate(), client, nil, config)
		lifecycleWantError(t, diags, "Error fetching domain for given domain name", "list denied")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookup of the domain", got)
		}
	})
}

// TestSSLCertificatePlanChecksCertificateAndKey pins what the plan refuses before a create:
// a certificate or a key that cannot be read and a key that does not belong to the
// certificate. The plan sends no request for it.
func TestSSLCertificatePlanChecksCertificateAndKey(t *testing.T) {
	t.Parallel()

	fixtures := sslCertificateCrudGenerated()
	garbage := func(kind string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte("not a key")}))
	}

	for _, tc := range []struct {
		name             string
		certificate, key string
		want             string
	}{
		{name: "certificate that is no PEM", certificate: "placeholder-certificate", key: fixtures.ecKey, want: "Failed to decode PEM block for certificate"},
		{name: "certificate with a broken content", certificate: garbage("CERTIFICATE"), key: fixtures.ecKey, want: "x509"},
		{name: "key that is no PEM", certificate: fixtures.certificate, key: "placeholder-key", want: "failed to decode PEM block for private key"},
		{name: "key of another certificate", certificate: fixtures.certificate, key: fixtures.otherKey, want: "private key does not match the certificate's public key"},
		{
			// A key that was generated on its own differs in both coordinates of its public
			// point. This one differs in Y only.
			name:        "EC key whose public point has the X of the certificate and another Y",
			certificate: fixtures.certificate, key: fixtures.mirroredKey, want: "private key does not match the certificate's public key",
		},
		{name: "RSA key of another certificate", certificate: fixtures.rsaCertificate, key: fixtures.otherRSAKey, want: "private key does not match the certificate's public key"},
		{name: "EC key for an RSA certificate", certificate: fixtures.rsaCertificate, key: fixtures.ecKey, want: "private key does not match the certificate's public key"},
		{name: "RSA key for an EC certificate", certificate: fixtures.certificate, key: fixtures.rsaKey, want: "private key does not match the certificate's public key"},
		{name: "EC key with a broken content", certificate: fixtures.certificate, key: garbage("EC PRIVATE KEY"), want: "failed to parse EC private key"},
		{name: "key with a broken content", certificate: fixtures.certificate, key: garbage("PRIVATE KEY"), want: "failed to parse PKCS8 private key"},
		{name: "encrypted key", certificate: fixtures.certificate, key: garbage("ENCRYPTED PRIVATE KEY"), want: "unsupported private key format: ENCRYPTED PRIVATE KEY"},
		{name: "Ed25519 certificate", certificate: fixtures.ed25519Certificate, key: fixtures.ed25519Key, want: "unsupported public key type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := terraform.NewResourceConfigRaw(map[string]any{"domain_name": "example.com", "certificate": tc.certificate, "key": tc.key})

			diff, err := resourceMyrasecSSLCertificate().Diff(context.Background(), nil, config, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("plan = %v with the error %v, want an error that holds %q", diff, err, tc.want)
			}
		})
	}

	// The case of the mirrored key says something about Y only as long as its fixture is
	// what it claims to be.
	t.Run("the mirrored key has the X of the key of the certificate and another Y", func(t *testing.T) {
		t.Parallel()
		// point returns the coordinates of the public point of a key. The encoded point is a
		// byte for its form, then X and Y with the same length.
		point := func(key string) (x, y []byte) {
			block, _ := pem.Decode([]byte(key))
			parsed, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := parsed.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			size := (len(encoded) - 1) / 2
			return encoded[1 : 1+size], encoded[1+size:]
		}

		x, y := point(fixtures.ecKey)
		mirroredX, mirroredY := point(fixtures.mirroredKey)
		if !bytes.Equal(x, mirroredX) || bytes.Equal(y, mirroredY) {
			t.Errorf("mirrored point = (%x, %x), want the X and another Y of (%x, %x)", mirroredX, mirroredY, x, y)
		}
	})
}

// TestSSLCertificateImport pins the import by "<domain name>:<certificate ID>": the domain
// is looked up by its name and the certificate is read by its ID. The API returns neither
// the certificate nor the key, the imported state has none. A certificate the platform
// manages itself cannot be imported.
func TestSSLCertificateImport(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleLookupClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecSSLCertificate(), client, id)
		return api, states, err
	}

	for _, tc := range []struct {
		name   string
		answer map[string]any
		want   map[string]string
	}{
		{name: "certificate without subdomains", answer: sslCertificateCrudJSON(nil), want: sslCertificateCrudWant(nil)},
		{
			name: "wildcard certificate with subdomains",
			answer: sslCertificateCrudJSON(map[string]any{
				"subject": "CN=*.example.com", "algorithm": "sha256WithRSAEncryption", "fingerprint": "11:22:33:44", "serialNumber": "0A",
				"validFrom": "2026-03-01T00:00:00+0100", "validTo": "2027-03-01T00:00:00+0100",
				"subjectAlternatives": []string{"*.example.com", "example.com"}, "wildcard": true, "extendedValidation": true,
				"subdomains": []string{"www.example.com", "shop.example.com"}, "sslConfigurationName": "2023-mozilla-modern",
			}),
			want: sslCertificateCrudWant(map[string]string{
				"subject": "CN=*.example.com", "algorithm": "sha256WithRSAEncryption", "fingerprint": "11:22:33:44", "serial_number": "0A",
				"valid_from": "2026-03-01T00:00:00+01:00", "valid_to": "2027-03-01T00:00:00+01:00",
				"subject_alternatives": "*.example.com,example.com", "wildcard": "true", "extended_validation": "true",
				"subdomains": "shop.example.com,www.example.com", "configuration_name": "2023-mozilla-modern",
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, "example.com:7", map[string]lifecycleAnswer{sslCertificateCrudSingle: lifecycleData(tc.answer)})
			if err != nil {
				t.Fatal(err)
			}
			want := maps.Clone(tc.want)
			want["cert_refresh_forced"], want["cert_to_refresh"] = "true", "0"
			if len(states) != 1 || !maps.Equal(lifecycleAttributes(states[0]), want) {
				t.Errorf("imported = %v, want %v", states, want)
			}
			if got := lifecycleRoutesWithoutLookups(api); slices.ContainsFunc(got, func(route string) bool { return route != sslCertificateCrudSingle }) {
				t.Errorf("requests = %v, want nothing but the lookups of the domain and the reads of the certificate", got)
			}
		})
	}

	for _, id := range []string{"", "7", "example.com", ":7", "example.com:", "example.com:seven", "example.com:7:1"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing SSL certificate ID") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		answers map[string]lifecycleAnswer
		want    string
	}{
		{
			name:    "no certificate with the ID",
			answers: map[string]lifecycleAnswer{sslCertificateCrudSingle: lifecycleRefusal(http.StatusForbidden, "The entity does not exist.")},
			want:    "unable to find SSL certificate for domain [example.com] with ID = [7]",
		},
		{
			name:    "managed certificate",
			answers: map[string]lifecycleAnswer{sslCertificateCrudSingle: lifecycleData(sslCertificateCrudJSON(map[string]any{"managed": true}))},
			want:    "This certificate is managed",
		},
		{
			name:    "the certificate is not readable",
			answers: map[string]lifecycleAnswer{sslCertificateCrudSingle: lifecycleRefusal(http.StatusForbidden, "read denied")},
			want:    "read denied",
		},
		{
			name:    "server error",
			answers: map[string]lifecycleAnswer{sslCertificateCrudSingle: lifecycleRefusal(http.StatusInternalServerError, "server error")},
			want:    "server error",
		},
		{
			name:    "the domain list is refused",
			answers: map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "example.com:7", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}
