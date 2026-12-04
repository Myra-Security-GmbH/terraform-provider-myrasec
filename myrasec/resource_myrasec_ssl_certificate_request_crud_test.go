package myrasec

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	sslCertificateRequestCrudCreate = "POST /ssl/requests"
	sslCertificateRequestCrudSingle = "GET /ssl/requests/5"
	sslCertificateRequestCrudDelete = "DELETE /ssl/requests/5"
)

// sslCertificateRequestCrudJSON is the request 5 the way the API returns it: a new request
// for Let's Encrypt that waits for its certificate. The API returns the names without a
// trailing dot and writes the offset of a date without the colon.
func sslCertificateRequestCrudJSON(overrides map[string]any) map[string]any {
	request := map[string]any{
		"id": 5, "provider": "LETS_ENCRYPT", "algorithm": "ECDSA256", "status": "OPEN", "renewalInterval": 0,
		"includeCrossSignedRoots": false, "multiDomain": true, "customerActionable": false,
		"subjectAlternativeNames": []any{
			map[string]any{"id": 51, "name": "www.example.com", "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:00:00+0200"},
			map[string]any{"id": 52, "name": "*.example.org", "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:00:00+0200"},
		},
		"assignments": []any{
			map[string]any{"id": 61, "subDomainName": "www.example.com", "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:00:00+0200"},
		},
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(request, overrides)
	return request
}

// sslCertificateRequestCrudWant returns the attributes of the state for the request of
// sslCertificateRequestCrudJSON, in the form of lifecycleAttributes.
func sslCertificateRequestCrudWant(overrides map[string]string) map[string]string {
	attributes := map[string]string{
		"id": "5", "request_id": "5", "certificate_provider": "LETS_ENCRYPT", "algorithm": "ECDSA256", "status": "OPEN",
		"subject_alternative_names": "*.example.org,www.example.com", "subdomains": "www.example.com",
		"ssl_provider_credentials_id": "0", "renewal_interval": "0", "include_cross_signed_roots": "false",
		"customer_actionable": "false", "multi_domain": "true",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)
	maps.DeleteFunc(attributes, func(_, value string) bool { return value == "" })
	return attributes
}

// sslCertificateRequestCrudNames returns the sorted names of a list of the create body.
func sslCertificateRequestCrudNames(t *testing.T, body map[string]any, list, attribute string) []string {
	t.Helper()
	entries, ok := body[list].([]any)
	if !ok {
		t.Fatalf("create body = %v, want a list in %s", body, list)
	}

	names := []string{}
	for _, entry := range entries {
		object, _ := entry.(map[string]any)
		name, _ := object[attribute].(string)
		if len(object) != 1 || name == "" {
			t.Errorf("%s of the create body holds %v, want nothing but the %s", list, entry, attribute)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// TestSSLCertificateRequestCreate pins the create: the request is sent with its names and
// assignments and the state takes over the answer with its status. The create of a request
// with a configured SSL configuration is not asserted.
func TestSSLCertificateRequestCreate(t *testing.T) {
	t.Parallel()

	letsEncrypt := map[string]any{
		"certificate_provider": "LETS_ENCRYPT", "algorithm": "ECDSA256",
		"subject_alternative_names": []any{"www.example.com", "*.example.org"}, "subdomains": []any{"www.example.com"},
	}
	sectigo := map[string]any{
		"certificate_provider": "SECTIGO", "algorithm": "RSA4096", "ssl_provider_credentials_id": 3, "renewal_interval": 30,
		"signature_algorithm": "SHA384", "include_cross_signed_roots": true, "subject_alternative_names": []any{"shop.example.com"},
	}
	sectigoJSON := sslCertificateRequestCrudJSON(map[string]any{
		"provider": "SECTIGO", "algorithm": "RSA4096", "sslProviderCredentialsId": 3, "renewalInterval": 30, "signatureAlgorithm": "SHA384",
		"includeCrossSignedRoots": true, "multiDomain": false,
		"subjectAlternativeNames": []any{map[string]any{"id": 51, "name": "shop.example.com"}}, "assignments": []any{},
	})
	sectigoWant := map[string]string{
		"certificate_provider": "SECTIGO", "algorithm": "RSA4096", "ssl_provider_credentials_id": "3", "renewal_interval": "30",
		"signature_algorithm": "SHA384", "include_cross_signed_roots": "true", "multi_domain": "false",
		"subject_alternative_names": "shop.example.com", "subdomains": "",
	}

	for _, tc := range []struct {
		name   string
		config map[string]any
		// body is the create body without its two lists, names and subdomains are their entries
		body       map[string]any
		names      []string
		subdomains []string
		answer     map[string]any
		want       map[string]string
	}{
		{
			name:       "Let's Encrypt with two names and a subdomain",
			config:     letsEncrypt,
			body:       map[string]any{"provider": "LETS_ENCRYPT", "algorithm": "ECDSA256", "includeCrossSignedRoots": false},
			names:      []string{"*.example.org", "www.example.com"},
			subdomains: []string{"www.example.com"},
			answer:     sslCertificateRequestCrudJSON(nil),
			want:       sslCertificateRequestCrudWant(nil),
		},
		{
			name:   "Sectigo with credentials, renewal interval and signature algorithm",
			config: sectigo,
			body: map[string]any{
				"provider": "SECTIGO", "algorithm": "RSA4096", "sslProviderCredentialsId": 3, "renewalInterval": 30, "signatureAlgorithm": "SHA384",
				"includeCrossSignedRoots": true,
			},
			names:      []string{"shop.example.com"},
			subdomains: []string{},
			answer:     sectigoJSON,
			want:       sslCertificateRequestCrudWant(sectigoWant),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{sslCertificateRequestCrudCreate: lifecycleData(tc.answer)})

			state, diags := lifecycleApply(t, resourceMyrasecSSLCertificateRequest(), client, nil, tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{sslCertificateRequestCrudCreate}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}

			body := api.last(sslCertificateRequestCrudCreate).body
			if got := sslCertificateRequestCrudNames(t, body, "subjectAlternativeNames", "name"); !slices.Equal(got, tc.names) {
				t.Errorf("names of the create body = %v, want %v", got, tc.names)
			}
			if got := sslCertificateRequestCrudNames(t, body, "assignments", "subDomainName"); !slices.Equal(got, tc.subdomains) {
				t.Errorf("assignments of the create body = %v, want %v", got, tc.subdomains)
			}
			delete(body, "subjectAlternativeNames")
			delete(body, "assignments")
			if got, want := lifecycleText(t, body), lifecycleText(t, tc.body); got != want {
				t.Errorf("create body without its lists = %s, want %s", got, want)
			}

			if got := lifecycleAttributes(state); !maps.Equal(got, tc.want) {
				t.Errorf("state = %v, want %v", got, tc.want)
			}

			// The same configuration plans no change for the created request.
			if changed, _ := lifecyclePlan(t, resourceMyrasecSSLCertificateRequest(), state, tc.config); len(changed) != 0 {
				t.Errorf("plan after the create changes %v, want nothing", changed)
			}
		})
	}

	t.Run("the API answers the create without an ID", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{
			sslCertificateRequestCrudCreate: lifecycleData(sslCertificateRequestCrudJSON(map[string]any{"id": nil})),
		})

		state, diags := lifecycleApply(t, resourceMyrasecSSLCertificateRequest(), client, nil, letsEncrypt)
		lifecycleWantError(t, diags, "API returned an SSL certificate request without a positive ID", "")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got, want := api.routes(), []string{sslCertificateRequestCrudCreate}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "The names belong to no registered domain: www.example.com"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{sslCertificateRequestCrudCreate: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecSSLCertificateRequest(), client, nil, letsEncrypt)
			lifecycleWantError(t, diags, "Error creating SSL certificate request", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := api.routes(), []string{sslCertificateRequestCrudCreate}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestSSLCertificateRequestDelete pins the destroy: the delete goes to the route of the ID.
// A request that is gone already is deleted, every other error fails the destroy.
func TestSSLCertificateRequestDelete(t *testing.T) {
	t.Parallel()

	state := func(id string) *terraform.InstanceState {
		return &terraform.InstanceState{ID: id, Attributes: map[string]string{
			"id": id, "request_id": "5", "certificate_provider": "LETS_ENCRYPT", "algorithm": "ECDSA256", "status": "CREATED",
			"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
		}}
	}

	t.Run("deletes the request by its ID", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{sslCertificateRequestCrudDelete: lifecycleDeleted})

		after, diags := lifecycleApply(t, resourceMyrasecSSLCertificateRequest(), client, state("5"), nil)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if after != nil {
			t.Errorf("state = %v after the destroy, want none", after)
		}
		if got, want := api.routes(), []string{sslCertificateRequestCrudDelete}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	// Whether the provider reads the request again after its delete was refused is not
	// asserted. The stand-in answers that read with the request. For a request that is gone
	// it answers the read like the delete.
	for _, tc := range []apiErrorCase{
		{name: "deleted", status: http.StatusForbidden, message: "The entity does not exist.", removed: true},
		{name: "refused", status: http.StatusBadRequest, message: "The certificate of the request still serves a subdomain."},
		{name: "forbidden with a message", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			single := lifecycleData(sslCertificateRequestCrudJSON(map[string]any{"status": "CREATED"}))
			if tc.removed {
				single = lifecycleRefusal(tc.status, tc.message)
			}
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				sslCertificateRequestCrudDelete: lifecycleRefusal(tc.status, tc.message),
				sslCertificateRequestCrudSingle: single,
			})

			after, diags := lifecycleApply(t, resourceMyrasecSSLCertificateRequest(), client, state("5"), nil)
			if got := api.routes(); !slices.Contains(got, sslCertificateRequestCrudDelete) {
				t.Errorf("requests = %v, want the delete", got)
			}
			if tc.removed {
				if len(diags) != 0 || after != nil {
					t.Fatalf("the destroy of a missing request failed: state=%v diags=%v", after, diags)
				}
				return
			}
			lifecycleWantError(t, diags, "Error deleting SSL certificate request", wantErrorDetail(tc.status, tc.message))
			if after == nil || after.ID != "5" {
				t.Errorf("state = %v after a refused delete, want the request 5", after)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecSSLCertificateRequest(), client, state("five"), nil)
		lifecycleWantError(t, diags, "Error parsing SSL certificate request ID", "five")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestSSLCertificateRequestImport pins the import by the ID of the request: the state takes
// over the request with the status of its order. The SSL configuration is no part of the
// request, an imported request has none in the state.
func TestSSLCertificateRequestImport(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecSSLCertificateRequest(), client, id)
		return api, states, err
	}

	for _, tc := range []struct {
		name   string
		answer map[string]any
		want   map[string]string
	}{
		{name: "open request", answer: sslCertificateRequestCrudJSON(nil), want: sslCertificateRequestCrudWant(nil)},
		{
			name:   "request that waits for the CNAME record",
			answer: sslCertificateRequestCrudJSON(map[string]any{"status": "WAITING_FOR_CNAME"}),
			want:   sslCertificateRequestCrudWant(map[string]string{"status": "WAITING_FOR_CNAME"}),
		},
		{
			name: "issued certificate of Sectigo",
			answer: sslCertificateRequestCrudJSON(map[string]any{
				"status": "CREATED", "provider": "SECTIGO", "algorithm": "RSA4096", "sslProviderCredentialsId": 3, "renewalInterval": 30,
				"signatureAlgorithm": "SHA384", "includeCrossSignedRoots": true, "multiDomain": false,
			}),
			want: sslCertificateRequestCrudWant(map[string]string{
				"status": "CREATED", "certificate_provider": "SECTIGO", "algorithm": "RSA4096", "ssl_provider_credentials_id": "3",
				"renewal_interval": "30", "signature_algorithm": "SHA384", "include_cross_signed_roots": "true", "multi_domain": "false",
			}),
		},
		{
			name:   "failed order the customer can resolve",
			answer: sslCertificateRequestCrudJSON(map[string]any{"status": "FAILED", "failureReason": "CNAME_TIMEOUT", "customerActionable": true}),
			want:   sslCertificateRequestCrudWant(map[string]string{"status": "FAILED", "failure_reason": "CNAME_TIMEOUT", "customer_actionable": "true"}),
		},
		{
			name:   "failed order the customer cannot resolve",
			answer: sslCertificateRequestCrudJSON(map[string]any{"status": "FAILED", "failureReason": "ORDER_FAILED"}),
			want:   sslCertificateRequestCrudWant(map[string]string{"status": "FAILED", "failure_reason": "ORDER_FAILED"}),
		},
		{
			name:   "request without assigned subdomains",
			answer: sslCertificateRequestCrudJSON(map[string]any{"assignments": []any{}}),
			want:   sslCertificateRequestCrudWant(map[string]string{"subdomains": ""}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, "5", map[string]lifecycleAnswer{sslCertificateRequestCrudSingle: lifecycleData(tc.answer)})
			if err != nil {
				t.Fatal(err)
			}
			if len(states) != 1 || !maps.Equal(lifecycleAttributes(states[0]), tc.want) {
				t.Errorf("imported = %v, want %v", states, tc.want)
			}
			if got, want := api.routes(), []string{sslCertificateRequestCrudSingle}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, id := range []string{"", "five", "5:1", "example.com:5", "5.0"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing SSL certificate request ID") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	t.Run("no request with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "5", map[string]lifecycleAnswer{sslCertificateRequestCrudSingle: lifecycleRefusal(http.StatusForbidden, "The entity does not exist.")})
		if err == nil || !strings.Contains(err.Error(), "unable to find SSL certificate request with ID = [5]") {
			t.Errorf("error = %v, want the request reported as missing", err)
		}
		if len(states) != 0 {
			t.Errorf("imported = %v with the error, want nothing", states)
		}
	})

	// A read the API refuses is reported with the answer of the API, not as a missing request.
	for _, tc := range []apiErrorCase{
		{name: "forbidden with a message", status: http.StatusForbidden, message: "read denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the request is not readable/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "5", map[string]lifecycleAnswer{sslCertificateRequestCrudSingle: lifecycleRefusal(tc.status, tc.message)})
			if err == nil || !strings.Contains(err.Error(), "Error loading SSL certificate request") || !strings.Contains(err.Error(), wantErrorDetail(tc.status, tc.message)) {
				t.Errorf("error = %v, want the error of the read with the answer of the API", err)
			}
			if err != nil && strings.Contains(err.Error(), "unable to find") {
				t.Errorf("error = %v, want the request not reported as missing", err)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}
