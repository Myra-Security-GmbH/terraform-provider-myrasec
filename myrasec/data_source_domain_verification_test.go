package myrasec

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// domainVerificationAPI is an in-memory stand-in for the domain list and the verification
// of a domain. The domain list is the one of zoneExportAPI. Like the API it leaves out
// every attribute of a verification that has no value. A refused read and a domain it does
// not know are answered with the status alone, without a body. Every request other than a
// GET is an error of the test: reading the verification must not ask for a check.
type domainVerificationAPI struct {
	t             *testing.T
	domains       *zoneExportAPI
	verifications map[string]map[string]any
	requests      []string
	refuse        int
	empty         bool
}

func newDomainVerificationAPI(t *testing.T) *domainVerificationAPI {
	return &domainVerificationAPI{t: t, domains: newZoneExportAPI(t), verifications: map[string]map[string]any{
		// A domain below a domain of another organization, checked once without a result
		"2": {
			"verified":                false,
			"blocker":                 "foreign_parent",
			"recordNames":             []any{"_verification.shop.example.com", "_verification.example.com"},
			"recordValue":             "verification=0123456789abcdef",
			"conflictingNames":        []any{},
			"parentNsAtMyra":          true,
			"lastCheckedAt":           "2026-10-01T10:00:00+0000",
			"lastCheckResult":         "not_found",
			"foreignDescendantsExist": false,
		},
		// A domain that was verified when it was created has no verification record
		"1": {
			"verified":                true,
			"recordNames":             []any{},
			"conflictingNames":        []any{},
			"foreignDescendantsExist": true,
		},
	}}
}

func (a *domainVerificationAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)
	if r.Method != http.MethodGet {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/domains" {
		a.domains.ServeHTTP(w, r)
		return
	}

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "domains" || parts[2] != "verification" {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if a.refuse != 0 {
		w.WriteHeader(a.refuse)
		return
	}
	if a.empty {
		accessResponse(w, []any{})
		return
	}
	verification, known := a.verifications[parts[1]]
	if !known {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	accessResponse(w, []any{verification})
}

// readDomainVerification reads the data source for the passed domain name
func readDomainVerification(t *testing.T, api *domainVerificationAPI, domainName string) (*schema.ResourceData, error) {
	t.Helper()
	r := dataSourceMyrasecDomainVerification()
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"domain_name": domainName})
	if diags := r.ReadContext(context.Background(), d, domainTestClient(t, api)); diags.HasError() {
		return d, diagnosticsError(diags)
	}
	return d, nil
}

// requireVerificationAttributes compares every computed attribute of the data source
func requireVerificationAttributes(t *testing.T, d *schema.ResourceData, want map[string]any) {
	t.Helper()
	for name := range dataSourceMyrasecDomainVerification().Schema {
		if name == "domain_name" {
			continue
		}
		wanted, named := want[name]
		if !named {
			t.Errorf("the test names no value for %s", name)
			continue
		}
		if got := d.Get(name); !reflect.DeepEqual(got, wanted) {
			t.Errorf("%s = %#v, want %#v", name, got, wanted)
		}
	}
}

// TestDomainVerificationPending reads a domain that waits for its TXT record: the names keep
// the order of the API, the times are RFC3339.
func TestDomainVerificationPending(t *testing.T) {
	api := newDomainVerificationAPI(t)
	d, err := readDomainVerification(t, api, "shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if d.Id() != "2" {
		t.Errorf("ID = %q, want the ID of the domain", d.Id())
	}
	requireVerificationAttributes(t, d, map[string]any{
		"domain_id":                 2,
		"verified":                  false,
		"blocker":                   myrasec.DomainVerificationBlockerForeignParent,
		"record_names":              []any{"_verification.shop.example.com", "_verification.example.com"},
		"record_value":              "verification=0123456789abcdef",
		"conflicting_names":         []any{},
		"parent_ns_at_myra":         true,
		"last_checked_at":           "2026-10-01T10:00:00Z",
		"last_check_result":         myrasec.DomainVerificationResultNotFound,
		"verified_at":               "",
		"verified_by":               "",
		"foreign_descendants_exist": false,
	})

	want := []string{"GET /domains", "GET /domains/2/verification"}
	if !reflect.DeepEqual(api.requests, want) {
		t.Errorf("requests = %v, want %v", api.requests, want)
	}
}

// TestDomainVerificationVerifiedOnCreation reads a domain without a verification record:
// the API sends the two flags and empty lists only, everything else reads as empty.
func TestDomainVerificationVerifiedOnCreation(t *testing.T) {
	api := newDomainVerificationAPI(t)
	d, err := readDomainVerification(t, api, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if d.Id() != "1" {
		t.Errorf("ID = %q, want the ID of the domain", d.Id())
	}
	requireVerificationAttributes(t, d, map[string]any{
		"domain_id":                 1,
		"verified":                  true,
		"blocker":                   "",
		"record_names":              []any{},
		"record_value":              "",
		"conflicting_names":         []any{},
		"parent_ns_at_myra":         false,
		"last_checked_at":           "",
		"last_check_result":         "",
		"verified_at":               "",
		"verified_by":               "",
		"foreign_descendants_exist": true,
	})
}

// TestDomainVerificationStates reads the other answers of the API: a conflict with the names
// to resolve, a domain before its first check and a domain that was verified by its record.
func TestDomainVerificationStates(t *testing.T) {
	for _, tc := range []struct {
		name         string
		verification map[string]any
		want         map[string]any
	}{
		{
			name: "record conflict",
			verification: map[string]any{
				"verified":                false,
				"blocker":                 "record_conflict",
				"recordNames":             []any{"_verification.shop.example.com"},
				"recordValue":             "verification=0123456789abcdef",
				"conflictingNames":        []any{"www.shop.example.com", "api.shop.example.com"},
				"parentNsAtMyra":          false,
				"lastCheckedAt":           "2026-10-01T10:00:00+0200",
				"lastCheckResult":         "found",
				"foreignDescendantsExist": false,
			},
			want: map[string]any{
				"domain_id":                 2,
				"verified":                  false,
				"blocker":                   myrasec.DomainVerificationBlockerRecordConflict,
				"record_names":              []any{"_verification.shop.example.com"},
				"record_value":              "verification=0123456789abcdef",
				"conflicting_names":         []any{"www.shop.example.com", "api.shop.example.com"},
				"parent_ns_at_myra":         false,
				"last_checked_at":           "2026-10-01T10:00:00+02:00",
				"last_check_result":         myrasec.DomainVerificationResultFound,
				"verified_at":               "",
				"verified_by":               "",
				"foreign_descendants_exist": false,
			},
		},
		{
			name: "before the first check",
			verification: map[string]any{
				"verified":                false,
				"blocker":                 "foreign_child",
				"recordNames":             []any{"_verification.shop.example.com"},
				"recordValue":             "verification=0123456789abcdef",
				"conflictingNames":        []any{},
				"lastCheckResult":         "not_checked",
				"foreignDescendantsExist": false,
			},
			want: map[string]any{
				"domain_id":                 2,
				"verified":                  false,
				"blocker":                   myrasec.DomainVerificationBlockerForeignChild,
				"record_names":              []any{"_verification.shop.example.com"},
				"record_value":              "verification=0123456789abcdef",
				"conflicting_names":         []any{},
				"parent_ns_at_myra":         false,
				"last_checked_at":           "",
				"last_check_result":         myrasec.DomainVerificationResultNotChecked,
				"verified_at":               "",
				"verified_by":               "",
				"foreign_descendants_exist": false,
			},
		},
		{
			name: "without a value to publish",
			verification: map[string]any{
				"verified":                false,
				"blocker":                 "needs_review",
				"recordNames":             []any{"_verification.shop.example.com"},
				"conflictingNames":        []any{},
				"lastCheckResult":         "not_checked",
				"foreignDescendantsExist": false,
			},
			want: map[string]any{
				"domain_id":                 2,
				"verified":                  false,
				"blocker":                   myrasec.DomainVerificationBlockerNeedsReview,
				"record_names":              []any{"_verification.shop.example.com"},
				"record_value":              "",
				"conflicting_names":         []any{},
				"parent_ns_at_myra":         false,
				"last_checked_at":           "",
				"last_check_result":         myrasec.DomainVerificationResultNotChecked,
				"verified_at":               "",
				"verified_by":               "",
				"foreign_descendants_exist": false,
			},
		},
		{
			name: "verified by the record",
			verification: map[string]any{
				"verified":                true,
				"recordNames":             []any{"_verification.shop.example.com"},
				"recordValue":             "verification=0123456789abcdef",
				"conflictingNames":        []any{},
				"parentNsAtMyra":          true,
				"lastCheckedAt":           "2026-10-01T10:00:00+0000",
				"lastCheckResult":         "found",
				"verifiedAt":              "2026-10-01T10:00:01+0000",
				"verifiedBy":              "txt",
				"foreignDescendantsExist": false,
			},
			want: map[string]any{
				"domain_id":                 2,
				"verified":                  true,
				"blocker":                   "",
				"record_names":              []any{"_verification.shop.example.com"},
				"record_value":              "verification=0123456789abcdef",
				"conflicting_names":         []any{},
				"parent_ns_at_myra":         true,
				"last_checked_at":           "2026-10-01T10:00:00Z",
				"last_check_result":         myrasec.DomainVerificationResultFound,
				"verified_at":               "2026-10-01T10:00:01Z",
				"verified_by":               myrasec.DomainVerifiedByTXT,
				"foreign_descendants_exist": false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newDomainVerificationAPI(t)
			api.verifications["2"] = tc.verification
			d, err := readDomainVerification(t, api, "shop.example.com")
			if err != nil {
				t.Fatal(err)
			}
			requireVerificationAttributes(t, d, tc.want)
		})
	}
}

// TestDomainVerificationExactName reads the domain with exactly the configured name. A
// search for a name also finds the domain above it and the domains below it. The letter
// case and a trailing dot make no difference.
func TestDomainVerificationExactName(t *testing.T) {
	for name, wantID := range map[string]string{
		"example.com":       "1",
		"shop.example.com":  "2",
		"Shop.Example.COM":  "2",
		"shop.example.com.": "2",
	} {
		t.Run(name, func(t *testing.T) {
			api := newDomainVerificationAPI(t)
			d, err := readDomainVerification(t, api, name)
			if err != nil {
				t.Fatal(err)
			}
			if d.Id() != wantID {
				t.Errorf("ID = %q, want %q", d.Id(), wantID)
			}
			if last := api.requests[len(api.requests)-1]; last != "GET /domains/"+wantID+"/verification" {
				t.Errorf("the verification was read with %q", last)
			}
		})
	}
}

// TestDomainVerificationErrors checks that a domain that is not listed and an answer of the
// API that is refused end the read with an error that names the domain. Nothing reaches the
// state then.
func TestDomainVerificationErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		domain   string
		prepare  func(api *domainVerificationAPI)
		wantErr  []string
		requests []string
	}{
		{
			name:     "unknown domain",
			domain:   "example.net",
			wantErr:  []string{"no domain with the name [example.net] found"},
			requests: []string{"GET /domains"},
		},
		{
			name:     "only a domain below the name is listed",
			domain:   "example.com",
			prepare:  func(api *domainVerificationAPI) { api.domains.domains = api.domains.domains[:1] },
			wantErr:  []string{"no domain with the name [example.com] found"},
			requests: []string{"GET /domains"},
		},
		{
			name:     "no read access",
			domain:   "shop.example.com",
			prepare:  func(api *domainVerificationAPI) { api.refuse = http.StatusForbidden },
			wantErr:  []string{"error loading the verification of the domain [shop.example.com]: Forbidden (403)"},
			requests: []string{"GET /domains", "GET /domains/2/verification"},
		},
		{
			name:     "an answer without a verification",
			domain:   "shop.example.com",
			prepare:  func(api *domainVerificationAPI) { api.empty = true },
			wantErr:  []string{"error loading the verification of the domain [shop.example.com]"},
			requests: []string{"GET /domains", "GET /domains/2/verification"},
		},
		{
			name:     "an API without the verification",
			domain:   "shop.example.com",
			prepare:  func(api *domainVerificationAPI) { delete(api.verifications, "2") },
			wantErr:  []string{"error loading the verification of the domain [shop.example.com]: Not Found (404)"},
			requests: []string{"GET /domains", "GET /domains/2/verification"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newDomainVerificationAPI(t)
			if tc.prepare != nil {
				tc.prepare(api)
			}
			d, err := readDomainVerification(t, api, tc.domain)
			if err == nil {
				t.Fatal("the read did not fail")
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if d.Id() != "" || d.Get("record_value") != "" {
				t.Errorf("a failed read left ID %q and record value %q", d.Id(), d.Get("record_value"))
			}
			if !reflect.DeepEqual(api.requests, tc.requests) {
				t.Errorf("requests = %v, want %v", api.requests, tc.requests)
			}
		})
	}
}

// TestDomainVerificationDomainListFails checks that a failing domain list is reported as
// such and not as a missing domain.
func TestDomainVerificationDomainListFails(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accessError(w, http.StatusInternalServerError, "listing failed")
	})
	r := dataSourceMyrasecDomainVerification()
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"domain_name": "example.com"})
	diags := r.ReadContext(context.Background(), d, domainTestClient(t, handler))
	if !diags.HasError() {
		t.Fatal("the read did not fail")
	}
	err := diagnosticsError(diags)
	for _, want := range []string{"error looking up the domain [example.com]", "listing failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

// TestDomainVerificationValidation checks that a name that is empty once the trailing dot
// is removed is refused in the plan: the API answers an empty search with every domain.
func TestDomainVerificationValidation(t *testing.T) {
	r := dataSourceMyrasecDomainVerification()
	for name, valid := range map[string]bool{
		"example.com":  true,
		"example.com.": true,
		"":             false,
		".":            false,
		" ":            false,
	} {
		diags := r.Validate(terraform.NewResourceConfigRaw(map[string]any{"domain_name": name}))
		if diags.HasError() == valid {
			t.Errorf("domain_name %q: valid = %v, diagnostics %v", name, valid, diags)
		}
	}
}

// TestDomainVerificationRegistered checks the schema and the registration of the data
// source and that the warning of a domain that is not verified names it.
func TestDomainVerificationRegistered(t *testing.T) {
	const name = "myrasec_domain_verification"
	r, ok := Provider().DataSourcesMap[name]
	if !ok {
		t.Fatal("the data source is not registered")
	}
	if err := r.InternalValidate(nil, false); err != nil {
		t.Fatal(err)
	}
	for attribute, s := range r.Schema {
		if attribute != "domain_name" && (!s.Computed || s.Optional || s.Required) {
			t.Errorf("%s is not a computed attribute", attribute)
		}
	}

	pending := false
	diags := domainVerificationDiagnostics(&myrasec.Domain{Name: "shop.example.com", Verified: &pending})
	if len(diags) != 1 || !strings.Contains(diags[0].Detail, name) {
		t.Errorf("the warning of a pending domain does not name the data source: %v", diags)
	}
}
