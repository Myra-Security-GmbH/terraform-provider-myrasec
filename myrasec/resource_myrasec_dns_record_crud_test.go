package myrasec

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	dnsRecordAlias       = "www-example-com.cname.example.net."
	dnsRecordSignedAlias = "www-example-com.signed.example.net."
	dnsRecordCreated     = "2026-10-01T10:00:00+02:00"
	dnsRecordModified    = "2026-10-02T11:30:00+02:00"
)

// dnsRecordDomain is a domain of the stand-in and the routes of the record 5 in it.
type dnsRecordDomain struct {
	id       int
	name     string
	reversed bool
}

var (
	dnsRecordForward = dnsRecordDomain{id: 1, name: "example.com"}
	dnsRecordReverse = dnsRecordDomain{id: 2, name: "2.0.192.in-addr.arpa", reversed: true}
)

func (d dnsRecordDomain) create() string {
	return "POST /domain/" + strconv.Itoa(d.id) + "/dns-records"
}

func (d dnsRecordDomain) single() string {
	return "GET /domain/" + strconv.Itoa(d.id) + "/dns-records/5"
}

func (d dnsRecordDomain) delete() string {
	return "DELETE /domain/" + strconv.Itoa(d.id) + "/dns-records/5"
}

func (d dnsRecordDomain) list() string {
	return "GET /domain/" + strconv.Itoa(d.id) + "/dns-records"
}

// row is the domain as a row of the domain list.
func (d dnsRecordDomain) row() map[string]any {
	return map[string]any{"id": d.id, "name": d.name, "reversed": d.reversed}
}

// dnsRecordClient is lifecycleClient with a stand-in that, unless the answers say otherwise,
// lists the two domains.
func dnsRecordClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	if answers == nil {
		answers = map[string]lifecycleAnswer{}
	}
	if _, ok := answers[lifecycleDomainList]; !ok {
		answers[lifecycleDomainList] = lifecycleDomains(dnsRecordForward.row(), dnsRecordReverse.row())
	}
	return lifecycleClient(t, answers)
}

// dnsRecordAliases returns the two aliases the API derives from the name of a record.
func dnsRecordAliases(name string) (alias, signed string) {
	label := strings.ReplaceAll(name, ".", "-")
	return label + ".cname.example.net.", label + ".signed.example.net."
}

// dnsRecordJSON is the record 5 the way the API returns it. Without overrides it is an A
// record: the API gives every A, AAAA and CNAME record upstream options. It returns the
// name with the name of the domain and writes the offset of a date without the colon. A
// nil override removes an attribute.
func dnsRecordJSON(overrides map[string]any) map[string]any {
	record := map[string]any{
		"id": 5, "name": "www.example.com", "value": "192.0.2.10", "recordType": "A", "ttl": 300,
		"active": true, "enabled": true, "paused": false, "priority": 0,
		"alternativeCname": dnsRecordAlias, "alternativeCnameDnsSec": dnsRecordSignedAlias,
		"upstreamOptions": map[string]any{
			"id": 9, "backup": false, "down": false, "failTimeout": "1", "maxFails": 100, "weight": 1,
			"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:05:00+0200",
		},
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(record, overrides)
	maps.DeleteFunc(record, func(_ string, value any) bool { return value == nil })
	return record
}

// dnsRecordState is the state of the record 5 after a read of dnsRecordJSON.
func dnsRecordState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "5", "record_id": "5", "domain_id": "1", "domain_name": "example.com", "name": "www.example.com",
		"value": "192.0.2.10", "record_type": "A", "ttl": "300", "active": "true", "enabled": "true", "paused": "false",
		"comment": "", "alternative_cname": dnsRecordAlias, "alternative_cname_dnssec": dnsRecordSignedAlias,
		"priority": "0", "port": "0", "weight": "0", "caa_tag": "", "caa_flags": "0", "encryption": "0", "hash_type": "0",
		"identificationnumber": "0", "created": dnsRecordCreated, "modified": dnsRecordModified,
		"upstream_options.#": "1", "upstream_options.0.upstream_id": "9", "upstream_options.0.backup": "false",
		"upstream_options.0.down": "false", "upstream_options.0.fail_timeout": "1", "upstream_options.0.max_fails": "100",
		"upstream_options.0.weight": "1", "upstream_options.0.created": dnsRecordCreated,
		"upstream_options.0.modified": "2026-10-01T10:05:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// dnsRecordCase is a record of one type: its configuration, the body its create sends, the
// record the API holds for it and the state for that record.
type dnsRecordCase struct {
	name   string
	domain dnsRecordDomain
	config map[string]any
	body   map[string]any
	answer map[string]any
	state  map[string]string
}

// dnsRecordPlain returns the overrides of dnsRecordJSON for a record with the passed name
// that is not proxied. The API holds such a record as not active. It has no upstream
// options, the API answers it with an object of that name that has no ID and holds nothing
// but the two flags: the state takes no upstream options from it. The aliases follow the
// name.
func dnsRecordPlain(name string, overrides map[string]any) map[string]any {
	alias, signed := dnsRecordAliases(name)
	plain := map[string]any{
		"name": name, "active": false, "upstreamOptions": map[string]any{"backup": false, "down": false},
		"alternativeCname": alias, "alternativeCnameDnsSec": signed,
	}
	maps.Copy(plain, overrides)
	return plain
}

// dnsRecordPlainState returns the state for a record of dnsRecordPlain.
func dnsRecordPlainState(name string, overrides map[string]string) map[string]string {
	alias, signed := dnsRecordAliases(name)
	state := dnsRecordState(map[string]string{"name": name, "active": "false", "alternative_cname": alias, "alternative_cname_dnssec": signed}).Attributes
	maps.DeleteFunc(state, func(name, _ string) bool { return strings.HasPrefix(name, "upstream_options.") })
	maps.Copy(state, overrides)
	return state
}

// dnsRecordCases holds a record of every type with the attributes of that type.
func dnsRecordCases() []dnsRecordCase {
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	return []dnsRecordCase{
		{
			name:   "A record with the defaults",
			domain: dnsRecordForward,
			config: map[string]any{"domain_name": "example.com", "name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300},
			body:   map[string]any{"name": "www", "recordType": "A", "value": "192.0.2.10", "ttl": 300, "active": true, "enabled": true},
			answer: dnsRecordJSON(nil),
			state:  dnsRecordState(nil).Attributes,
		},
		{
			name:   "A record with every attribute of its type",
			domain: dnsRecordForward,
			config: map[string]any{
				"domain_name": "example.com", "name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 600,
				"active": false, "enabled": false, "paused": true, "comment": "web server",
				"upstream_options": []any{map[string]any{"backup": true, "down": true, "fail_timeout": "30", "max_fails": 3, "weight": 5}},
			},
			body: map[string]any{
				"name": "www", "recordType": "A", "value": "192.0.2.10", "ttl": 600, "active": false, "enabled": false, "paused": true,
				"comment":         "web server",
				"upstreamOptions": map[string]any{"backup": true, "down": true, "failTimeout": "30", "maxFails": 3, "weight": 5},
			},
			answer: dnsRecordJSON(map[string]any{
				"ttl": 600, "active": false, "enabled": false, "paused": true, "comment": "web server",
				"upstreamOptions": map[string]any{
					"id": 9, "backup": true, "down": true, "failTimeout": "30", "maxFails": 3, "weight": 5,
					"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:05:00+0200",
				},
			}),
			state: dnsRecordState(map[string]string{
				"ttl": "600", "active": "false", "enabled": "false", "paused": "true", "comment": "web server",
				"upstream_options.0.backup": "true", "upstream_options.0.down": "true", "upstream_options.0.fail_timeout": "30",
				"upstream_options.0.max_fails": "3", "upstream_options.0.weight": "5",
			}).Attributes,
		},
		{
			// The API stores the fail timeout in seconds and answers with them. The create
			// sends the value as it is configured.
			name:   "A record with a fail timeout in minutes",
			domain: dnsRecordForward,
			config: map[string]any{
				"domain_name": "example.com", "name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300,
				"upstream_options": []any{map[string]any{"fail_timeout": "5m"}},
			},
			body: map[string]any{
				"name": "www", "recordType": "A", "value": "192.0.2.10", "ttl": 300, "active": true, "enabled": true,
				"upstreamOptions": map[string]any{"backup": false, "down": false, "failTimeout": "5m", "maxFails": 100, "weight": 1},
			},
			answer: dnsRecordJSON(map[string]any{
				"upstreamOptions": map[string]any{
					"id": 9, "backup": false, "down": false, "failTimeout": "300", "maxFails": 100, "weight": 1,
					"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-01T10:05:00+0200",
				},
			}),
			state: dnsRecordState(map[string]string{"upstream_options.0.fail_timeout": "300"}).Attributes,
		},
		{
			name:   "AAAA record",
			domain: dnsRecordForward,
			config: map[string]any{"domain_name": "example.com", "name": "www", "record_type": "AAAA", "value": "2001:db8::10", "ttl": 300},
			body:   map[string]any{"name": "www", "recordType": "AAAA", "value": "2001:db8::10", "ttl": 300, "active": true, "enabled": true},
			answer: dnsRecordJSON(map[string]any{"recordType": "AAAA", "value": "2001:db8::10"}),
			state:  dnsRecordState(map[string]string{"record_type": "AAAA", "value": "2001:db8::10"}).Attributes,
		},
		{
			// The API stores the host name of a CNAME, MX, NS and SRV record with a trailing
			// dot and answers with it, whether the value was sent with the dot or without.
			name:   "CNAME record",
			domain: dnsRecordForward,
			config: map[string]any{"domain_name": "example.com", "name": "www", "record_type": "CNAME", "value": "origin.example.net", "ttl": 300},
			body:   map[string]any{"name": "www", "recordType": "CNAME", "value": "origin.example.net", "ttl": 300, "active": true, "enabled": true},
			answer: dnsRecordJSON(map[string]any{"recordType": "CNAME", "value": "origin.example.net."}),
			state:  dnsRecordState(map[string]string{"record_type": "CNAME", "value": "origin.example.net."}).Attributes,
		},
		{
			// The plan drops the default of active for a record that is not proxied, so the
			// create of every record from here on sends it as false.
			name:   "MX record with its priority",
			domain: dnsRecordForward,
			config: map[string]any{"domain_name": "example.com", "name": "example.com", "record_type": "MX", "value": "mail.example.com", "ttl": 3600, "priority": 10},
			body: map[string]any{
				"name": "example.com", "recordType": "MX", "value": "mail.example.com", "ttl": 3600, "priority": 10, "active": false, "enabled": true,
			},
			answer: dnsRecordJSON(dnsRecordPlain("example.com", map[string]any{"recordType": "MX", "value": "mail.example.com.", "ttl": 3600, "priority": 10})),
			state:  dnsRecordPlainState("example.com", map[string]string{"record_type": "MX", "value": "mail.example.com.", "ttl": "3600", "priority": "10"}),
		},
		{
			name:   "SRV record with priority, weight and port",
			domain: dnsRecordForward,
			config: map[string]any{
				"domain_name": "example.com", "name": "_sip._tcp", "record_type": "SRV", "value": "sip.example.com", "ttl": 300,
				"priority": 20, "weight": 60, "port": 5060,
			},
			body: map[string]any{
				"name": "_sip._tcp", "recordType": "SRV", "value": "sip.example.com", "ttl": 300, "priority": 20, "weight": 60, "port": 5060,
				"active": false, "enabled": true,
			},
			answer: dnsRecordJSON(dnsRecordPlain("_sip._tcp.example.com", map[string]any{
				"recordType": "SRV", "value": "sip.example.com.", "priority": 20, "weight": 60, "port": 5060,
			})),
			state: dnsRecordPlainState("_sip._tcp.example.com", map[string]string{
				"record_type": "SRV", "value": "sip.example.com.", "priority": "20", "weight": "60", "port": "5060",
			}),
		},
		{
			// The paused flag belongs to the proxied records: the create of another record
			// does not send it and the API holds false.
			name:   "TXT record with a comment and the paused flag",
			domain: dnsRecordForward,
			config: map[string]any{
				"domain_name": "example.com", "name": "example.com", "record_type": "TXT", "value": "v=spf1 -all", "ttl": 300,
				"comment": "mail policy", "paused": true,
			},
			body: map[string]any{
				"name": "example.com", "recordType": "TXT", "value": "v=spf1 -all", "ttl": 300, "comment": "mail policy", "active": false, "enabled": true,
			},
			answer: dnsRecordJSON(dnsRecordPlain("example.com", map[string]any{"recordType": "TXT", "value": "v=spf1 -all", "comment": "mail policy"})),
			state:  dnsRecordPlainState("example.com", map[string]string{"record_type": "TXT", "value": "v=spf1 -all", "comment": "mail policy"}),
		},
		{
			name:   "NS record that is not enabled",
			domain: dnsRecordForward,
			config: map[string]any{"domain_name": "example.com", "name": "sub", "record_type": "NS", "value": "ns1.example.net", "ttl": 86400, "enabled": false},
			body:   map[string]any{"name": "sub", "recordType": "NS", "value": "ns1.example.net", "ttl": 86400, "active": false, "enabled": false},
			answer: dnsRecordJSON(dnsRecordPlain("sub.example.com", map[string]any{"recordType": "NS", "value": "ns1.example.net.", "ttl": 86400, "enabled": false})),
			state:  dnsRecordPlainState("sub.example.com", map[string]string{"record_type": "NS", "value": "ns1.example.net.", "ttl": "86400", "enabled": "false"}),
		},
		{
			// The API returns no priority for a CAA record.
			name:   "CAA record with tag and flags",
			domain: dnsRecordForward,
			config: map[string]any{
				"domain_name": "example.com", "name": "example.com", "record_type": "CAA", "value": "ca.example.net", "ttl": 300,
				"caa_tag": "issue", "caa_flags": 128,
			},
			body: map[string]any{
				"name": "example.com", "recordType": "CAA", "value": "ca.example.net", "ttl": 300, "caaTag": "issue", "caaFlags": 128,
				"active": false, "enabled": true,
			},
			answer: dnsRecordJSON(dnsRecordPlain("example.com", map[string]any{
				"recordType": "CAA", "value": "ca.example.net", "caaTag": "issue", "caaFlags": 128, "priority": nil,
			})),
			state: dnsRecordPlainState("example.com", map[string]string{"record_type": "CAA", "value": "ca.example.net", "caa_tag": "issue", "caa_flags": "128"}),
		},
		{
			// The API returns no priority for a DS record.
			name:   "DS record with key tag, encryption and hash type",
			domain: dnsRecordForward,
			config: map[string]any{
				"domain_name": "example.com", "name": "sub", "record_type": "DS", "value": digest, "ttl": 3600,
				"identificationnumber": 12345, "encryption": 13, "hash_type": 2,
			},
			body: map[string]any{
				"name": "sub", "recordType": "DS", "value": digest, "ttl": 3600, "identificationNumber": 12345, "encryption": 13, "hashType": 2,
				"active": false, "enabled": true,
			},
			answer: dnsRecordJSON(dnsRecordPlain("sub.example.com", map[string]any{
				"recordType": "DS", "value": digest, "ttl": 3600, "identificationNumber": 12345, "encryption": 13, "hashType": 2, "priority": nil,
			})),
			state: dnsRecordPlainState("sub.example.com", map[string]string{
				"record_type": "DS", "value": digest, "ttl": "3600", "identificationnumber": "12345", "encryption": "13", "hash_type": "2",
			}),
		},
		{
			// A reversed domain keeps the name of a record as it was sent and its records have
			// no alias in the signed zone. The state holds the value of a PTR record without the
			// trailing dot.
			name:   "PTR record of a reversed domain",
			domain: dnsRecordReverse,
			config: map[string]any{
				"domain_name": "2.0.192.in-addr.arpa", "name": "10.2.0.192.in-addr.arpa", "record_type": "PTR", "value": "www.example.com", "ttl": 300,
			},
			body: map[string]any{
				"name": "10.2.0.192.in-addr.arpa", "recordType": "PTR", "value": "www.example.com", "ttl": 300, "active": false, "enabled": true,
			},
			answer: dnsRecordJSON(dnsRecordPlain("10.2.0.192.in-addr.arpa", map[string]any{
				"recordType": "PTR", "value": "www.example.com.", "alternativeCnameDnsSec": nil,
			})),
			state: dnsRecordPlainState("10.2.0.192.in-addr.arpa", map[string]string{
				"domain_id": "2", "domain_name": "2.0.192.in-addr.arpa", "record_type": "PTR", "value": "www.example.com", "alternative_cname_dnssec": "",
			}),
		},
	}
}

// TestDNSRecordCreate pins the create of a record of every type: the body holds the
// configured attributes with the names of the API, the record is read after the create and
// the state takes over what the API holds for it.
func TestDNSRecordCreate(t *testing.T) {
	t.Parallel()

	for _, tc := range dnsRecordCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordClient(t, map[string]lifecycleAnswer{
				tc.domain.create(): lifecycleData(tc.answer),
				tc.domain.single(): lifecycleData(tc.answer),
			})

			state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{tc.domain.create(), tc.domain.single()}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v after the lookups of the domain", got, want)
			}
			if got, want := lifecycleText(t, api.last(tc.domain.create()).body), lifecycleText(t, tc.body); got != want {
				t.Errorf("create body = %s, want %s", got, want)
			}
			if state == nil || !maps.Equal(state.Attributes, tc.state) {
				t.Errorf("state = %v, want %v", state, tc.state)
			}

			// The same configuration plans no change for the created record.
			if changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, state, tc.config); err != nil || len(changed) != 0 {
				t.Errorf("plan after the create changes %v (error %v), want nothing", changed, err)
			}
		})
	}

	config := dnsRecordCases()[0].config

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value is not valid."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordClient(t, map[string]lifecycleAnswer{dnsRecordForward.create(): lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, config)
			lifecycleWantError(t, diags, "Error creating DNS record", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{dnsRecordForward.create()}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v after the lookups of the domain", got, want)
			}
		})
	}

	t.Run("the API answers the create without an ID", func(t *testing.T) {
		t.Parallel()
		api, client := dnsRecordClient(t, map[string]lifecycleAnswer{dnsRecordForward.create(): lifecycleData(dnsRecordJSON(map[string]any{"id": nil}))})

		state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, config)
		lifecycleWantError(t, diags, "API returned a DNS record without a positive ID", "")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{dnsRecordForward.create()}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v after the lookups of the domain", got, want)
		}
	})

	// The request created the record, so the create keeps its ID next to the error: Terraform
	// then holds the resource as tainted and the next apply replaces it instead of creating a
	// second one.
	t.Run("the created record is not found by the read", func(t *testing.T) {
		t.Parallel()
		api, client := dnsRecordClient(t, map[string]lifecycleAnswer{
			dnsRecordForward.create(): lifecycleData(dnsRecordJSON(nil)),
			dnsRecordForward.single(): lifecycleRefusal(http.StatusForbidden, "The entity does not exist."),
		})

		state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, config)
		lifecycleWantError(t, diags, "created DNS record 5 could not be found during read-back", "")
		if state == nil || state.ID != "5" {
			t.Errorf("state = %v, want the record 5 kept for the next run", state)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{dnsRecordForward.create(), dnsRecordForward.single()}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v after the lookups of the domain", got, want)
		}
	})

	// The record exists, so the state keeps its ID for the next run.
	t.Run("the read after the create fails", func(t *testing.T) {
		t.Parallel()
		_, client := dnsRecordClient(t, map[string]lifecycleAnswer{
			dnsRecordForward.create(): lifecycleData(dnsRecordJSON(nil)),
			dnsRecordForward.single(): lifecycleRefusal(http.StatusInternalServerError, "server error"),
		})

		state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, config)
		lifecycleWantError(t, diags, "Error loading DNS record", "server error")
		if state == nil || state.ID != "5" {
			t.Errorf("state = %v, want the record 5", state)
		}
	})

	t.Run("the domain list is refused", func(t *testing.T) {
		t.Parallel()
		api, client := dnsRecordClient(t, map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "list denied")})

		state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, nil, config)
		lifecycleWantError(t, diags, "Error fetching domain for given domain name", "list denied")
		if state != nil {
			t.Errorf("state = %v, want none", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookups of the domain", got)
		}
	})
}

// TestDNSRecordPlanChecksTheValue pins what the plan refuses before a create: a value that
// does not fit the type of the record and a record type that does not fit the domain. PTR
// records belong to reversed domains and reversed domains hold nothing else.
func TestDNSRecordPlanChecksTheValue(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
		want   string
	}{
		{name: "A record with a name as value", config: map[string]any{"record_type": "A", "value": "origin.example.net"}, want: "not a valid ip address"},
		{name: "A record with an IPv6 address", config: map[string]any{"record_type": "A", "value": "2001:db8::10"}, want: "not a valid IPv4 address"},
		{name: "AAAA record with an IPv4 address", config: map[string]any{"record_type": "AAAA", "value": "192.0.2.10"}, want: "not a valid IPv6 address"},
		{name: "CNAME record with an address", config: map[string]any{"record_type": "CNAME", "value": "192.0.2.10"}, want: "looks like an ip address"},
		{name: "NS record with an address", config: map[string]any{"record_type": "NS", "value": "2001:db8::10"}, want: "looks like an ip address"},
		{name: "MX record with an invalid name", config: map[string]any{"record_type": "MX", "value": "mail_server.example.com"}, want: "not a valid value"},
		{name: "PTR record in a forward domain", config: map[string]any{"record_type": "PTR", "value": "www.example.com"}, want: "PTR records are possible only for reversed domains"},
		{
			name:   "A record in a reversed domain",
			config: map[string]any{"domain_name": dnsRecordReverse.name, "record_type": "A", "value": "192.0.2.10"},
			want:   "Reversed domains can only have PTR records",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordClient(t, nil)

			config := map[string]any{"domain_name": "example.com", "name": "www", "ttl": 300}
			maps.Copy(config, tc.config)
			changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, nil, config)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("plan changes %v with the error %v, want an error that holds %q", changed, err, tc.want)
			}
			if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
				t.Errorf("requests = %v, want none but the lookups of the domain", got)
			}
		})
	}
}

// TestDNSRecordValueTrailingDot pins the plan for a value that differs from the stored one
// by a trailing dot. The API stores the host name of a CNAME, MX, NS, SRV and PTR record
// with the dot, so for these types both forms are the same value and plan no change. For
// every other type the dot is a part of the value and the change is planned.
func TestDNSRecordValueTrailingDot(t *testing.T) {
	t.Parallel()

	optional := []string{"CNAME", "MX", "NS", "SRV", "PTR"}

	for _, tc := range dnsRecordCases() {
		recordType := tc.config["record_type"].(string)
		value := strings.TrimSuffix(tc.config["value"].(string), ".")

		for _, form := range []struct {
			name               string
			stored, configured string
		}{
			{name: "stored with the dot and configured without", stored: value + ".", configured: value},
			{name: "stored without the dot and configured with", stored: value, configured: value + "."},
		} {
			t.Run(tc.name+"/"+form.name, func(t *testing.T) {
				t.Parallel()
				_, client := dnsRecordClient(t, nil)

				attributes := maps.Clone(tc.state)
				attributes["value"] = form.stored
				config := maps.Clone(tc.config)
				config["value"] = form.configured

				changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, &terraform.InstanceState{ID: "5", Attributes: attributes}, config)

				switch {
				case slices.Contains(optional, recordType):
					if err != nil || len(changed) != 0 {
						t.Errorf("plan changes %v (error %v), want nothing", changed, err)
					}
				case form.configured != value && (recordType == "A" || recordType == "AAAA"):
					// An address with a dot is no address, the plan refuses it.
					if err == nil || !strings.Contains(err.Error(), "not a valid ip address") {
						t.Errorf("plan changes %v with the error %v, want the address refused", changed, err)
					}
				default:
					if err != nil || !slices.Equal(changed, []string{"value"}) {
						t.Errorf("plan changes %v (error %v), want the value", changed, err)
					}
				}
			})
		}
	}

	// Another host name is another value, with the dot or without.
	for _, tc := range []struct {
		name               string
		recordType         string
		stored, configured string
	}{
		{name: "CNAME record with another host name", recordType: "CNAME", stored: "origin.example.net.", configured: "other.example.net"},
		{name: "CNAME record with another host name and the dot", recordType: "CNAME", stored: "origin.example.net.", configured: "other.example.net."},
		{name: "NS record with a longer host name", recordType: "NS", stored: "ns1.example.net.", configured: "ns1.example.net.example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := dnsRecordClient(t, nil)

			state := dnsRecordPlainState("sub.example.com", map[string]string{"record_type": tc.recordType, "value": tc.stored})
			config := map[string]any{"domain_name": "example.com", "name": "sub", "record_type": tc.recordType, "value": tc.configured, "ttl": 300}
			changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, &terraform.InstanceState{ID: "5", Attributes: state}, config)
			if err != nil || !slices.Contains(changed, "value") {
				t.Errorf("plan changes %v (error %v), want the value among them", changed, err)
			}
		})
	}

	// A plan that changes the type of a record as well compares the values by the type the
	// record gets, not by the one it has.
	t.Run("CNAME record that becomes a TXT record without the dot", func(t *testing.T) {
		t.Parallel()
		_, client := dnsRecordClient(t, nil)

		state := dnsRecordState(map[string]string{"record_type": "CNAME", "value": "origin.example.net."})
		config := map[string]any{"domain_name": "example.com", "name": "www", "record_type": "TXT", "value": "origin.example.net", "ttl": 300}
		changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, state, config)
		if err != nil || !slices.Contains(changed, "record_type") || !slices.Contains(changed, "value") {
			t.Errorf("plan changes %v (error %v), want the type and the value among them", changed, err)
		}
	})

	t.Run("TXT record that becomes a CNAME record with the dot", func(t *testing.T) {
		t.Parallel()
		_, client := dnsRecordClient(t, nil)

		state := dnsRecordState(map[string]string{"record_type": "TXT", "value": "origin.example.net"})
		config := map[string]any{"domain_name": "example.com", "name": "www", "record_type": "CNAME", "value": "origin.example.net.", "ttl": 300}
		changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, state, config)
		if err != nil || !slices.Contains(changed, "record_type") || slices.Contains(changed, "value") {
			t.Errorf("plan changes %v (error %v), want the type among them and the value not", changed, err)
		}
	})

	// The plan of a record whose value differs by the dot only holds no value. An update of
	// another attribute sends the value the state holds, which is the one the API answered.
	t.Run("update of the TTL of a CNAME record sends the stored value", func(t *testing.T) {
		t.Parallel()
		const update = "PUT /domain/1/dns-records/5"
		answer := dnsRecordJSON(map[string]any{"recordType": "CNAME", "value": "origin.example.net.", "ttl": 600, "modified": "2026-10-03T09:15:00+0200"})
		api, client := dnsRecordClient(t, map[string]lifecycleAnswer{update: lifecycleData(answer)})

		prior := dnsRecordState(map[string]string{"record_type": "CNAME", "value": "origin.example.net."})
		config := map[string]any{"domain_name": "example.com", "name": "www", "record_type": "CNAME", "value": "origin.example.net", "ttl": 600}
		state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, prior, config)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := lifecycleRoutesWithoutLookups(api), []string{update}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v", got, want)
		}
		if body := api.last(update).body; body["value"] != "origin.example.net." || body["ttl"] != float64(600) {
			t.Errorf("update body = %v, want the stored value with the dot and the TTL 600", body)
		}
		if state == nil || state.Attributes["value"] != "origin.example.net." || state.Attributes["ttl"] != "600" {
			t.Fatalf("state = %v, want the value of the answer and the TTL 600", state)
		}
		if changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, state, config); err != nil || len(changed) != 0 {
			t.Errorf("plan after the update changes %v (error %v), want nothing", changed, err)
		}
	})

	// A single dot is the value of an SRV record that offers no service. It is a value of
	// its own and not an empty one, so the plan of a new record holds it.
	t.Run("SRV record with a dot as value is planned for a new record", func(t *testing.T) {
		t.Parallel()
		_, client := dnsRecordClient(t, nil)

		config := map[string]any{"domain_name": "example.com", "name": "_sip._tcp", "record_type": "SRV", "value": ".", "ttl": 300, "port": 5060}
		changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, nil, config)
		if err != nil || !slices.Contains(changed, "value") {
			t.Errorf("plan changes %v (error %v), want the value among them", changed, err)
		}
	})
}

// TestDNSRecordFailTimeoutUnits pins the plan for the fail timeout of the upstream options.
// The API takes a number of seconds or a number with the unit s, m, h or d, stores the
// seconds and answers with them. A configured value of the stored duration plans no change,
// every other value is planned as it is written.
func TestDNSRecordFailTimeoutUnits(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		stored, configured string
		changed            bool
	}{
		{stored: "60", configured: "60"},
		{stored: "60", configured: "60s"},
		{stored: "60", configured: "1m"},
		{stored: "90", configured: "90s"},
		{stored: "3600", configured: "1h"},
		{stored: "3600", configured: "60m"},
		{stored: "86400", configured: "1d"},
		{stored: "86400", configured: "24h"},
		{stored: "5", configured: "05"},
		{stored: "60", configured: "61", changed: true},
		{stored: "60", configured: "1", changed: true},
		{stored: "60", configured: "2m", changed: true},
		{stored: "60", configured: "1h", changed: true},
		{stored: "60", configured: "1d", changed: true},
		{stored: "3600", configured: "1m", changed: true},
		{stored: "86400", configured: "1h", changed: true},
		// forms the API refuses
		{stored: "60", configured: "1M", changed: true},
		{stored: "60", configured: "60S", changed: true},
		{stored: "1", configured: "1x", changed: true},
		{stored: "60", configured: "60 s", changed: true},
		{stored: "60", configured: "1m0s", changed: true},
		{stored: "60", configured: "one minute", changed: true},
		{stored: "60", configured: "+60", changed: true},
		{stored: "0", configured: "none", changed: true},
		// numbers that are too large to compare
		{stored: "99999999999999999999", configured: "99999999999999999998", changed: true},
		// durations that would wrap around into the stored seconds
		{stored: "44", configured: "307445734561825861m", changed: true},
		{stored: "3584", configured: "5124095576030432h", changed: true},
		{stored: "61184", configured: "213503982334602d", changed: true},
		// the largest duration the API stores
		{stored: "2147483640", configured: "35791394m"},
		{stored: "2147483640", configured: "35791395m", changed: true},
	} {
		t.Run(tc.stored+" stored and "+strconv.Quote(tc.configured)+" configured", func(t *testing.T) {
			t.Parallel()
			_, client := dnsRecordClient(t, nil)

			state := dnsRecordState(map[string]string{"upstream_options.0.fail_timeout": tc.stored})
			config := map[string]any{
				"domain_name": "example.com", "name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300,
				"upstream_options": []any{map[string]any{"fail_timeout": tc.configured}},
			}
			changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, state, config)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{}
			if tc.changed {
				want = []string{"upstream_options.0.fail_timeout"}
			}
			if !slices.Equal(changed, want) {
				t.Errorf("plan changes %v, want %v", changed, want)
			}
		})
	}

	t.Run("a fail timeout of 0 is planned for a new record", func(t *testing.T) {
		t.Parallel()
		_, client := dnsRecordClient(t, nil)

		config := map[string]any{
			"domain_name": "example.com", "name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300,
			"upstream_options": []any{map[string]any{"fail_timeout": "0"}},
		}
		changed, err := lifecyclePlanWith(t, resourceMyrasecDNSRecord(), client, nil, config)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(changed, "upstream_options.0.fail_timeout") {
			t.Errorf("plan changes %v, want the fail timeout among them", changed)
		}
	})
}

// TestDNSRecordDelete pins the destroy: the delete goes to the route of the domain and the
// ID of the record. The API takes the record from the route, the body is not asserted. A
// record that is gone already counts as deleted.
func TestDNSRecordDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
		// lookup tells whether the destroy has to ask for the domain
		lookup bool
	}{
		{name: "deletes the record by its ID"},
		{name: "takes the ID of the resource for a state without record_id", without: "record_id"},
		{name: "looks the domain up for a state without domain_id", without: "domain_id", lookup: true},
		{
			name: "deletes a record whose state holds dates that cannot be read",
			state: map[string]string{
				"created": "yesterday", "modified": "yesterday", "upstream_options.0.created": "yesterday", "upstream_options.0.modified": "yesterday",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordClient(t, map[string]lifecycleAnswer{dnsRecordForward.delete(): lifecycleDeleted})

			prior := dnsRecordState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{dnsRecordForward.delete()}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
			if got := lifecycleLookedUp(api); got != tc.lookup {
				t.Errorf("the destroy asked for the domain: %t, want %t", got, tc.lookup)
			}
		})
	}

	// The API answers the delete of a record that does not exist like the read of one.
	// Whether the provider then asks for the record again is not asserted, the stand-in
	// answers that read like the delete and lists no record.
	for _, tc := range []apiErrorCase{
		{name: "missing record", status: http.StatusForbidden, message: "The entity does not exist."},
		{name: "missing record with the status 404", status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordClient(t, map[string]lifecycleAnswer{
				dnsRecordForward.delete(): lifecycleRefusal(tc.status, tc.message),
				dnsRecordForward.single(): lifecycleRefusal(tc.status, tc.message),
				dnsRecordForward.list():   lifecycleData(),
			})

			state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, dnsRecordState(nil), nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got := api.routes(); !slices.Contains(got, dnsRecordForward.delete()) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	// The API refuses the delete of a record that is still there. Whether the provider then
	// asks whether the record still exists is not asserted, the stand-in answers the read of
	// the record and the list of the records with it.
	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := dnsRecordClient(t, map[string]lifecycleAnswer{
				dnsRecordForward.delete(): lifecycleRefusal(tc.status, tc.message),
				dnsRecordForward.single(): lifecycleData(dnsRecordJSON(nil)),
				dnsRecordForward.list():   lifecycleData(dnsRecordJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, dnsRecordState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting DNS record", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "5" {
				t.Errorf("state = %v after a refused delete, want the record 5", state)
			}
			if got := api.routes(); !slices.Contains(got, dnsRecordForward.delete()) {
				t.Errorf("requests = %v, want the delete", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := dnsRecordClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, dnsRecordState(map[string]string{"id": "five"}), nil)
		lifecycleWantError(t, diags, "Error parsing record id", "five")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("the domain list is refused", func(t *testing.T) {
		t.Parallel()
		api, client := dnsRecordClient(t, map[string]lifecycleAnswer{lifecycleDomainList: lifecycleRefusal(http.StatusForbidden, "list denied")})

		prior := dnsRecordState(nil)
		delete(prior.Attributes, "domain_id")
		state, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, prior, nil)
		lifecycleWantError(t, diags, "Error fetching domain for given domain name", "list denied")
		if state == nil || state.ID != "5" {
			t.Errorf("state = %v, want the record 5", state)
		}
		if got := lifecycleRoutesWithoutLookups(api); len(got) != 0 {
			t.Errorf("requests = %v, want none but the lookup of the domain", got)
		}
	})
}

// TestDNSRecordImport pins the import by "<domain name>:<record ID>": the domain is looked
// up by its name, the record is read by its ID and the state takes over the record.
func TestDNSRecordImport(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := dnsRecordClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecDNSRecord(), client, id)
		return api, states, err
	}

	for _, tc := range dnsRecordCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, tc.domain.name+":5", map[string]lifecycleAnswer{tc.domain.single(): lifecycleData(tc.answer)})
			if err != nil {
				t.Fatal(err)
			}
			if len(states) != 1 || !maps.Equal(states[0].Attributes, tc.state) {
				t.Errorf("imported = %v, want %v", states, tc.state)
			}
			if got := lifecycleRoutesWithoutLookups(api); slices.ContainsFunc(got, func(route string) bool { return route != tc.domain.single() }) {
				t.Errorf("requests = %v, want nothing but the lookups of the domain and the reads of the record", got)
			}
		})
	}

	// An answer without a date leaves the date of the state empty.
	for _, tc := range []struct {
		name   string
		answer map[string]any
		state  map[string]string
	}{
		{
			name:   "record without dates",
			answer: dnsRecordJSON(map[string]any{"created": nil, "modified": nil}),
			state:  dnsRecordState(map[string]string{"created": "", "modified": ""}).Attributes,
		},
		{
			name: "upstream options without dates",
			answer: dnsRecordJSON(map[string]any{
				"upstreamOptions": map[string]any{"id": 9, "backup": false, "down": false, "failTimeout": "1", "maxFails": 100, "weight": 1},
			}),
			state: dnsRecordState(map[string]string{"upstream_options.0.created": "", "upstream_options.0.modified": ""}).Attributes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "example.com:5", map[string]lifecycleAnswer{dnsRecordForward.single(): lifecycleData(tc.answer)})
			if err != nil {
				t.Fatal(err)
			}
			if len(states) != 1 || !maps.Equal(states[0].Attributes, tc.state) {
				t.Errorf("imported = %v, want %v", states, tc.state)
			}
		})
	}

	for _, id := range []string{"", "5", "example.com", ":5", "example.com:", "example.com:five", "example.com:5:6"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing DNS record ID") {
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
			name:    "no record with the ID",
			answers: map[string]lifecycleAnswer{dnsRecordForward.single(): lifecycleRefusal(http.StatusForbidden, "The entity does not exist.")},
			want:    "unable to find DNS record for domain [example.com] with ID = [5]",
		},
		{
			name:    "the record is not readable",
			answers: map[string]lifecycleAnswer{dnsRecordForward.single(): lifecycleRefusal(http.StatusForbidden, "read denied")},
			want:    "read denied",
		},
		{
			name:    "server error",
			answers: map[string]lifecycleAnswer{dnsRecordForward.single(): lifecycleRefusal(http.StatusInternalServerError, "server error")},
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
			_, states, err := run(t, "example.com:5", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// TestDNSRecordUpstreamOptionsSchema pins the defaults of the upstream options: they are
// the values the API gives a record that was created without them.
func TestDNSRecordUpstreamOptionsSchema(t *testing.T) {
	t.Parallel()

	options := resourceMyrasecDNSRecord().Schema["upstream_options"].Elem.(*schema.Resource).Schema
	for name, want := range map[string]any{"backup": false, "down": false, "fail_timeout": "1", "max_fails": 100, "weight": 1} {
		if got := options[name].Default; got != want {
			t.Errorf("default of %s = %v, want %v", name, got, want)
		}
	}
}
