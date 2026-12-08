package myrasec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestDNSRecordSchemaInternalValidate(t *testing.T) {
	if err := resourceMyrasecDNSRecord().InternalValidate(nil, true); err != nil {
		t.Fatalf("resource schema invalid: %v", err)
	}
	if err := dataSourceMyrasecDNSRecords().InternalValidate(nil, false); err != nil {
		t.Fatalf("data source schema invalid: %v", err)
	}
}

// TestDNSRecordValuesEqual pins which values of a record are the same value for the API: the
// trailing dot of a host name makes no difference for the record types the API stores with
// one. The API turns several trailing dots into one. An empty value is equal to itself only.
func TestDNSRecordValuesEqual(t *testing.T) {
	tests := []struct {
		recordType string
		old, new   string
		want       bool
	}{
		{recordType: "CNAME", old: "origin.example.net.", new: "origin.example.net", want: true},
		{recordType: "CNAME", old: "origin.example.net", new: "origin.example.net.", want: true},
		{recordType: "MX", old: "mail.example.com.", new: "mail.example.com", want: true},
		{recordType: "NS", old: "ns1.example.net.", new: "ns1.example.net", want: true},
		{recordType: "SRV", old: "sip.example.com.", new: "sip.example.com", want: true},
		{recordType: "PTR", old: "www.example.com", new: "www.example.com.", want: true},
		{recordType: "CNAME", old: "origin.example.net.", new: "other.example.net", want: false},
		{recordType: "CNAME", old: "origin.example.net.", new: "ORIGIN.example.net", want: false},
		{recordType: "CNAME", old: "origin.example.net.", new: "origin.example.net..", want: true},
		{recordType: "SRV", old: ".", new: ".", want: true},
		{recordType: "SRV", old: ".", new: "..", want: true},
		{recordType: "SRV", old: "", new: ".", want: false},
		{recordType: "SRV", old: ".", new: "", want: false},
		{recordType: "TXT", old: "v=spf1 -all", new: "v=spf1 -all", want: true},
		{recordType: "TXT", old: "v=spf1 -all.", new: "v=spf1 -all", want: false},
		{recordType: "A", old: "192.0.2.10.", new: "192.0.2.10", want: false},
		{recordType: "AAAA", old: "2001:db8::10.", new: "2001:db8::10", want: false},
		{recordType: "CAA", old: "ca.example.net.", new: "ca.example.net", want: false},
		{recordType: "DS", old: "0123456789abcdef.", new: "0123456789abcdef", want: false},
		{recordType: "", old: "", new: "", want: true},
	}

	for _, tt := range tests {
		if got := dnsRecordValuesEqual(tt.recordType, tt.old, tt.new); got != tt.want {
			t.Errorf("dnsRecordValuesEqual(%q, %q, %q) = %t, want %t", tt.recordType, tt.old, tt.new, got, tt.want)
		}
	}
}

func TestDNSRecordNamesEqual(t *testing.T) {
	tests := []struct {
		old, new string
		want     bool
	}{
		{old: "www.example.com.", new: "www", want: true},
		{old: "www.example.com.", new: "www.example.com", want: true},
		{old: "www.example.com.", new: "www.example.com.", want: true},
		{old: "www.example.com.", new: "WWW.example.com", want: true},
		{old: "www.example.com.", new: "WWW", want: true},
		{old: "example.com.", new: "example.com", want: true},
		{old: "www.example.com.", new: "shop", want: false},
		{old: "www.example.com.", new: "shop.example.com", want: false},
		{old: "www.example.com.", new: "www.example.org", want: false},
		{old: "", new: "www", want: false},
	}

	for _, tt := range tests {
		if got := dnsRecordNamesEqual(tt.old, tt.new, "example.com"); got != tt.want {
			t.Errorf("dnsRecordNamesEqual(%q, %q) = %t, want %t", tt.old, tt.new, got, tt.want)
		}
	}
}

func TestDNSRecordAliasesComputedOnRename(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error": false, "page": 1, "pageSize": 50, "count": 1, "data": [{"id": 1, "name": "example.com", "reversed": false}]}`))
	}))
	defer server.Close()

	api, err := myrasec.New("key", "secret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	api.BaseURL = server.URL + "/%s"

	state := &terraform.InstanceState{
		ID: "1",
		Attributes: map[string]string{
			"id":                       "1",
			"domain_name":              "example.com",
			"name":                     "www.example.com.",
			"value":                    "192.168.0.1",
			"record_type":              "A",
			"ttl":                      "300",
			"active":                   "true",
			"enabled":                  "true",
			"alternative_cname":        "www-example-com.ax4z.com.",
			"alternative_cname_dnssec": "www-example-com.ax4z-s.com.",
		},
	}

	tests := []struct {
		name         string
		recordName   string
		wantComputed bool
	}{
		{name: "relative name as documented", recordName: "www", wantComputed: false},
		{name: "fqdn without trailing dot", recordName: "www.example.com", wantComputed: false},
		{name: "fqdn in upper case", recordName: "WWW.example.com", wantComputed: false},
		{name: "rename to a relative name", recordName: "shop", wantComputed: true},
		{name: "rename to an fqdn", recordName: "shop.example.com", wantComputed: true},
	}

	r := resourceMyrasecDNSRecord()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := terraform.NewResourceConfigRaw(map[string]any{
				"domain_name": "example.com",
				"name":        tt.recordName,
				"value":       "192.168.0.1",
				"record_type": "A",
				"ttl":         300,
			})

			diff, err := r.Diff(context.Background(), state, config, api)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			for _, key := range []string{"alternative_cname", "alternative_cname_dnssec"} {
				computed := diff != nil && diff.Attributes[key] != nil && diff.Attributes[key].NewComputed
				if computed != tt.wantComputed {
					t.Errorf("%s NewComputed = %t, want %t", key, computed, tt.wantComputed)
				}
			}

			if !tt.wantComputed && diff != nil && len(diff.Attributes) > 0 {
				t.Errorf("expected no diff, got %v", diff.Attributes)
			}
		})
	}
}

// TestDNSRecordReadErrorPreservesState pins the read behaviour on API errors: a record that no
// longer exists is dropped from the state, every other error keeps the state and fails the run
// instead of planning a recreation.
func TestDNSRecordReadErrorPreservesState(t *testing.T) {
	for _, tc := range readErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			client := domainTestClient(t, apiErrorHandler(t, http.MethodGet, "/domain/1/dns-records/1", tc.status, tc.message))
			d := resourceMyrasecDNSRecord().TestResourceData()
			d.SetId("1")
			for k, v := range map[string]any{"domain_name": "example.com", "domain_id": 1, "name": "www", "value": "192.0.2.1", "ttl": 300, "record_type": "A"} {
				if err := d.Set(k, v); err != nil {
					t.Fatal(err)
				}
			}
			diags := resourceMyrasecDNSRecordRead(context.Background(), d, client)
			if tc.removed {
				if diags.HasError() || d.Id() != "" {
					t.Fatalf("missing record was not dropped: id=%q diags=%v", d.Id(), diags)
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diags[0].Detail, wantErrorDetail(tc.status, tc.message)) {
				t.Fatalf("API error was lost: %v", diags)
			}
			if d.Id() != "1" || d.Get("value") != "192.0.2.1" {
				t.Errorf("state was cleared after the API error: id=%q value=%q", d.Id(), d.Get("value"))
			}
		})
	}
}
