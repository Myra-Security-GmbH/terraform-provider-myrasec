package myrasec

import (
	"context"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// TestDNSRecordsDataSourceEndpoints checks the Myra endpoints of the listed records. The API
// sends them as an object keyed by the IP version, leaves out the IPv6 key for a domain
// without IPv6 and sends an empty list for a record that has no endpoints. The order of the
// addresses is not fixed, the data source sorts them.
func TestDNSRecordsDataSourceEndpoints(t *testing.T) {
	client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/domains":
			accessResponse(w, []any{map[string]any{"id": 1, "name": "example.com"}})
		case "/domain/1/dns-records":
			if r.URL.Query().Get("page") != "1" {
				accessResponse(w, []any{})
				return
			}
			record := func(id int, name string, recordType string, endpoints any) map[string]any {
				return map[string]any{"id": id, "name": name, "recordType": recordType, "value": "192.0.2.1", "ttl": 300, "active": true, "enabled": true,
					"created": "2026-10-01T00:00:00+0000", "modified": "2026-10-01T00:00:00+0000", "endpoints": endpoints}
			}
			accessResponse(w, []any{
				record(1, "www.example.com", "A", map[string]any{"ipv4": []string{"198.51.100.2", "198.51.100.1"}, "ipv6": []string{"2001:db8::2", "2001:db8::1"}}),
				record(2, "v4.example.com", "A", map[string]any{"ipv4": []string{"198.51.100.3"}}),
				record(3, "example.com", "TXT", []any{}),
			})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))

	ds := dataSourceMyrasecDNSRecords()
	d := schema.TestResourceDataRaw(t, ds.Schema, map[string]any{"filter": []any{map[string]any{"domain_name": "example.com"}}})
	if diags := ds.ReadContext(context.Background(), d, client); diags.HasError() {
		t.Fatal(diags)
	}

	want := []struct {
		ipv4 []any
		ipv6 []any
	}{
		{[]any{"198.51.100.1", "198.51.100.2"}, []any{"2001:db8::1", "2001:db8::2"}},
		{[]any{"198.51.100.3"}, []any{}},
		{[]any{}, []any{}},
	}
	if got := d.Get("records.#"); got != len(want) {
		t.Fatalf("got %v records, want %d", got, len(want))
	}
	for i, w := range want {
		prefix := "records." + strconv.Itoa(i)
		if got := d.Get(prefix + ".endpoints_ipv4"); !reflect.DeepEqual(got, w.ipv4) {
			t.Errorf("%s.endpoints_ipv4 = %v, want %v", prefix, got, w.ipv4)
		}
		if got := d.Get(prefix + ".endpoints_ipv6"); !reflect.DeepEqual(got, w.ipv6) {
			t.Errorf("%s.endpoints_ipv6 = %v, want %v", prefix, got, w.ipv6)
		}
	}
}
