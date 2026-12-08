package myrasec

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// zoneExportAPI is an in-memory stand-in for the domain list and the two zone exports. Like
// the API it pages the domain list, searches it the way domainFound describes and takes
// every target other than "origin" for the addresses of Myra. It counts the exports to
// give each one another serial number and records every request with its query.
type zoneExportAPI struct {
	t        *testing.T
	domains  []map[string]any
	requests []string
	exports  int
	refuse   bool
	empty    bool
}

// domainFound searches like the API. A search of digits is a domain ID. A name below a
// known top level domain finds the domain with that name, its parent domains and the
// domains below it. Every other search finds the domains whose name contains it.
func domainFound(domain map[string]any, search string) bool {
	name := strings.ToLower(domain["name"].(string))
	search = strings.ToLower(search)

	if _, err := strconv.Atoi(search); err == nil {
		return strconv.Itoa(domain["id"].(int)) == search
	}

	labels := strings.Split(search, ".")
	known := map[string]bool{"com": true, "net": true, "org": true}
	if len(labels) < 2 || !known[labels[len(labels)-1]] {
		return strings.Contains(name, search)
	}
	for first := 0; first <= len(labels)-2; first++ {
		if name == strings.Join(labels[first:], ".") {
			return true
		}
	}
	return strings.HasSuffix(name, "."+search)
}

func (a *zoneExportAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.URL.Path+"?"+r.URL.Query().Encode())
	query := r.URL.Query()
	if r.Method != http.MethodGet {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}

	if r.URL.Path == "/domains" {
		found := []any{}
		for _, domain := range a.domains {
			if domainFound(domain, query.Get("search")) {
				found = append(found, domain)
			}
		}
		var page, size int
		if _, err := fmt.Sscan(query.Get("page"), &page); err != nil || page < 1 {
			a.t.Errorf("page of %s: %q", r.URL.Path, query.Get("page"))
			page = 1
		}
		if _, err := fmt.Sscan(query.Get("pageSize"), &size); err != nil || size < 1 {
			a.t.Errorf("pageSize of %s: %q", r.URL.Path, query.Get("pageSize"))
			size = 50
		}
		first := min((page-1)*size, len(found))
		accessResponse(w, found[first:min(first+size, len(found))])
		return
	}

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "domains" || (parts[2] != "bind" && parts[2] != "bind-raw") {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if a.refuse {
		// The API refuses a domain without read access with an empty answer
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if a.empty {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("\n"))
		return
	}

	name := ""
	for _, domain := range a.domains {
		if strconv.Itoa(domain["id"].(int)) == parts[1] {
			name = domain["name"].(string)
		}
	}
	if name == "" {
		accessError(w, http.StatusNotFound, "not found")
		return
	}
	address := "192.0.2.10"
	if parts[3] == "origin" {
		address = "198.51.100.20"
	}
	a.exports++
	serial := 1000000000 + a.exports

	if parts[2] == "bind" {
		accessResponse(w, []any{map[string]any{
			"domainName": name, "version": serial,
			"records": []any{map[string]any{"domain": "www." + name, "ttl": 300, "type": "A", "value": address}},
		}})
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprintf(w, "$ttl 38400\n%s. IN SOA ns1.example.net. hostmaster.example.net. (\n        %d\n        16384 )\nwww.%s. 300 IN A %s\n", name, serial, name, address)
}

// newZoneExportAPI knows two domains, one below the other. A search for either of them
// returns both.
func newZoneExportAPI(t *testing.T) *zoneExportAPI {
	return &zoneExportAPI{t: t, domains: []map[string]any{
		{"id": 2, "name": "shop.example.com"},
		{"id": 1, "name": "example.com"},
	}}
}

// readZoneExport reads the data source with the passed configuration
func readZoneExport(t *testing.T, api *zoneExportAPI, config map[string]any) (*schema.ResourceData, error) {
	t.Helper()
	r := dataSourceMyrasecDNSZoneExport()
	d := schema.TestResourceDataRaw(t, r.Schema, config)
	if diags := r.ReadContext(context.Background(), d, domainTestClient(t, api)); diags.HasError() {
		return d, diagnosticsError(diags)
	}
	return d, nil
}

// TestDNSZoneExport exports the zone of the domain with exactly the configured name, in
// both formats and for both targets. Without a target the addresses of Myra are exported,
// without a format a zone file.
func TestDNSZoneExport(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  map[string]any
		request string
		want    []string
	}{
		{
			name:    "defaults",
			config:  map[string]any{"domain_name": "example.com"},
			request: "/domains/1/bind-raw/myra?ipTarget=myra",
			want:    []string{"example.com. IN SOA ns1.example.net.", "\nwww.example.com. 300 IN A 192.0.2.10\n"},
		},
		{
			name:    "origin",
			config:  map[string]any{"domain_name": "example.com", "ip_target": "origin"},
			request: "/domains/1/bind-raw/origin?ipTarget=origin",
			want:    []string{"\nwww.example.com. 300 IN A 198.51.100.20\n"},
		},
		{
			name:    "json",
			config:  map[string]any{"domain_name": "example.com", "format": "json", "ip_target": "myra"},
			request: "/domains/1/bind/myra?ipTarget=myra",
			want:    []string{`"domainName":"example.com"`, `"value":"192.0.2.10"`},
		},
		{
			name:    "json for the origin",
			config:  map[string]any{"domain_name": "example.com", "format": "json", "ip_target": "origin"},
			request: "/domains/1/bind/origin?ipTarget=origin",
			want:    []string{`"value":"198.51.100.20"`},
		},
		{
			name:    "other domain",
			config:  map[string]any{"domain_name": "shop.example.com", "format": "bind"},
			request: "/domains/2/bind-raw/myra?ipTarget=myra",
			want:    []string{"shop.example.com. IN SOA", "\nwww.shop.example.com. 300 IN A 192.0.2.10\n"},
		},
		{
			name:    "name in another notation",
			config:  map[string]any{"domain_name": "Example.COM."},
			request: "/domains/1/bind-raw/myra?ipTarget=myra",
			want:    []string{"\nwww.example.com. 300 IN A 192.0.2.10\n"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newZoneExportAPI(t)
			d, err := readZoneExport(t, api, tc.config)
			if err != nil {
				t.Fatal(err)
			}
			content := d.Get("content").(string)
			for _, part := range tc.want {
				if !strings.Contains(content, part) {
					t.Errorf("content %q has no %q", content, part)
				}
			}
			if len(api.requests) != 2 || !strings.HasPrefix(api.requests[0], "/domains?") || api.requests[1] != tc.request {
				t.Errorf("requests %q", api.requests)
			}
			if d.Id() == "" {
				t.Error("no id was set")
			}
		})
	}
}

// TestDNSZoneExportContentIsUnchanged returns the answer of the API byte for byte
func TestDNSZoneExportContentIsUnchanged(t *testing.T) {
	d, err := readZoneExport(t, newZoneExportAPI(t), map[string]any{"domain_name": "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	want := "$ttl 38400\nexample.com. IN SOA ns1.example.net. hostmaster.example.net. (\n        1000000001\n        16384 )\nwww.example.com. 300 IN A 192.0.2.10\n"
	if got := d.Get("content").(string); got != want {
		t.Errorf("content %q", got)
	}
}

// TestDNSZoneExportDomainOnALaterPage finds the domain when the search returns more domains
// than one page holds.
func TestDNSZoneExportDomainOnALaterPage(t *testing.T) {
	api := newZoneExportAPI(t)
	domains := []map[string]any{}
	for i := 0; i < listPageSize; i++ {
		domains = append(domains, map[string]any{"id": 100 + i, "name": fmt.Sprintf("s%d.example.com", i)})
	}
	api.domains = append(domains, api.domains...)

	d, err := readZoneExport(t, api, map[string]any{"domain_name": "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Get("content").(string), "\nexample.com. IN SOA") {
		t.Errorf("content %q", d.Get("content"))
	}
	want := []string{"/domains?page=1&pageSize=250&search=example.com&sort=id%3Aasc", "/domains?page=2&pageSize=250&search=example.com&sort=id%3Aasc", "/domains/1/bind-raw/myra?ipTarget=myra"}
	if !reflect.DeepEqual(api.requests, want) {
		t.Errorf("requests %q", api.requests)
	}
}

// TestDNSZoneExportID gives the same configuration the same ID with every read, although
// the content differs. Another configuration gets another ID.
func TestDNSZoneExportID(t *testing.T) {
	api := newZoneExportAPI(t)
	read := func(config map[string]any) (string, string) {
		d, err := readZoneExport(t, api, config)
		if err != nil {
			t.Fatal(err)
		}
		return d.Id(), d.Get("content").(string)
	}

	base, first := read(map[string]any{"domain_name": "example.com"})
	again, second := read(map[string]any{"domain_name": "example.com", "ip_target": "myra", "format": "bind"})
	if again != base {
		t.Errorf("the id changed between two reads: %q and %q", base, again)
	}
	if first == second {
		t.Error("the stand-in returned the same serial number twice")
	}
	for name, config := range map[string]map[string]any{
		"other domain": {"domain_name": "shop.example.com"},
		"other target": {"domain_name": "example.com", "ip_target": "origin"},
		"other format": {"domain_name": "example.com", "format": "json"},
	} {
		if other, _ := read(config); other == base {
			t.Errorf("%s: same id %q", name, other)
		}
	}
}

// TestDNSZoneExportErrors reports an unknown domain with the configured name, a refusal of
// the API and an empty answer. A domain that the search returns for another name is not
// used: not the domain below the configured name and not its parent domain.
func TestDNSZoneExportErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   map[string]any
		prepare  func(api *zoneExportAPI)
		wantErr  []string
		requests int
	}{
		{
			name:     "unknown domain",
			config:   map[string]any{"domain_name": "Example.NET"},
			wantErr:  []string{"Error exporting the DNS zone", "no domain with the name [Example.NET] found"},
			requests: 1,
		},
		{
			name:   "only a domain below the name",
			config: map[string]any{"domain_name": "example.com"},
			prepare: func(api *zoneExportAPI) {
				api.domains = []map[string]any{{"id": 2, "name": "shop.example.com"}}
			},
			wantErr:  []string{"no domain with the name [example.com] found"},
			requests: 1,
		},
		{
			name:   "only the parent domain and a domain below the name",
			config: map[string]any{"domain_name": "shop.example.com"},
			prepare: func(api *zoneExportAPI) {
				api.domains = []map[string]any{{"id": 1, "name": "example.com"}, {"id": 3, "name": "www.shop.example.com"}}
			},
			wantErr:  []string{"no domain with the name [shop.example.com] found"},
			requests: 1,
		},
		{
			name:     "export refused",
			config:   map[string]any{"domain_name": "example.com"},
			prepare:  func(api *zoneExportAPI) { api.refuse = true },
			wantErr:  []string{"Error exporting the DNS zone", "Forbidden (403)"},
			requests: 2,
		},
		{
			name:     "empty answer",
			config:   map[string]any{"domain_name": "example.com"},
			prepare:  func(api *zoneExportAPI) { api.empty = true },
			wantErr:  []string{"empty zone for the domain [example.com]"},
			requests: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newZoneExportAPI(t)
			if tc.prepare != nil {
				tc.prepare(api)
			}
			d, err := readZoneExport(t, api, tc.config)
			if err == nil {
				t.Fatalf("no error, content %q", d.Get("content"))
			}
			for _, part := range tc.wantErr {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q has no %q", err, part)
				}
			}
			if len(api.requests) != tc.requests {
				t.Errorf("requests %q", api.requests)
			}
			if d.Id() != "" || d.Get("content") != "" {
				t.Errorf("id %q, content %q", d.Id(), d.Get("content"))
			}
		})
	}
}

// TestDNSZoneExportValidation accepts the two targets and the two formats in lower case
// only: the API takes "Origin" for the addresses of Myra.
func TestDNSZoneExportValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  map[string]any
		wantErr string
	}{
		{name: "domain only", config: map[string]any{"domain_name": "example.com"}},
		{name: "all values", config: map[string]any{"domain_name": "example.com", "ip_target": "origin", "format": "json"}},
		{name: "values known after the apply", config: map[string]any{"domain_name": unknownConfigValue, "ip_target": unknownConfigValue, "format": unknownConfigValue}},
		{name: "no domain", config: map[string]any{}, wantErr: "domain_name"},
		{name: "empty domain", config: map[string]any{"domain_name": ""}, wantErr: "domain_name"},
		{name: "blank domain", config: map[string]any{"domain_name": " "}, wantErr: "domain_name"},
		{name: "one dot as domain", config: map[string]any{"domain_name": "."}, wantErr: "domain_name"},
		{name: "two dots as domain", config: map[string]any{"domain_name": ".."}, wantErr: "domain_name"},
		{name: "domain with a trailing dot", config: map[string]any{"domain_name": "example.com."}},
		{name: "target in upper case", config: map[string]any{"domain_name": "example.com", "ip_target": "Origin"}, wantErr: "ip_target"},
		{name: "unknown target", config: map[string]any{"domain_name": "example.com", "ip_target": "myra/../.."}, wantErr: "ip_target"},
		{name: "unknown format", config: map[string]any{"domain_name": "example.com", "format": "yaml"}, wantErr: "format"},
		{name: "format in upper case", config: map[string]any{"domain_name": "example.com", "format": "BIND"}, wantErr: "format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diags := dataSourceMyrasecDNSZoneExport().Validate(terraform.NewResourceConfigRaw(tc.config))
			if tc.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("valid configuration was refused: %v", diagnosticsError(diags))
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), tc.wantErr) {
				t.Fatalf("diagnostics %v, want an error containing %q", diags, tc.wantErr)
			}
		})
	}
}

// TestDNSZoneExportRegistered checks the schema and the registration of the data source
func TestDNSZoneExportRegistered(t *testing.T) {
	r, ok := Provider().DataSourcesMap["myrasec_dns_zone_export"]
	if !ok {
		t.Fatal("the data source is not registered")
	}
	if err := r.InternalValidate(nil, false); err != nil {
		t.Fatal(err)
	}
}
