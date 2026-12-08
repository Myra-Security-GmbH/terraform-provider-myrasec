package myrasec

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// subdomainsAPI is an in-memory stand-in for the domain list and the two subdomain lists.
// Like the API it pages the list of one domain, returns the list over all domains in one
// response and searches without regard to the letter case. It records every request with
// its query. Unlike the API it lists a name that exists in two domains twice in the list
// over all domains: the order has to be fixed for such rows as well.
type subdomainsAPI struct {
	t        *testing.T
	domains  []map[string]any
	rows     map[string][]map[string]any
	requests []string
	fail     string
}

func (a *subdomainsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.URL.Path+"?"+r.URL.Query().Encode())
	if a.fail != "" {
		accessError(w, http.StatusForbidden, a.fail)
		return
	}
	query := r.URL.Query()
	if r.Method != http.MethodGet {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}

	switch r.URL.Path {
	case "/domains":
		found := []any{}
		for _, domain := range a.domains {
			if strings.Contains(domain["name"].(string), query.Get("search")) {
				found = append(found, domain)
			}
		}
		accessResponse(w, found)
	case "/subdomains":
		if query.Get("shouldPaginate") != "" {
			a.t.Errorf("the list over all domains was requested in pages: %s", r.URL.RawQuery)
		}
		found := []any{}
		for _, domain := range a.domains {
			for _, row := range a.rows[fmt.Sprintf("/domain/%v/subdomains", domain["id"])] {
				if subdomainFound(row, query.Get("search")) {
					found = append(found, row)
				}
			}
		}
		accessResponse(w, found)
	default:
		rows, known := a.rows[r.URL.Path]
		if !known {
			a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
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
		found := []any{}
		for _, row := range rows {
			if subdomainFound(row, query.Get("search")) {
				found = append(found, row)
			}
		}
		first := min((page-1)*size, len(found))
		accessResponse(w, found[first:min(first+size, len(found))])
	}
}

// subdomainFound searches like the API: in the name with its trailing dot, without regard
// to the letter case. The API takes the search "0" for no search at all.
func subdomainFound(row map[string]any, search string) bool {
	if search == "" || search == "0" {
		return true
	}
	return strings.Contains(strings.ToLower(row["value"].(string)), strings.ToLower(search))
}

// subdomainRow is a subdomain as the API lists it: the label has no trailing dot, the
// value has one.
func subdomainRow(id int, name, domain string, paused bool) map[string]any {
	return map[string]any{"id": id, "label": name, "value": name + ".", "domainName": domain, "access": true, "paused": paused}
}

// newSubdomainsAPI knows two domains. The name of the second contains the name of the
// first, a search for the first returns both. The name of the second is also a subdomain
// of the first.
func newSubdomainsAPI(t *testing.T) *subdomainsAPI {
	return &subdomainsAPI{
		t: t,
		domains: []map[string]any{
			{"id": 2, "name": "shop.example.com"},
			{"id": 1, "name": "example.com"},
		},
		rows: map[string][]map[string]any{
			"/domain/1/subdomains": {
				subdomainRow(12, "www.example.com", "example.com", false),
				subdomainRow(11, "api.example.com", "example.com", true),
				subdomainRow(13, "example.com", "example.com", false),
				subdomainRow(14, "shop.example.com", "example.com", false),
			},
			"/domain/2/subdomains": {
				subdomainRow(22, "shop.example.com", "shop.example.com", false),
				subdomainRow(21, "www.shop.example.com", "shop.example.com", false),
			},
		},
	}
}

// readSubdomains reads the data source with the passed filter and returns the listed
// subdomains as "id name domain paused".
func readSubdomains(t *testing.T, api *subdomainsAPI, filter map[string]any) ([]string, *schema.ResourceData, error) {
	t.Helper()
	r := dataSourceMyrasecSubdomains()
	config := map[string]any{}
	if filter != nil {
		config["filter"] = []any{filter}
	}
	d := schema.TestResourceDataRaw(t, r.Schema, config)
	if diags := r.ReadContext(context.Background(), d, domainTestClient(t, api)); diags.HasError() {
		return nil, d, diagnosticsError(diags)
	}
	listed := []string{}
	for _, v := range d.Get("subdomains").([]any) {
		row := v.(map[string]any)
		listed = append(listed, fmt.Sprintf("%d %s %s %t", row["id"], row["name"], row["domain_name"], row["paused"]))
	}
	return listed, d, nil
}

// TestSubdomainsOfAllDomains lists without a domain: one request, no paging, the rows
// ordered by name and then by ID whatever order the API returns them in.
func TestSubdomainsOfAllDomains(t *testing.T) {
	api := newSubdomainsAPI(t)
	listed, d, err := readSubdomains(t, api, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"11 api.example.com example.com true",
		"13 example.com example.com false",
		"14 shop.example.com example.com false",
		"22 shop.example.com shop.example.com false",
		"12 www.example.com example.com false",
		"21 www.shop.example.com shop.example.com false",
	}
	if !reflect.DeepEqual(listed, want) {
		t.Errorf("subdomains %q", listed)
	}
	if !reflect.DeepEqual(api.requests, []string{"/subdomains?"}) {
		t.Errorf("requests %q", api.requests)
	}
	if d.Id() == "" {
		t.Error("no id was set")
	}
}

// TestSubdomainsFilteredByName sends the name to the API and applies the regular
// expression to the returned names.
func TestSubdomainsFilteredByName(t *testing.T) {
	api := newSubdomainsAPI(t)
	listed, _, err := readSubdomains(t, api, map[string]any{"name": "www.", "match": `^www\.example\.com$`})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(listed, []string{"12 www.example.com example.com false"}) {
		t.Errorf("subdomains %q", listed)
	}
	if !reflect.DeepEqual(api.requests, []string{"/subdomains?search=www."}) {
		t.Errorf("requests %q", api.requests)
	}
}

// TestSubdomainsNameIsMatchedByTheProvider covers the names the search of the API does not
// decide alone: it ignores the search "0" and returns everything, it does not look at the
// letter case and it knows the names with their trailing dot.
func TestSubdomainsNameIsMatchedByTheProvider(t *testing.T) {
	for _, tc := range []struct {
		name string
		part string
		want []string
	}{
		{name: "ignored by the API", part: "0", want: []string{"23 V0.shop.example.com shop.example.com false"}},
		{name: "other letter case in the filter", part: "API.", want: []string{"11 api.example.com example.com true"}},
		{name: "other letter case in the name", part: "v0.", want: []string{"23 V0.shop.example.com shop.example.com false"}},
		{name: "end of the name", part: "p.example.com.", want: []string{"23 V0.shop.example.com shop.example.com false", "14 shop.example.com example.com false", "22 shop.example.com shop.example.com false", "21 www.shop.example.com shop.example.com false"}},
		{name: "no subdomain", part: "missing", want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newSubdomainsAPI(t)
			api.rows["/domain/2/subdomains"] = append(api.rows["/domain/2/subdomains"], subdomainRow(23, "V0.shop.example.com", "shop.example.com", false))

			listed, d, err := readSubdomains(t, api, map[string]any{"name": tc.part})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(listed, tc.want) {
				t.Errorf("subdomains %q", listed)
			}
			if d.Id() == "" {
				t.Error("no id was set")
			}
		})
	}
}

// TestSubdomainsID gives the same filter the same ID and every other filter another one.
func TestSubdomainsID(t *testing.T) {
	ids := map[string]string{}
	for _, filter := range []map[string]any{
		nil,
		{"domain_name": "example.com"},
		{"name": "example.com"},
		{"match": "example.com"},
		{"domain_name": "example.com", "name": "www"},
	} {
		_, first, err := readSubdomains(t, newSubdomainsAPI(t), filter)
		if err != nil {
			t.Fatal(err)
		}
		_, second, err := readSubdomains(t, newSubdomainsAPI(t), filter)
		if err != nil {
			t.Fatal(err)
		}
		if first.Id() == "" || first.Id() != second.Id() {
			t.Errorf("filter %v: ids %q and %q", filter, first.Id(), second.Id())
		}
		if other, used := ids[first.Id()]; used {
			t.Errorf("filters %v and %s share the id %q", filter, other, first.Id())
		}
		ids[first.Id()] = fmt.Sprint(filter)
	}
}

// TestSubdomainsOfOneDomain names the domain: the list of that domain is read, not the one
// of another domain whose name contains the wanted one.
func TestSubdomainsOfOneDomain(t *testing.T) {
	for _, tc := range []struct {
		name     string
		filter   map[string]any
		want     []string
		requests []string
	}{
		{
			name:     "all",
			filter:   map[string]any{"domain_name": "example.com"},
			want:     []string{"11 api.example.com example.com true", "13 example.com example.com false", "14 shop.example.com example.com false", "12 www.example.com example.com false"},
			requests: []string{"/domains?page=1&pageSize=250&search=example.com&sort=id%3Aasc", "/domain/1/subdomains?page=1&pageSize=250&sort=id%3Aasc"},
		},
		{
			name:     "other spelling of the domain and a name",
			filter:   map[string]any{"domain_name": "Example.COM.", "name": "api"},
			want:     []string{"11 api.example.com example.com true"},
			requests: []string{"/domains?page=1&pageSize=250&search=example.com&sort=id%3Aasc", "/domain/1/subdomains?page=1&pageSize=250&search=api&sort=id%3Aasc"},
		},
		{
			name:     "domain whose name is a subdomain of another domain",
			filter:   map[string]any{"domain_name": "shop.example.com"},
			want:     []string{"22 shop.example.com shop.example.com false", "21 www.shop.example.com shop.example.com false"},
			requests: []string{"/domains?page=1&pageSize=250&search=shop.example.com&sort=id%3Aasc", "/domain/2/subdomains?page=1&pageSize=250&sort=id%3Aasc"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newSubdomainsAPI(t)
			listed, _, err := readSubdomains(t, api, tc.filter)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(listed, tc.want) {
				t.Errorf("subdomains %q", listed)
			}
			if !reflect.DeepEqual(api.requests, tc.requests) {
				t.Errorf("requests %q", api.requests)
			}
		})
	}
}

// TestSubdomainsOfOneDomainAllPages reads a domain with more subdomains than one page
// holds.
func TestSubdomainsOfOneDomainAllPages(t *testing.T) {
	api := newSubdomainsAPI(t)
	rows := []map[string]any{}
	for i := 0; i < listPageSize+1; i++ {
		rows = append(rows, subdomainRow(1000+i, fmt.Sprintf("host-%03d.example.com", i), "example.com", false))
	}
	api.rows["/domain/1/subdomains"] = rows

	listed, _, err := readSubdomains(t, api, map[string]any{"domain_name": "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != listPageSize+1 || listed[0] != "1000 host-000.example.com example.com false" || listed[listPageSize] != fmt.Sprintf("%d host-%03d.example.com example.com false", 1000+listPageSize, listPageSize) {
		t.Errorf("%d subdomains, first %q, last %q", len(listed), listed[0], listed[len(listed)-1])
	}
	want := []string{"/domains?page=1&pageSize=250&search=example.com&sort=id%3Aasc", "/domain/1/subdomains?page=1&pageSize=250&sort=id%3Aasc", "/domain/1/subdomains?page=2&pageSize=250&sort=id%3Aasc",
		// A list of more than one page is walked a second time with smaller pages.
		"/domain/1/subdomains?page=1&pageSize=199&sort=id%3Aasc", "/domain/1/subdomains?page=2&pageSize=199&sort=id%3Aasc"}
	if !reflect.DeepEqual(api.requests, want) {
		t.Errorf("requests %q", api.requests)
	}
}

// TestSubdomainsErrors covers a domain that does not exist and a refusal of the API. An
// unknown domain must not fall back to the list of another domain.
func TestSubdomainsErrors(t *testing.T) {
	t.Run("unknown domain", func(t *testing.T) {
		// The search for the unknown name finds a domain whose name contains it
		api := newSubdomainsAPI(t)
		api.domains = append(api.domains, map[string]any{"id": 3, "name": "shop.example.net"})
		api.rows["/domain/3/subdomains"] = []map[string]any{subdomainRow(31, "shop.example.net", "shop.example.net", false)}

		_, d, err := readSubdomains(t, api, map[string]any{"domain_name": "Example.NET."})
		if err == nil || !strings.Contains(err.Error(), "no domain with the name [Example.NET.] found") {
			t.Fatalf("error %v", err)
		}
		if len(api.requests) != 1 || d.Id() != "" {
			t.Errorf("requests %q, id %q", api.requests, d.Id())
		}
	})

	t.Run("refused", func(t *testing.T) {
		api := newSubdomainsAPI(t)
		api.fail = "access.denied"
		_, d, err := readSubdomains(t, api, nil)
		if err == nil || !strings.Contains(err.Error(), "Error fetching subdomains") || !strings.Contains(err.Error(), "access.denied") {
			t.Fatalf("error %v", err)
		}
		if d.Id() != "" {
			t.Errorf("id %q", d.Id())
		}
	})
}

// TestSubdomainsFilterValidation refuses a regular expression that does not compile and
// empty filter values when the configuration is checked.
func TestSubdomainsFilterValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		filter  map[string]any
		wantErr string
	}{
		{name: "no filter values", filter: map[string]any{}},
		{name: "all values", filter: map[string]any{"domain_name": "example.com", "name": "www", "match": `^www\.`}},
		{name: "invalid match", filter: map[string]any{"match": "www("}, wantErr: "match"},
		{name: "empty match", filter: map[string]any{"match": ""}, wantErr: "match"},
		{name: "empty name", filter: map[string]any{"name": ""}, wantErr: "name"},
		{name: "empty domain_name", filter: map[string]any{"domain_name": ""}, wantErr: "domain_name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diags := dataSourceMyrasecSubdomains().Validate(terraform.NewResourceConfigRaw(map[string]any{"filter": []any{tc.filter}}))
			if tc.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("valid filter was refused: %v", diagnosticsError(diags))
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), tc.wantErr) {
				t.Fatalf("diagnostics %v, want an error containing %q", diags, tc.wantErr)
			}
		})
	}
}

// TestSubdomainsRegistered makes sure the provider offers the data source.
func TestSubdomainsRegistered(t *testing.T) {
	if Provider().DataSourcesMap["myrasec_subdomains"] == nil {
		t.Fatal("myrasec_subdomains is not registered")
	}
}
