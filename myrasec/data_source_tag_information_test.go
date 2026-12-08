package myrasec

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// informationTag is a tag of the stand-in API with its assignments and its information
type informationTag struct {
	id          int
	name        string
	assignments []string
	information []map[string]any
}

// tagInformationAPI is an in-memory stand-in for the tag list and the two lists of tag
// information. Like the API it searches the tag list and the list of a subdomain in the
// names of the tags and the list of one tag in the keys and values of its information, see
// informationFound. It takes a number in the path for a tag ID and knows the assignments
// with a trailing dot. It records every request with its query. With an overlap a page
// after the first starts that many rows early, like a list that grew between two requests.
type tagInformationAPI struct {
	t         *testing.T
	tags      []informationTag
	requests  []string
	fail      string
	overlap   int
	onRequest func(path string)
}

func (a *tagInformationAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.URL.Path+"?"+r.URL.Query().Encode())
	if a.onRequest != nil {
		a.onRequest(r.URL.Path)
	}
	if a.fail != "" {
		accessError(w, http.StatusForbidden, a.fail)
		return
	}
	query := r.URL.Query()
	search := strings.ToLower(query.Get("search"))
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")

	if r.Method != http.MethodGet || parts[0] != "tags" || (len(parts) != 1 && (len(parts) != 3 || parts[2] != "information")) {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}

	found := []any{}
	if len(parts) == 1 {
		for _, tag := range a.tags {
			if strings.Contains(strings.ToLower(tag.name), search) {
				found = append(found, map[string]any{"id": tag.id, "name": tag.name, "type": "INFORMATION", "assignments": []any{}})
			}
		}
	} else if tagID, err := strconv.Atoi(parts[1]); err == nil {
		for _, tag := range a.tags {
			if tag.id != tagID {
				continue
			}
			for _, row := range tag.information {
				if informationFound(row, query.Get("search")) {
					found = append(found, row)
				}
			}
		}
	} else {
		name := strings.TrimSuffix(parts[1], ".") + "."
		for _, tag := range a.tags {
			for _, assignment := range tag.assignments {
				if assignment == name && strings.Contains(strings.ToLower(tag.name), search) {
					for _, row := range tag.information {
						found = append(found, row)
					}
				}
			}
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
	first := min(max((page-1)*(size-a.overlap), 0), len(found))
	accessResponse(w, found[first:min(first+size, len(found))])
}

// informationFound searches like the API: with a pattern in the key and in the value. The
// pattern ignores the letter case and accents, takes % for any text and _ for any character
// and reads a backslash as the escape of the next character. The searches "" and "0" are
// no search at all.
func informationFound(row map[string]any, search string) bool {
	if search == "" || search == "0" {
		return true
	}
	fold := strings.NewReplacer("é", "e", "É", "E")

	pattern := strings.Builder{}
	pattern.WriteString("(?is)")
	escaped := false
	for _, c := range fold.Replace(search) {
		switch {
		case escaped:
			pattern.WriteString(regexp.QuoteMeta(string(c)))
			escaped = false
		case c == '\\':
			escaped = true
		case c == '%':
			pattern.WriteString(".*")
		case c == '_':
			pattern.WriteString(".")
		default:
			pattern.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	like := regexp.MustCompile(pattern.String())

	return like.MatchString(fold.Replace(row["key"].(string))) || like.MatchString(fold.Replace(row["value"].(string)))
}

func informationRow(id int, key, value string) map[string]any {
	return map[string]any{"id": id, "key": key, "value": value, "comment": "", "created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T10:00:00+0200"}
}

// newTagInformationAPI knows four tags. Two are assigned to www.example.com, one of them
// to a whole domain as well. Only the name of the second tag contains the key "owner". The
// information of the last tag tells the search of the API from a plain text match.
func newTagInformationAPI(t *testing.T) *tagInformationAPI {
	return &tagInformationAPI{
		t: t,
		tags: []informationTag{
			{id: 2, name: "contacts", assignments: []string{"www.example.com.", "ALL-7."}, information: []map[string]any{
				informationRow(22, "phone", "owner hotline"),
				informationRow(21, "Owner-Backup", "team-b"),
			}},
			{id: 1, name: "owner-team", assignments: []string{"www.example.com."}, information: []map[string]any{
				informationRow(12, "owner", "team-a"),
				informationRow(11, "cost-center", "4711"),
			}},
			{id: 3, name: "other", assignments: []string{"api.example.com."}, information: []map[string]any{
				{"id": 31, "key": "owner", "value": "team-c"},
			}},
			{id: 4, name: "patterns", assignments: []string{"match.example.com."}, information: []map[string]any{
				informationRow(41, "owner_mail", "a"),
				informationRow(42, "ownerXmail", "b"),
				informationRow(43, "rate", "100%"),
				informationRow(44, "café", "Night Hotline"),
				informationRow(45, "path", `c:\temp`),
				informationRow(46, "zero", "0"),
			}},
		},
	}
}

// readTagInformation reads the data source with the passed filter and returns the listed
// information as "id tag key value".
func readTagInformation(t *testing.T, api *tagInformationAPI, filter map[string]any) ([]string, *schema.ResourceData, error) {
	t.Helper()
	return readTagInformationContext(context.Background(), t, api, filter)
}

func readTagInformationContext(ctx context.Context, t *testing.T, api *tagInformationAPI, filter map[string]any) ([]string, *schema.ResourceData, error) {
	t.Helper()
	r := dataSourceMyrasecTagInformation()
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"filter": []any{filter}})
	if diags := r.ReadContext(ctx, d, domainTestClient(t, api)); diags.HasError() {
		return nil, d, diagnosticsError(diags)
	}
	listed := []string{}
	for _, v := range d.Get("information").([]any) {
		row := v.(map[string]any)
		listed = append(listed, fmt.Sprintf("%d %d %s %s", row["id"], row["tag_id"], row["key"], row["value"]))
	}
	return listed, d, nil
}

// TestTagInformationOfSubdomain reads the information of the tags that are assigned to a
// subdomain or to a whole domain. The key is not sent as search, which would select tags by
// their name. It is matched in the keys and values, as the list of one tag does it.
func TestTagInformationOfSubdomain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		filter  map[string]any
		want    []string
		request string
	}{
		{
			name:    "subdomain",
			filter:  map[string]any{"subdomain_name": "www.example.com"},
			want:    []string{"11 0 cost-center 4711", "12 0 owner team-a", "21 0 Owner-Backup team-b", "22 0 phone owner hotline"},
			request: "/tags/www.example.com/information?page=1&pageSize=250&sort=id%3Aasc",
		},
		{
			name:    "subdomain and key",
			filter:  map[string]any{"subdomain_name": "www.example.com", "key": "owner"},
			want:    []string{"12 0 owner team-a", "21 0 Owner-Backup team-b", "22 0 phone owner hotline"},
			request: "/tags/www.example.com/information?page=1&pageSize=250&sort=id%3Aasc",
		},
		{
			name:    "key in another letter case",
			filter:  map[string]any{"subdomain_name": "www.example.com", "key": "COST"},
			want:    []string{"11 0 cost-center 4711"},
			request: "/tags/www.example.com/information?page=1&pageSize=250&sort=id%3Aasc",
		},
		{
			name:    "whole domain",
			filter:  map[string]any{"subdomain_name": "ALL-7"},
			want:    []string{"21 0 Owner-Backup team-b", "22 0 phone owner hotline"},
			request: "/tags/ALL-7/information?page=1&pageSize=250&sort=id%3Aasc",
		},
		{
			name:    "no tag is assigned",
			filter:  map[string]any{"subdomain_name": "shop.example.com"},
			want:    []string{},
			request: "/tags/shop.example.com/information?page=1&pageSize=250&sort=id%3Aasc",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newTagInformationAPI(t)
			listed, d, err := readTagInformation(t, api, tc.filter)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(listed, tc.want) {
				t.Errorf("information %q", listed)
			}
			if !reflect.DeepEqual(api.requests, []string{tc.request}) {
				t.Errorf("requests %q", api.requests)
			}
			if d.Id() == "" {
				t.Error("no id was set")
			}
		})
	}
}

// TestTagInformationOfSubdomainDates reports the dates of the API and leaves the date of
// an information without one empty.
func TestTagInformationOfSubdomainDates(t *testing.T) {
	for name, want := range map[string][]string{
		"www.example.com": {"2026-10-01T10:00:00+02:00", "2026-10-02T10:00:00+02:00"},
		"api.example.com": {"", ""},
	} {
		_, d, err := readTagInformation(t, newTagInformationAPI(t), map[string]any{"subdomain_name": name})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{d.Get("information.0.created").(string), d.Get("information.0.modified").(string)}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("dates of %s: %q", name, got)
		}
	}
}

// TestTagInformationOfSubdomainAllPages reads more information than one page holds
func TestTagInformationOfSubdomainAllPages(t *testing.T) {
	api := newTagInformationAPI(t)
	for i := 0; i < listPageSize; i++ {
		api.tags[0].information = append(api.tags[0].information, informationRow(1000+i, "key", strconv.Itoa(i)))
	}

	listed, _, err := readTagInformation(t, api, map[string]any{"subdomain_name": "ALL-7"})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != listPageSize+2 || listed[0] != "21 0 Owner-Backup team-b" || listed[len(listed)-1] != fmt.Sprintf("%d 0 key %d", 1000+listPageSize-1, listPageSize-1) {
		t.Errorf("%d information, first %q, last %q", len(listed), listed[0], listed[len(listed)-1])
	}
	want := []string{"/tags/ALL-7/information?page=1&pageSize=250&sort=id%3Aasc", "/tags/ALL-7/information?page=2&pageSize=250&sort=id%3Aasc",
		// A list of more than one page is walked a second time with smaller pages.
		"/tags/ALL-7/information?page=1&pageSize=199&sort=id%3Aasc", "/tags/ALL-7/information?page=2&pageSize=199&sort=id%3Aasc"}
	if !reflect.DeepEqual(api.requests, want) {
		t.Errorf("requests %q", api.requests)
	}
}

// TestTagInformationOfSubdomainOverlappingPages lists an information once that the API
// returns on two pages.
func TestTagInformationOfSubdomainOverlappingPages(t *testing.T) {
	api := newTagInformationAPI(t)
	api.overlap = 10
	for i := 0; i < listPageSize+50; i++ {
		api.tags[0].information = append(api.tags[0].information, informationRow(1000+i, "key", strconv.Itoa(i)))
	}

	listed, _, err := readTagInformation(t, api, map[string]any{"subdomain_name": "ALL-7"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range listed {
		if seen[row] {
			t.Fatalf("%q is listed twice", row)
		}
		seen[row] = true
	}
	if len(listed) != listPageSize+52 {
		t.Errorf("%d information", len(listed))
	}
	if len(api.requests) != 4 {
		t.Errorf("requests %q, want two pages in each of two walks", api.requests)
	}
}

// TestTagInformationKeyMatch selects with the key the same way in every lookup: by a plain
// text match in the key and in the value, without regard to the letter case. The search of
// the API also takes wildcards, ignores accents and skips the search "0". A key with a
// backslash is not sent as search, the API would read it as an escape.
func TestTagInformationKeyMatch(t *testing.T) {
	for _, tc := range []struct {
		key    string
		want   []int
		search string
	}{
		{key: "owner_mail", want: []int{41}, search: "&search=owner_mail"},
		{key: "%", want: []int{43}, search: "&search=%25"},
		{key: "cafe", want: []int{}, search: "&search=cafe"},
		{key: "HOTLINE", want: []int{44}, search: "&search=HOTLINE"},
		{key: "OWNERX", want: []int{42}, search: "&search=OWNERX"},
		{key: `c:\temp`, want: []int{45}},
		{key: "0", want: []int{43, 46}, search: "&search=0"},
	} {
		for lookup, filter := range map[string]map[string]any{
			"tag":       {"tag_id": 4, "key": tc.key},
			"subdomain": {"subdomain_name": "match.example.com", "key": tc.key},
		} {
			t.Run(tc.key+" by "+lookup, func(t *testing.T) {
				api := newTagInformationAPI(t)
				_, d, err := readTagInformation(t, api, filter)
				if err != nil {
					t.Fatal(err)
				}
				got := []int{}
				for _, v := range d.Get("information").([]any) {
					got = append(got, v.(map[string]any)["id"].(int))
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("information %v, want %v", got, tc.want)
				}
				want := "/tags/match.example.com/information?page=1&pageSize=250&sort=id%3Aasc"
				if lookup == "tag" {
					want = "/tags/4/information?page=1&pageSize=250" + tc.search + "&sort=id%3Aasc"
				}
				if !reflect.DeepEqual(api.requests, []string{want}) {
					t.Errorf("requests %q", api.requests)
				}
			})
		}
	}
}

// TestTagInformationCancelled ends every lookup with the context of the read
func TestTagInformationCancelled(t *testing.T) {
	for name, filter := range map[string]map[string]any{
		"subdomain": {"subdomain_name": "www.example.com"},
		"one tag":   {"tag_id": 2},
		"all tags":  {"key": "owner"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			api := newTagInformationAPI(t)
			if _, _, err := readTagInformationContext(ctx, t, api, filter); err == nil {
				t.Error("no error")
			}
			if len(api.requests) != 0 {
				t.Errorf("requests %q", api.requests)
			}
		})
	}

	t.Run("after the tag list", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		api := newTagInformationAPI(t)
		api.onRequest = func(path string) {
			if path == "/tags" {
				cancel()
			}
		}
		_, _, err := readTagInformationContext(ctx, t, api, map[string]any{})
		if err == nil {
			t.Error("no error")
		}
		for _, request := range api.requests[min(1, len(api.requests)):] {
			t.Errorf("request after the cancellation: %q", request)
		}
	})
}

// TestTagInformationOfTags covers the lookups by tag. With a key and no tag every tag is
// read: the key is the search of the information, not of the tag list.
func TestTagInformationOfTags(t *testing.T) {
	t.Run("one tag", func(t *testing.T) {
		api := newTagInformationAPI(t)
		listed, _, err := readTagInformation(t, api, map[string]any{"tag_id": 2, "key": "owner"})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(listed, []string{"22 2 phone owner hotline", "21 2 Owner-Backup team-b"}) {
			t.Errorf("information %q", listed)
		}
		if !reflect.DeepEqual(api.requests, []string{"/tags/2/information?page=1&pageSize=250&search=owner&sort=id%3Aasc"}) {
			t.Errorf("requests %q", api.requests)
		}
	})

	t.Run("one tag without a key", func(t *testing.T) {
		api := newTagInformationAPI(t)
		listed, _, err := readTagInformation(t, api, map[string]any{"tag_id": 1})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(listed, []string{"12 1 owner team-a", "11 1 cost-center 4711"}) {
			t.Errorf("information %q", listed)
		}
		if !reflect.DeepEqual(api.requests, []string{"/tags/1/information?page=1&pageSize=250&sort=id%3Aasc"}) {
			t.Errorf("requests %q", api.requests)
		}
	})

	t.Run("key over all tags", func(t *testing.T) {
		api := newTagInformationAPI(t)
		listed, _, err := readTagInformation(t, api, map[string]any{"key": "owner"})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"22 2 phone owner hotline", "21 2 Owner-Backup team-b", "12 1 owner team-a", "31 3 owner team-c", "41 4 owner_mail a", "42 4 ownerXmail b"}
		if !reflect.DeepEqual(listed, want) {
			t.Errorf("information %q", listed)
		}
		requests := []string{
			"/tags?page=1&pageSize=250&sort=id%3Aasc",
			"/tags/2/information?page=1&pageSize=250&search=owner&sort=id%3Aasc",
			"/tags/1/information?page=1&pageSize=250&search=owner&sort=id%3Aasc",
			"/tags/3/information?page=1&pageSize=250&search=owner&sort=id%3Aasc",
			"/tags/4/information?page=1&pageSize=250&search=owner&sort=id%3Aasc",
		}
		if !reflect.DeepEqual(api.requests, requests) {
			t.Errorf("requests %q", api.requests)
		}
	})
}

// TestTagInformationRefused reports a refusal of the API for every lookup
func TestTagInformationRefused(t *testing.T) {
	for _, filter := range []map[string]any{
		{"subdomain_name": "www.example.com"},
		{"tag_id": 2},
	} {
		api := newTagInformationAPI(t)
		api.fail = "access.denied"
		_, d, err := readTagInformation(t, api, filter)
		if err == nil || !strings.Contains(err.Error(), "Error fetching tag information") || !strings.Contains(err.Error(), "access.denied") {
			t.Fatalf("filter %v: error %v", filter, err)
		}
		if d.Id() != "" {
			t.Errorf("filter %v: id %q", filter, d.Id())
		}
	}
}

// TestTagInformationFilterValidation accepts one lookup at a time and refuses a subdomain
// name that would change the request path.
func TestTagInformationFilterValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		filter  map[string]any
		wantErr string
	}{
		{name: "no values", filter: map[string]any{}},
		{name: "tag and key", filter: map[string]any{"tag_id": 2, "key": "owner"}},
		{name: "subdomain and key", filter: map[string]any{"subdomain_name": "www.example.com", "key": "owner"}},
		{name: "whole domain", filter: map[string]any{"subdomain_name": "ALL-7"}},
		{name: "subdomain with a trailing dot", filter: map[string]any{"subdomain_name": "www.example.com."}},
		{name: "subdomain known after the apply", filter: map[string]any{"subdomain_name": unknownConfigValue}},
		{name: "tag and subdomain", filter: map[string]any{"tag_id": 2, "subdomain_name": "www.example.com"}, wantErr: "conflicts with"},
		{name: "number as subdomain", filter: map[string]any{"subdomain_name": "2"}, wantErr: "tag_id"},
		{name: "longer number as subdomain", filter: map[string]any{"subdomain_name": "123"}, wantErr: "tag_id"},
		{name: "empty subdomain", filter: map[string]any{"subdomain_name": ""}, wantErr: "subdomain_name"},
		{name: "subdomain with a path", filter: map[string]any{"subdomain_name": "www.example.com/information"}, wantErr: "subdomain_name"},
		{name: "subdomain with a query", filter: map[string]any{"subdomain_name": "www.example.com?page=2"}, wantErr: "subdomain_name"},
		{name: "subdomain with a space", filter: map[string]any{"subdomain_name": "www.example.com "}, wantErr: "subdomain_name"},
		{name: "subdomain with a fragment", filter: map[string]any{"subdomain_name": "www.example.com#a"}, wantErr: "subdomain_name"},
		{name: "subdomain with an escape", filter: map[string]any{"subdomain_name": "www%2Eexample.com"}, wantErr: "subdomain_name"},
		{name: "subdomain with a backslash", filter: map[string]any{"subdomain_name": "www\\example.com"}, wantErr: "subdomain_name"},
		{name: "subdomain with a line break", filter: map[string]any{"subdomain_name": "www.example.com\n"}, wantErr: "subdomain_name"},
		{name: "parent directory", filter: map[string]any{"subdomain_name": ".."}, wantErr: "subdomain_name"},
		{name: "one dot", filter: map[string]any{"subdomain_name": "."}, wantErr: "subdomain_name"},
		{name: "three dots", filter: map[string]any{"subdomain_name": "..."}, wantErr: "subdomain_name"},
		{name: "control character", filter: map[string]any{"subdomain_name": "www\x01.example.com"}, wantErr: "subdomain_name"},
		{name: "delete character", filter: map[string]any{"subdomain_name": "www\x7f.example.com"}, wantErr: "subdomain_name"},
		{name: "whole domain with further labels", filter: map[string]any{"subdomain_name": "ALL-7.www.example.com"}, wantErr: "without further labels"},
		{name: "whole domain with two dots", filter: map[string]any{"subdomain_name": "ALL-7.."}, wantErr: "subdomain_name"},
		{name: "whole domain in lower case", filter: map[string]any{"subdomain_name": "all-7"}, wantErr: "ALL-<domain ID>"},
		{name: "whole domain in mixed case", filter: map[string]any{"subdomain_name": "All-7."}, wantErr: "ALL-<domain ID>"},
		{name: "whole domain with one lower case letter", filter: map[string]any{"subdomain_name": "ALl-7"}, wantErr: "ALL-<domain ID>"},
		{name: "whole domain with a trailing dot", filter: map[string]any{"subdomain_name": "ALL-7."}},
		{name: "subdomain that starts like a whole domain", filter: map[string]any{"subdomain_name": "all-7.example.com"}},
		{name: "number with a trailing dot", filter: map[string]any{"subdomain_name": "2."}},
		{name: "name with a wildcard", filter: map[string]any{"subdomain_name": "*.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diags := dataSourceMyrasecTagInformation().Validate(terraform.NewResourceConfigRaw(map[string]any{"filter": []any{tc.filter}}))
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

// TestTagInformationSchema checks the schema of the data source
func TestTagInformationSchema(t *testing.T) {
	if err := dataSourceMyrasecTagInformation().InternalValidate(nil, false); err != nil {
		t.Fatal(err)
	}
}
