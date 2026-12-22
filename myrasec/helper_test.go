package myrasec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// unknownVariableValue is the placeholder the SDK stores for values that are unknown until apply
const unknownVariableValue = "74D93920-ED26-11E3-AC10-0800200C9A66"

func pageOfInts(first, count int) []int {
	rows := make([]int, count)
	for i := range rows {
		rows[i] = first + i
	}
	return rows
}

// pageOfList returns the rows of the page the parameters ask for
func pageOfList(rows []int, params map[string]string) []int {
	page, _ := strconv.Atoi(params["page"])
	size, _ := strconv.Atoi(params["pageSize"])
	from := min((page-1)*size, len(rows))

	return rows[from:min(from+size, len(rows))]
}

// TestListPagesPicksUpRowsTheFirstWalkMissed pins the second walk of a list of more than one
// page: a row the first walk missed is added, no row is listed twice. An ordered list is put
// in the order of the ids, a list in the order of its endpoint gets such a row at its end.
func TestListPagesPicksUpRowsTheFirstWalkMissed(t *testing.T) {
	id := func(row int) int { return row }
	all := pageOfInts(1, listPageSize+50)
	without := func(row int) []int { return slices.DeleteFunc(slices.Clone(all), func(r int) bool { return r == row }) }
	moved := append(without(listPageSize+1), listPageSize+1)
	reversed := slices.Clone(all)
	slices.Reverse(reversed)

	// serve answers the first walk with one list and the second one with another.
	serve := func(requests *int, first, second func(page int) []int) func(map[string]string) ([]int, error) {
		return func(params map[string]string) ([]int, error) {
			*requests++
			page, _ := strconv.Atoi(params["page"])
			if params["pageSize"] == strconv.Itoa(secondWalkPageSize) {
				return pageOfList(second(page), params), nil
			}
			return pageOfList(first(page), params), nil
		}
	}
	always := func(rows []int) func(int) []int { return func(int) []int { return rows } }
	// A row of the first page is deleted before the second page is read: row 251 moves up.
	shifted := func(page int) []int {
		if page == 1 {
			return all
		}
		return without(3)
	}
	// An endpoint without an order: the second page repeats rows of the first one.
	shuffled := func(page int) []int {
		if page == 1 {
			return all
		}
		return reversed
	}

	for _, tc := range []struct {
		name          string
		list          func(map[string]string, func(int) int, func(map[string]string) ([]int, error)) ([]int, error)
		params        map[string]string
		first, second func(page int) []int
		want          []int
		requests      int
	}{
		{name: "a row is deleted during the walk", list: listPages[int], first: shifted, second: always(without(3)), want: all, requests: 4},
		{name: "the endpoint has no order", list: listPages[int], first: shuffled, second: always(all), want: all, requests: 4},
		{name: "the last page is empty by then", list: listPages[int], first: func(page int) []int {
			if page == 1 {
				return all[:listPageSize+1]
			}
			return without(3)[:listPageSize]
		}, second: always(without(3)[:listPageSize]), want: all[:listPageSize+1], requests: 4},
		{name: "the order of the endpoint", list: listPagesInEndpointOrder[int], first: always(without(listPageSize + 1)), second: always(all), want: moved, requests: 4},
		{name: "an order of the caller", list: listPages[int], params: map[string]string{"sort": "name:asc"}, first: always(without(listPageSize + 1)), second: always(all), want: moved, requests: 4},
		{name: "nothing was missed", list: listPages[int], first: always(reversed), second: always(all), want: all, requests: 4},
		{name: "nothing was missed in the order of the endpoint", list: listPagesInEndpointOrder[int], first: always(reversed), second: always(all), want: reversed, requests: 4},
		{name: "a row without an id in the second walk only", list: listPages[int], first: always(all), second: always(append([]int{0, 0}, all...)), want: all, requests: 4},
		{name: "a list of one page", list: listPages[int], first: always(all[:7]), second: always(all), want: all[:7], requests: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			got, err := tc.list(tc.params, id, serve(&requests, tc.first, tc.second))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%d rows, want %d, first difference in %v and %v", len(got), len(tc.want), got, tc.want)
			}
			if requests != tc.requests {
				t.Errorf("requests = %d, want %d", requests, tc.requests)
			}
		})
	}

	t.Run("rows without an id are not added again", func(t *testing.T) {
		got, err := listPages(nil, func(int) int { return 0 }, func(params map[string]string) ([]int, error) {
			return pageOfList(all, params), nil
		})
		if err != nil || !slices.Equal(got, all) {
			t.Errorf("%d rows, error = %v, want %d", len(got), err, len(all))
		}
	})

	t.Run("an error of the second walk is reported", func(t *testing.T) {
		failure := errors.New("listing failed")
		_, err := listPages(nil, id, func(params map[string]string) ([]int, error) {
			if params["pageSize"] == strconv.Itoa(secondWalkPageSize) {
				return nil, failure
			}
			return pageOfList(all, params), nil
		})
		if !errors.Is(err, failure) {
			t.Errorf("error = %v, want %v", err, failure)
		}
	})
}

// TestListPagesStopsWhenPageIsIgnored covers an endpoint that returns the same full page for
// every page number: the walk must end instead of looping forever.
func TestListPagesStopsWhenPageIsIgnored(t *testing.T) {
	calls := 0
	got, err := listPages(nil, func(row int) int { return row }, func(params map[string]string) ([]int, error) {
		calls++
		if params["pageSize"] != strconv.Itoa(listPageSize) || params["page"] != strconv.Itoa(calls) {
			t.Errorf("call %d: unexpected params %v", calls, params)
		}
		return pageOfInts(1, listPageSize), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("fetch was called %d times, want 2", calls)
	}
	if len(got) != listPageSize {
		t.Errorf("got %d rows, want %d", len(got), listPageSize)
	}
}

// TestListPagesStopsWhenPageIsIgnoredWithoutIDs covers the same endpoint for rows without
// an id: the walk must still end.
func TestListPagesStopsWhenPageIsIgnoredWithoutIDs(t *testing.T) {
	calls := 0
	got, err := listPages(nil, func(int) int { return 0 }, func(map[string]string) ([]int, error) {
		calls++
		return pageOfInts(1, listPageSize), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("fetch was called %d times, want 2", calls)
	}
	if len(got) != listPageSize {
		t.Errorf("got %d rows, want %d", len(got), listPageSize)
	}
}

// apiErrorCase is an API answer a test server gives: the status, the violation message (empty
// for an empty body) and whether a read drops the resource from the state on it.
type apiErrorCase struct {
	name    string
	status  int
	message string
	removed bool
}

// readErrorCases are the API answers every read has to handle: a vanished object drops the
// resource from the state, every other error keeps the state and fails the run.
var readErrorCases = []apiErrorCase{
	{name: "deleted", status: http.StatusForbidden, message: "The entity does not exist.", removed: true},
	{name: "HTTP not found", status: http.StatusNotFound, message: "not found", removed: true},
	{name: "forbidden with a message", status: http.StatusForbidden, message: "read denied"},
	{name: "forbidden without body", status: http.StatusForbidden},
	{name: "server error", status: http.StatusInternalServerError, message: "server error"},
}

// updateErrorCases are API answers to a write that the resource has to report.
var updateErrorCases = []apiErrorCase{
	{name: "forbidden", status: http.StatusForbidden, message: "update denied"},
	{name: "server error", status: http.StatusInternalServerError, message: "server error"},
}

// apiErrorHandler answers the request on method and path with status and, unless message is
// empty, the violation JSON of the API. The API denies access with an empty body, an empty
// message models that. Any other request fails the test.
func apiErrorHandler(t *testing.T, method, path string, status int, message string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method || r.URL.Path != path {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if message == "" {
			w.WriteHeader(status)
			return
		}
		accessError(w, status, message)
	})
}

// wantErrorDetail is the text the diagnostics or the error must carry for an API answer: the
// violation message or the status text when the body was empty.
func wantErrorDetail(status int, message string) string {
	if message == "" {
		return http.StatusText(status)
	}
	return message
}

// TestListPagesStopsWhenPageRepeatsInAnotherOrder covers an endpoint whose second page holds
// the rows of the first in another order: every row is known already, so the walk ends.
func TestListPagesStopsWhenPageRepeatsInAnotherOrder(t *testing.T) {
	calls := 0
	got, err := listPages(nil, func(row int) int { return row }, func(map[string]string) ([]int, error) {
		calls++
		rows := pageOfInts(1, listPageSize)
		if calls == 2 {
			slices.Reverse(rows)
		}
		return rows, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("fetch was called %d times, want 2", calls)
	}
	if len(got) != listPageSize {
		t.Errorf("got %d rows, want %d", len(got), listPageSize)
	}
}

// TestListPagesDropsRowsSeenBefore covers pages that overlap, as they do when a row is inserted
// between two requests: a row from an earlier page is not collected twice and the walk goes
// on because the page brought new rows.
func TestListPagesDropsRowsSeenBefore(t *testing.T) {
	pages := [][]int{pageOfInts(1, listPageSize), pageOfInts(listPageSize-49, listPageSize), nil}
	calls := 0
	got, err := listPages(nil, func(row int) int { return row }, func(map[string]string) ([]int, error) {
		calls++
		// The second walk finds nothing new.
		if calls > len(pages) {
			return nil, nil
		}
		return pages[calls-1], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := 2*listPageSize - 50
	if calls != 4 || len(got) != want || got[len(got)-1] != want {
		t.Errorf("calls=%d rows=%d last=%d, want 4 calls and %d rows", calls, len(got), got[len(got)-1], want)
	}
	seen := map[int]bool{}
	for _, row := range got {
		if seen[row] {
			t.Fatalf("row %d was collected twice", row)
		}
		seen[row] = true
	}
}

func TestListPagesCollectsAllPages(t *testing.T) {
	all := pageOfInts(1, listPageSize+10)
	calls := 0
	got, err := listPages(map[string]string{"search": "x"}, func(row int) int { return row }, func(params map[string]string) ([]int, error) {
		calls++
		if params["search"] != "x" {
			t.Errorf("call %d: search parameter was lost: %v", calls, params)
		}
		return pageOfList(all, params), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Two pages of each of the two walks.
	if calls != 4 || len(got) != listPageSize+10 || got[len(got)-1] != listPageSize+10 {
		t.Errorf("calls=%d rows=%d last=%d", calls, len(got), got[len(got)-1])
	}
}

// TestPageWalkOrder pins the order a page walk asks for. The list endpoints return their rows
// in no fixed order unless one is requested, so every page of a walk carries the same sort
// parameter. A caller keeps the order it set. A list that is read in the order of the
// endpoint itself is walked without the parameter. The map of the caller stays as it is, so
// it can be used for a walk of the other kind.
func TestPageWalkOrder(t *testing.T) {
	ordered := func(params map[string]string, fetch func(map[string]string) ([]int, error)) ([]int, error) {
		return listPages(params, func(row int) int { return row }, fetch)
	}
	inEndpointOrder := func(params map[string]string, fetch func(map[string]string) ([]int, error)) ([]int, error) {
		return listPagesInEndpointOrder(params, func(row int) int { return row }, fetch)
	}

	for _, tc := range []struct {
		name   string
		list   func(map[string]string, func(map[string]string) ([]int, error)) ([]int, error)
		params map[string]string
		// want is the sort parameter of every request, absent stands for a request without it
		want   string
		absent bool
	}{
		{name: "no parameters", list: ordered, params: nil, want: "id:asc"},
		{name: "other parameters", list: ordered, params: map[string]string{"search": "x"}, want: "id:asc"},
		{name: "an order of the caller", list: ordered, params: map[string]string{"sort": "name:desc"}, want: "name:desc"},
		{name: "the order of the endpoint", list: inEndpointOrder, params: nil, absent: true},
		{name: "the order of the endpoint with other parameters", list: inEndpointOrder, params: map[string]string{"search": "x"}, absent: true},
		{name: "the order of the endpoint with an order of the caller", list: inEndpointOrder, params: map[string]string{"sort": "name:desc"}, want: "name:desc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := maps.Clone(tc.params)
			defer func() {
				if !maps.Equal(tc.params, before) {
					t.Errorf("parameters of the caller = %v after the walk, want %v", tc.params, before)
				}
			}()
			// Two walks with the same map: the second one must ask like the first.
			for walk := 1; walk <= 2; walk++ {
				all := pageOfInts(1, 2*listPageSize+3)
				calls := 0
				rows, err := tc.list(tc.params, func(params map[string]string) ([]int, error) {
					calls++
					order, set := params["sort"]
					if set == tc.absent || order != tc.want {
						t.Errorf("walk %d, page %d: sort = %q (set %v), want %q (absent %v)", walk, calls, order, set, tc.want, tc.absent)
					}
					return pageOfList(all, params), nil
				})
				if err != nil {
					t.Fatal(err)
				}
				// Three pages, read in two passes.
				if calls != 6 || len(rows) != len(all) {
					t.Errorf("walk %d: calls = %d, rows = %d, want 6 and %d", walk, calls, len(rows), len(all))
				}
			}
		})
	}
}

// TestFindInPagesWalksAgainBeforeARowIsMissing pins the second walk. The pages of a list are
// cut by position: a row of an earlier page that is deleted while the walk runs moves every
// later row up by one. The row at the start of the next page is then skipped. A row that a
// walk over more than one page did not find is looked for once more.
func TestFindInPagesWalksAgainBeforeARowIsMissing(t *testing.T) {
	id := func(row int) int { return row }
	// lists returns a fetch that counts the requests and serves the passed lists one after
	// the other, a new one with every first page.
	lists := func(requests *int, walks ...[]int) func(map[string]string) ([]int, error) {
		walk := -1
		return func(params map[string]string) ([]int, error) {
			*requests++
			page, err := strconv.Atoi(params["page"])
			if err != nil {
				return nil, err
			}
			if page == 1 {
				walk++
			}
			rows := walks[min(walk, len(walks)-1)]
			size, err := strconv.Atoi(params["pageSize"])
			if err != nil {
				return nil, err
			}
			from := min((page-1)*size, len(rows))

			return rows[from:min(from+size, len(rows))], nil
		}
	}

	// The list of the first walk as its two page requests see it: row 3 is deleted between
	// them, so the second page starts one row late and row 251 is on neither page.
	full := pageOfInts(1, listPageSize+50)
	shifted := append(pageOfInts(1, listPageSize), pageOfInts(listPageSize+2, 49)...)
	after := slices.DeleteFunc(slices.Clone(full), func(row int) bool { return row == 3 })

	t.Run("a row skipped by a deletion is found by the second walk", func(t *testing.T) {
		requests := 0
		found, err := findInPages(nil, id, lists(&requests, shifted, after), func(row int) bool { return row == listPageSize+1 })
		if err != nil {
			t.Fatal(err)
		}
		// Two pages of each walk.
		if found == nil || *found != listPageSize+1 || requests != 4 {
			t.Errorf("found = %v, requests = %d, want row %d with the fourth request", found, requests, listPageSize+1)
		}
	})

	t.Run("a row that is gone is missing after two walks", func(t *testing.T) {
		requests := 0
		found, err := findInPages(nil, id, lists(&requests, full), func(row int) bool { return row == 9999 })
		if err != nil {
			t.Fatal(err)
		}
		if found != nil || requests != 4 {
			t.Errorf("found = %v, requests = %d, want no row after two walks of two pages", found, requests)
		}
	})

	t.Run("a list of one page is read once", func(t *testing.T) {
		requests := 0
		found, err := findInPages(nil, id, lists(&requests, pageOfInts(1, 7)), func(row int) bool { return row == 9999 })
		if err != nil {
			t.Fatal(err)
		}
		if found != nil || requests != 1 {
			t.Errorf("found = %v, requests = %d, want no row after one request", found, requests)
		}
	})

	t.Run("a row that is found ends the search", func(t *testing.T) {
		requests := 0
		found, err := findInPages(nil, id, lists(&requests, full), func(row int) bool { return row == listPageSize+1 })
		if err != nil {
			t.Fatal(err)
		}
		if found == nil || requests != 2 {
			t.Errorf("found = %v, requests = %d, want the row after one walk", found, requests)
		}
	})

	t.Run("an error of the second walk is reported", func(t *testing.T) {
		failure := errors.New("listing failed")
		requests := 0
		list := lists(new(int), full)
		_, err := findInPages(nil, id, func(params map[string]string) ([]int, error) {
			requests++
			if requests > 2 {
				return nil, failure
			}
			return list(params)
		}, func(row int) bool { return row == 9999 })
		if !errors.Is(err, failure) {
			t.Errorf("error = %v, want %v", err, failure)
		}
	})
}

// TestFindInPagesReachesTheAPIAgain runs the second walk through the client with the response
// cache the provider has by default. The cache tells answers apart by their URL: a second
// walk over the same URLs would read the pages of the first one again.
func TestFindInPagesReachesTheAPIAgain(t *testing.T) {
	var rows []any
	for id := 1; id <= listPageSize+50; id++ {
		rows = append(rows, map[string]any{"id": id, "path": "/", "type": "prefix"})
	}

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		query := r.URL.Query()
		page, _ := strconv.Atoi(query.Get("page"))
		size, _ := strconv.Atoi(query.Get("pageSize"))
		from := min((page-1)*size, len(rows))
		accessResponse(w, rows[from:min(from+size, len(rows))])
		// A row of the first page is deleted elsewhere before the second page is read.
		if requests == 1 {
			rows = slices.Delete(slices.Clone(rows), 2, 3)
		}
	}))
	defer server.Close()
	client, err := (Config{APIToken: "token", Language: "en", APIBaseURL: server.URL + "/%s", APICacheTTL: 30}).Client()
	if err != nil {
		t.Fatal(err)
	}

	setting, diags := findCacheSetting(listPageSize+1, client, "www.example.com", 1)
	if len(diags) != 0 || setting == nil || setting.ID != listPageSize+1 {
		t.Errorf("setting = %v, diagnostics = %v after %d requests, want setting %d", setting, diags, requests, listPageSize+1)
	}
}

func TestListPagesPropagatesError(t *testing.T) {
	want := errors.New("listing failed")
	calls := 0
	_, err := listPages(nil, func(row int) int { return row }, func(params map[string]string) ([]int, error) {
		calls++
		if calls == 1 {
			return pageOfInts(1, listPageSize), nil
		}
		return nil, want
	})
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestFindInPages(t *testing.T) {
	t.Run("stops at the match", func(t *testing.T) {
		calls := 0
		found, err := findInPages(nil, func(row int) int { return row }, func(params map[string]string) ([]int, error) {
			calls++
			return pageOfInts(1, listPageSize), nil
		}, func(row int) bool { return row == 5 })
		if err != nil {
			t.Fatal(err)
		}
		if found == nil || *found != 5 || calls != 1 {
			t.Errorf("found=%v calls=%d", found, calls)
		}
	})

	t.Run("nil without match", func(t *testing.T) {
		found, err := findInPages(nil, func(row int) int { return row }, func(params map[string]string) ([]int, error) {
			return pageOfInts(1, 3), nil
		}, func(row int) bool { return row == 5 })
		if err != nil {
			t.Fatal(err)
		}
		if found != nil {
			t.Errorf("found %v, want nil", *found)
		}
	})

	t.Run("rows without id are not deduplicated", func(t *testing.T) {
		calls := 0
		_, err := findInPages(nil, func(row int) int { return 0 }, func(params map[string]string) ([]int, error) {
			calls++
			if calls == 1 {
				return pageOfInts(0, listPageSize), nil
			}
			return nil, nil
		}, func(row int) bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		// Two pages of the first walk. The second walk, which a list of more than one page
		// gets before a row counts as missing, ends with its empty first page.
		if calls != 3 {
			t.Errorf("fetch was called %d times, want 3", calls)
		}
	})
}

func TestSuppressEquivalentDateTime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		oldValue string
		newValue string
		want     bool
	}{
		{name: "same instant other offset", oldValue: "2026-12-31T23:00:00Z", newValue: "2027-01-01T00:00:00+01:00", want: true},
		{name: "same value", oldValue: "2026-12-31T23:00:00Z", newValue: "2026-12-31T23:00:00Z", want: true},
		{name: "fractional seconds", oldValue: "2026-12-31T23:00:00Z", newValue: "2026-12-31T23:00:00.000Z", want: true},
		{name: "configured fraction of a second", oldValue: "2027-01-01T12:00:00+01:00", newValue: "2027-01-01T12:00:00.5+0100", want: true},
		{name: "next second", oldValue: "2027-01-01T12:00:00+01:00", newValue: "2027-01-01T12:00:01.5+0100"},
		{name: "configured offset without colon", oldValue: "2027-01-01T12:00:00+01:00", newValue: "2027-01-01T12:00:00+0100", want: true},
		{name: "stored offset without colon", oldValue: "2027-01-01T12:00:00+0100", newValue: "2027-01-01T11:00:00Z", want: true},
		{name: "other instant without colon", oldValue: "2027-01-01T12:00:00+01:00", newValue: "2027-01-01T12:00:00+0200"},
		{name: "other instant", oldValue: "2026-12-31T23:00:00Z", newValue: "2026-12-31T23:00:01Z"},
		{name: "unset old", oldValue: "", newValue: "2026-12-31T23:00:00Z"},
		{name: "unset new", oldValue: "2026-12-31T23:00:00Z", newValue: ""},
		{name: "both unset", oldValue: "", newValue: ""},
		{name: "invalid", oldValue: "yesterday", newValue: "2026-12-31T23:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := suppressEquivalentDateTime("expire_date", tc.oldValue, tc.newValue, nil); got != tc.want {
				t.Errorf("suppress(%q, %q) = %v, want %v", tc.oldValue, tc.newValue, got, tc.want)
			}
		})
	}
}

// TestParseDateTime covers the two accepted date forms: RFC3339 and the form the API returns,
// whose offset has no colon. Both must name the same instant, everything else is rejected by
// the parser and by the plan time validation.
func TestParseDateTime(t *testing.T) {
	want := time.Date(2027, time.January, 1, 11, 0, 0, 0, time.UTC)
	for _, value := range []string{
		"2027-01-01T12:00:00+01:00",
		"2027-01-01T12:00:00+0100",
		"2027-01-01T11:00:00Z",
		"2027-01-01T11:00:00.000Z",
		"2027-01-01T06:00:00-0500",
	} {
		t.Run(value, func(t *testing.T) {
			date, err := parseDateTime(value)
			if err != nil || date == nil {
				t.Fatalf("parseDateTime(%q) = %v, %v", value, date, err)
			}
			if !date.Equal(want) {
				t.Errorf("parseDateTime(%q) = %s, want %s", value, date.Format(time.RFC3339), want.Format(time.RFC3339))
			}
			if _, errs := validateDateTime(value, "expire_date"); len(errs) > 0 {
				t.Errorf("validation rejected %q: %v", value, errs)
			}
		})
	}

	t.Run("unset", func(t *testing.T) {
		date, err := parseDateTime("")
		if err != nil || date != nil {
			t.Fatalf("parseDateTime(\"\") = %v, %v, want nil, nil", date, err)
		}
		if _, errs := validateDateTime("", "expire_date"); len(errs) > 0 {
			t.Errorf("validation rejected an unset date: %v", errs)
		}
	})

	for _, value := range []string{"yesterday", "2027-01-01", "2027-01-01T12:00:00", "2027-01-01 12:00:00+01:00", "2027-01-01T12:00:00+01"} {
		t.Run("invalid "+value, func(t *testing.T) {
			if date, err := parseDateTime(value); err == nil || !strings.Contains(err.Error(), strconv.Quote(value)) {
				t.Errorf("parseDateTime(%q) = %v, %v, want an error naming the value", value, date, err)
			}
			if _, errs := validateDateTime(value, "expire_date"); len(errs) != 1 || !strings.Contains(errs[0].Error(), "expire_date") {
				t.Errorf("validation of %q = %v, want one error naming the attribute", value, errs)
			}
		})
	}

	if _, errs := validateDateTime(1, "expire_date"); len(errs) != 1 {
		t.Errorf("validation of a non string value = %v, want one error", errs)
	}
}

func TestFormatDateTime(t *testing.T) {
	if got := formatDateTime(nil); got != "" {
		t.Errorf("nil date formatted as %q", got)
	}
	date, err := types.ParseDate("2027-01-01T00:00:00+01:00")
	if err != nil {
		t.Fatal(err)
	}
	if got := formatDateTime(date); got != "2027-01-01T00:00:00+01:00" {
		t.Errorf("formatted as %q", got)
	}
}

func TestFinishImport(t *testing.T) {
	r := &schema.Resource{Schema: map[string]*schema.Schema{"name": {Type: schema.TypeString, Optional: true}}}

	t.Run("read error", func(t *testing.T) {
		d := r.TestResourceData()
		d.SetId("1")
		read := func(context.Context, *schema.ResourceData, any) diag.Diagnostics {
			return diag.Diagnostics{
				{Severity: diag.Warning, Summary: "ignored warning"},
				{Severity: diag.Error, Summary: "Error loading object", Detail: "read denied"},
			}
		}
		result, err := finishImport(context.Background(), d, nil, read)
		if err == nil || !strings.Contains(err.Error(), "read denied") || !strings.Contains(err.Error(), "Error loading object") {
			t.Fatalf("read error was lost: %v", err)
		}
		if result != nil {
			t.Errorf("result %v returned with the error", result)
		}
	})

	t.Run("object missing", func(t *testing.T) {
		d := r.TestResourceData()
		d.SetId("1")
		read := func(_ context.Context, d *schema.ResourceData, _ any) diag.Diagnostics {
			d.SetId("")
			return nil
		}
		if _, err := finishImport(context.Background(), d, nil, read); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("empty ID after the read was accepted: %v", err)
		}
	})

	t.Run("success keeps warnings out of the error", func(t *testing.T) {
		d := r.TestResourceData()
		d.SetId("1")
		read := func(_ context.Context, d *schema.ResourceData, _ any) diag.Diagnostics {
			if err := d.Set("name", "imported"); err != nil {
				t.Fatal(err)
			}
			return diag.Diagnostics{{Severity: diag.Warning, Summary: "verification pending"}}
		}
		result, err := finishImport(context.Background(), d, nil, read)
		if err != nil {
			t.Fatal(err)
		}
		if len(result) != 1 || result[0].Id() != "1" || result[0].Get("name") != "imported" {
			t.Errorf("unexpected result %v", result)
		}
	})
}

func TestIsStaleVersionError(t *testing.T) {
	violation := func(status int, message string) error {
		return &myrasec.APIError{StatusCode: status, Violations: []*myrasec.Violation{nil, {Message: message}}}
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "other error", err: errors.New("The record has been edited in the meantime."), want: false},
		{name: "english", err: violation(http.StatusBadRequest, "The record has been edited in the meantime."), want: true},
		{name: "german", err: violation(http.StatusBadRequest, "Der Datensatz wurde zwischenzeitlich bearbeitet."), want: true},
		{name: "untranslated", err: violation(http.StatusBadRequest, "api.error.already-modified"), want: true},
		{name: "padded", err: violation(http.StatusBadRequest, " The record has been edited in the meantime.\n"), want: true},
		{name: "key without prefix", err: violation(http.StatusBadRequest, "already-modified"), want: false},
		{name: "wrapped", err: fmt.Errorf("updating: %w", violation(http.StatusBadRequest, "The record has been edited in the meantime.")), want: true},
		{name: "other violation", err: violation(http.StatusBadRequest, "The name is reserved."), want: false},
		{name: "other status", err: violation(http.StatusForbidden, "The record has been edited in the meantime."), want: false},
		{name: "no violation", err: &myrasec.APIError{StatusCode: http.StatusBadRequest}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isStaleVersionError(tt.err); got != tt.want {
				t.Errorf("isStaleVersionError() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestConfiguredString covers the values a configuration can hold for a string attribute.
// Only a known string is a value. Terraform passes an unknown value while it plans a
// reference to a resource that does not exist yet. Reading the text of such a value panics.
func TestConfiguredString(t *testing.T) {
	objectType := cty.Object(map[string]cty.Type{"comment": cty.String})
	object := func(value cty.Value) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"comment": value})
	}

	cases := []struct {
		name   string
		config cty.Value
		want   string
		set    bool
	}{
		{name: "text", config: object(cty.StringVal("a comment")), want: "a comment", set: true},
		{name: "empty string", config: object(cty.StringVal("")), want: "", set: true},
		{name: "null", config: object(cty.NullVal(cty.String))},
		{name: "not known yet", config: object(cty.UnknownVal(cty.String))},
		{name: "another type", config: object(cty.True)},
		{name: "another type, not known yet", config: object(cty.UnknownVal(cty.Bool))},
		{name: "attribute missing", config: cty.ObjectVal(map[string]cty.Value{"name": cty.StringVal("a comment")})},
		{name: "configuration null", config: cty.NullVal(objectType)},
		{name: "configuration not known yet", config: cty.UnknownVal(objectType)},
		{name: "no configuration", config: cty.NilVal},
		{name: "not an object", config: cty.StringVal("a comment")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, set := configuredString(tc.config, "comment")
			if got != tc.want || set != tc.set {
				t.Errorf("configuredString() = %q, %t, want %q, %t", got, set, tc.want, tc.set)
			}
		})
	}
}

// TestCreateOutcomeUnknown pins which failed creates can have been carried out by the API.
func TestCreateOutcomeUnknown(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "the API refuses the request", err: &myrasec.APIError{StatusCode: http.StatusBadRequest}},
		{name: "the API denies the access", err: &myrasec.APIError{StatusCode: http.StatusForbidden}},
		{name: "the API limits the rate", err: &myrasec.APIError{StatusCode: http.StatusTooManyRequests}},
		{name: "the API answers with a server error", err: &myrasec.APIError{StatusCode: http.StatusInternalServerError}, want: true},
		{name: "a gateway answers", err: fmt.Errorf("create: %w", &myrasec.APIError{StatusCode: http.StatusBadGateway}), want: true},
		{name: "the request gets no answer", err: &url.Error{Op: "Post", URL: "https://api.example.com/", Err: io.ErrUnexpectedEOF}, want: true},
		{name: "the answer cannot be read", err: errors.New("unexpected result type"), want: true},
		{name: "the client refuses an insecure endpoint", err: fmt.Errorf("%w: http://192.0.2.1/", myrasec.ErrInsecureEndpoint)},
		{
			name: "the request waited for other writes and was not sent",
			err:  &url.Error{Op: "Post", URL: "https://api.example.com/", Err: fmt.Errorf("%w, it waited for other writes: %w", errRequestNotSent, context.DeadlineExceeded)},
		},
		{
			name: "the request of an ended operation was not sent",
			err:  &url.Error{Op: "Post", URL: "https://api.example.com/", Err: fmt.Errorf("%w, its operation had ended: %w", errRequestNotSent, context.Canceled)},
		},
		// A request that was sent ends with its time limit or its context as well. The API
		// can have carried it out.
		{name: "a sent request runs out of time", err: &url.Error{Op: "Post", URL: "https://api.example.com/", Err: context.DeadlineExceeded}, want: true},
		{name: "a sent request is cancelled", err: &url.Error{Op: "Post", URL: "https://api.example.com/", Err: context.Canceled}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := createOutcomeUnknown(tc.err); got != tc.want {
				t.Errorf("createOutcomeUnknown(%v) = %t, want %t", tc.err, got, tc.want)
			}
		})
	}
}
