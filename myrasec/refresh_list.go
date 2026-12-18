package myrasec

import (
	"context"
	"strconv"
	"sync"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
)

// A refresh that reads every object by its ID sends one request per object at the 5 requests
// per second of the API client. The objects of a domain or of a subdomain also come as a
// list, listPageSize per request and with the attributes of the read by ID, so a refresh
// takes them from there, see listedRow. The plan of 1000 DNS records of one domain sends a
// handful of requests for them and no longer 1000.
//
// The list only saves the read by ID, it does not replace it:
//   - An object the list does not show is read by ID. Only that read decides that an object
//     is gone. A page is cut by position, so an object can be missed while other objects of
//     the list are created or deleted.
//   - A read requests one page at most. Not every read does: the first one of a list and
//     then every read that is the refreshListMisses-th one the pages do not answer. A
//     configuration with a few objects of a list that has thousands does not pay for the
//     whole list.
//   - A page is used for as long as the response cache of the client keeps an answer
//     (api_cache_ttl). Without that cache no list is used.
//   - A write of an object that is read this way and a write of a domain drop the lists of
//     the client, see forgetRefreshLists. The read after a create reads by ID.

// refreshListMisses is the number of reads the pages of a list do not answer until the next
// page is requested. Such a read costs the request for the object anyway. A page with every
// one of them would double the requests of a configuration whose few objects are at the end
// of a long list, a page with every fourth adds a quarter. For the refresh of all objects of
// a list it means three reads by ID per page, which is nothing next to the listPageSize
// reads a page saves.
const refreshListMisses = 4

// refreshListPage is one page of a list.
type refreshListPage struct {
	// loaded is the time the page arrived
	loaded time.Time
	// rows are the rows of the page by their ID, each one of the type of the list
	rows map[int]any
	// full tells that the page held as many rows as were asked for, so another page can
	// follow
	full bool
}

// refreshList holds the pages of one list. mu is held while a page is requested: the reads
// of the other objects of the list wait for that page and do not request it again.
type refreshList struct {
	mu    sync.Mutex
	pages []refreshListPage
	// misses counts the reads the pages did not answer since the last page was requested, see
	// refreshListMisses
	misses int
	// failed is the time the last request for a page failed. No page is requested until that
	// is as long ago as a page is used for: a user who may read the objects but not list
	// them would otherwise pay a refused request for every object.
	failed time.Time
}

// refreshLists are the lists of one client.
type refreshLists struct {
	// ttl is how long a page is used
	ttl time.Duration
	now func() time.Time

	mu    sync.Mutex
	lists map[string]*refreshList // by the key of the list, see listedRow
}

// refreshListsOfClients holds the lists of every client that uses them, see
// useRefreshLists. A provider process configures one client per provider configuration and
// ends with the run.
var refreshListsOfClients sync.Map // *myrasec.API to *refreshLists

// useRefreshLists lets the refresh of this client take objects from the list they are in. A
// page is used for ttl. Without a ttl every object is read by ID.
func useRefreshLists(client *myrasec.API, ttl time.Duration) {
	if client == nil || ttl <= 0 {
		return
	}
	refreshListsOfClients.Store(client, &refreshLists{ttl: ttl, now: time.Now, lists: map[string]*refreshList{}})
}

// forgetRefreshLists drops the lists of the client. Every write of an object that a refresh
// takes from a list calls it. So does every write of a domain. The pages show the objects
// from before the write. All lists go, not only the one of the object: a write can reach
// into another list, the delete of the last DNS record of a subdomain takes the subdomain
// and what belongs to it. A page that is on its way at that moment is not kept, see
// listedRow.
func forgetRefreshLists(meta any) {
	lists := refreshListsOf(meta)
	if lists == nil {
		return
	}

	lists.mu.Lock()
	defer lists.mu.Unlock()

	lists.lists = map[string]*refreshList{}
}

// refreshListsOf returns the lists of the client, nil for a client that uses none.
func refreshListsOf(meta any) *refreshLists {
	client, _ := meta.(*myrasec.API)
	if client == nil {
		return nil
	}
	stored, ok := refreshListsOfClients.Load(client)
	if !ok {
		return nil
	}
	return stored.(*refreshLists)
}

// listedRow returns the object with the passed ID from the list that key names among the
// lists of the client. nil says nothing about the object: the list does not show it, could
// not be requested or is not used. The caller then reads the object by ID.
//
// An object of a page that is still used costs no request. Otherwise the read requests one
// page with fetch, the first one that is missing or too old, unless it is not its turn to,
// see refreshListMisses. ordered asks for the rows in the order of their ID, see
// listPageOrder. A list that is not ordered has to come in a fixed order of its own. The
// attributes of the object are shared with the list and must not be changed.
func listedRow[T any](ctx context.Context, meta any, key string, rowID int, ordered bool, id func(T) int, fetch func(ctx context.Context, params map[string]string) ([]T, error)) *T {
	lists := refreshListsOf(meta)
	if lists == nil {
		return nil
	}

	list := lists.of(key)
	list.mu.Lock()
	defer list.mu.Unlock()

	// A write dropped the lists while this read waited for the page of another read
	if !lists.holds(key, list) {
		return nil
	}

	now := lists.now()
	if row := listedIn[T](list, rowID, now, lists.ttl); row != nil {
		return row
	}
	if !list.failed.IsZero() && now.Sub(list.failed) < lists.ttl {
		return nil
	}
	page := list.next(now, lists.ttl)
	if page == 0 {
		return nil
	}
	// The first read of a list requests the first page, which is the whole list in most
	// cases
	if len(list.pages) > 0 {
		if list.misses++; list.misses < refreshListMisses {
			return nil
		}
	}
	list.misses = 0

	params := map[string]string{
		"page":     strconv.Itoa(page),
		"pageSize": strconv.Itoa(listPageSize),
	}
	if ordered {
		params["sort"] = listPageOrder
	}
	rows, err := fetch(ctx, params)
	now = lists.now()
	if err != nil {
		list.failed = now
		return nil
	}
	// The answer can be from before the write that dropped the lists
	if !lists.holds(key, list) {
		return nil
	}

	storeRefreshListPage(list, page, rows, id, now)
	return listedIn[T](list, rowID, now, lists.ttl)
}

// listedIn returns a copy of the row from a page of the list that is still used.
func listedIn[T any](list *refreshList, rowID int, now time.Time, ttl time.Duration) *T {
	found, ok := list.find(rowID, now, ttl)
	if !ok {
		return nil
	}
	row, ok := found.(T)
	if !ok {
		return nil
	}
	return &row
}

// storeRefreshListPage keeps the rows as the page of the list with the passed number, see
// store. A row without an ID is not kept.
func storeRefreshListPage[T any](list *refreshList, page int, rows []T, id func(T) int, loaded time.Time) {
	byID := make(map[int]any, len(rows))
	for _, row := range rows {
		if rowID := id(row); rowID > 0 {
			byID[rowID] = row
		}
	}
	list.store(page, byID, len(rows) >= listPageSize, loaded)
}

// of returns the list with the key and starts an empty one for a key without a list.
func (l *refreshLists) of(key string) *refreshList {
	l.mu.Lock()
	defer l.mu.Unlock()

	list, ok := l.lists[key]
	if !ok {
		list = &refreshList{}
		l.lists[key] = list
	}
	return list
}

// holds reports whether list is still the list with the key. It is not after
// forgetRefreshLists.
func (l *refreshLists) holds(key string, list *refreshList) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.lists[key] == list
}

// find returns the row from a page that is still used.
func (l *refreshList) find(rowID int, now time.Time, ttl time.Duration) (any, bool) {
	for _, page := range l.pages {
		if now.Sub(page.loaded) >= ttl {
			continue
		}
		if row, ok := page.rows[rowID]; ok {
			return row, true
		}
	}
	return nil, false
}

// next returns the number of the page to request: the first one that is too old or, behind
// the pages that are held, the next one. It returns 0 when every page is still used and the
// last one ends the list.
func (l *refreshList) next(now time.Time, ttl time.Duration) int {
	for i, page := range l.pages {
		if now.Sub(page.loaded) >= ttl {
			return i + 1
		}
		if !page.full {
			return 0
		}
	}
	return len(l.pages) + 1
}

// store keeps the rows as the page with the passed number, which is one of the pages that
// are held or the one behind them. full tells that the page held as many rows as were asked
// for. A page that is not full ends the list, the pages behind it are dropped.
func (l *refreshList) store(page int, rows map[int]any, full bool, loaded time.Time) {
	entry := refreshListPage{loaded: loaded, rows: rows, full: full}

	// An endpoint that ignores the page parameter returns the same rows for every page. Such
	// a page ends the list, otherwise every read would request one more.
	if page > 1 && entry.full && sameRefreshListRows(l.pages[page-2].rows, entry.rows) {
		entry.full = false
	}

	if page <= len(l.pages) {
		l.pages[page-1] = entry
	} else {
		l.pages = append(l.pages, entry)
	}
	if !entry.full {
		l.pages = l.pages[:page]
	}
}

// sameRefreshListRows reports whether both pages hold the rows with the same IDs.
func sameRefreshListRows(a, b map[int]any) bool {
	if len(a) != len(b) {
		return false
	}
	for id := range a {
		if _, ok := b[id]; !ok {
			return false
		}
	}
	return true
}
