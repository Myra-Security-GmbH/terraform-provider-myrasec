package myrasec

import (
	"context"
	"strconv"
	"sync"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
)

// A refresh read every DNS record by its ID: one request per record at the 5 requests per
// second of the API client. The records of a domain also come as a list, listPageSize per
// request and with the attributes of the read by ID, so a refresh takes them from there. The
// plan of 1000 records of one domain sends a handful of requests for them and no longer 1000.
//
// The list only saves the read by ID, it does not replace it:
//   - A record the list does not show is read by ID. Only that read decides that a record
//     is gone. A page is cut by position, so a record can be missed while other
//     records of the domain are created or deleted.
//   - A read requests one page at most. Not every read does: the first one of a domain
//     and then every read that is the dnsRecordListMisses-th one the pages do not answer. A
//     configuration with a few records of a domain that has thousands does not pay for the
//     whole list.
//   - A page is used for as long as the response cache of the client keeps an answer
//     (api_cache_ttl). Without that cache no list is used.
//   - A write of a DNS record or of a domain drops the lists of the client. The read after a
//     create reads by ID.

// dnsRecordListMisses is the number of reads the pages of a domain do not answer until the
// next page is requested. Such a read costs the request for the record anyway. A page with
// every one of them would double the requests of a configuration whose few records are at
// the end of a long list, a page with every fourth adds a quarter. For the refresh of all
// records of a domain it means three reads by ID per page, which is nothing next to the
// listPageSize reads a page saves.
const dnsRecordListMisses = 4

// dnsRecordListPage is one page of the DNS record list of a domain.
type dnsRecordListPage struct {
	// loaded is the time the page arrived
	loaded  time.Time
	records map[int]myrasec.DNSRecord
	// full tells that the page held as many records as were asked for, so another page can
	// follow
	full bool
}

// dnsRecordList holds the pages of one domain. mu is held while a page is requested: the
// reads of the other records of the domain wait for that page and do not request it again.
type dnsRecordList struct {
	mu    sync.Mutex
	pages []dnsRecordListPage
	// misses counts the reads the pages did not answer since the last page was requested, see
	// dnsRecordListMisses
	misses int
	// failed is the time the last request for a page failed. No page is requested until that
	// is as long ago as a page is used for: a user who may read the records but not list
	// them would otherwise pay a refused request for every record.
	failed time.Time
}

// dnsRecordLists are the lists of one client.
type dnsRecordLists struct {
	// ttl is how long a page is used
	ttl time.Duration
	now func() time.Time

	mu    sync.Mutex
	lists map[int]*dnsRecordList // by the ID of the domain
}

// dnsRecordListsOfClients holds the lists of every client that uses them, see
// useDNSRecordLists. A provider process configures one client per provider configuration
// and ends with the run.
var dnsRecordListsOfClients sync.Map // *myrasec.API to *dnsRecordLists

// useDNSRecordLists lets the refresh of a DNS record of this client take the record from the
// list of its domain. A page is used for ttl. Without a ttl every record is read by ID.
func useDNSRecordLists(client *myrasec.API, ttl time.Duration) {
	if client == nil || ttl <= 0 {
		return
	}
	dnsRecordListsOfClients.Store(client, &dnsRecordLists{ttl: ttl, now: time.Now, lists: map[int]*dnsRecordList{}})
}

// forgetDNSRecordLists drops the DNS record lists of the client. Every write of a DNS record
// and of a domain calls it: the pages show the records from before the write. A page that
// is on its way at that moment is not kept, see listedDNSRecord.
func forgetDNSRecordLists(meta any) {
	lists := dnsRecordListsOf(meta)
	if lists == nil {
		return
	}

	lists.mu.Lock()
	defer lists.mu.Unlock()

	lists.lists = map[int]*dnsRecordList{}
}

// dnsRecordListsOf returns the lists of the client, nil for a client that uses none.
func dnsRecordListsOf(meta any) *dnsRecordLists {
	client, _ := meta.(*myrasec.API)
	if client == nil {
		return nil
	}
	stored, ok := dnsRecordListsOfClients.Load(client)
	if !ok {
		return nil
	}
	return stored.(*dnsRecordLists)
}

// listedDNSRecord returns a record from the list of its domain. nil says nothing about the
// record: the list does not show it, could not be requested or is not used. The caller
// then reads the record by ID.
//
// A record of a page that is still used costs no request. Otherwise the read requests one
// page, the first one that is missing or too old, unless it is not its turn to, see
// dnsRecordListMisses. The attributes of the record are shared with the list and must not
// be changed.
func listedDNSRecord(ctx context.Context, meta any, domainID int, recordID int) *myrasec.DNSRecord {
	lists := dnsRecordListsOf(meta)
	if lists == nil {
		return nil
	}
	client := meta.(*myrasec.API)

	list := lists.of(domainID)
	list.mu.Lock()
	defer list.mu.Unlock()

	// A write dropped the lists while this read waited for the page of another read
	if !lists.holds(domainID, list) {
		return nil
	}

	now := lists.now()
	if record := list.find(recordID, now, lists.ttl); record != nil {
		return record
	}
	if !list.failed.IsZero() && now.Sub(list.failed) < lists.ttl {
		return nil
	}
	page := list.next(now, lists.ttl)
	if page == 0 {
		return nil
	}
	// The first read of a domain requests the first page, which is the whole list of most
	// domains
	if len(list.pages) > 0 {
		if list.misses++; list.misses < dnsRecordListMisses {
			return nil
		}
	}
	list.misses = 0

	// No sort parameter: the endpoint orders the records by their type and their ID
	rows, err := client.ListDNSRecordsContext(ctx, domainID, map[string]string{
		"page":     strconv.Itoa(page),
		"pageSize": strconv.Itoa(listPageSize),
	})
	now = lists.now()
	if err != nil {
		list.failed = now
		return nil
	}
	// The answer can be from before the write that dropped the lists
	if !lists.holds(domainID, list) {
		return nil
	}

	list.store(page, rows, now)
	return list.find(recordID, now, lists.ttl)
}

// of returns the list of the domain and starts an empty one for a domain without a list.
func (l *dnsRecordLists) of(domainID int) *dnsRecordList {
	l.mu.Lock()
	defer l.mu.Unlock()

	list, ok := l.lists[domainID]
	if !ok {
		list = &dnsRecordList{}
		l.lists[domainID] = list
	}
	return list
}

// holds reports whether list is still the list of the domain. It is not after
// forgetDNSRecordLists.
func (l *dnsRecordLists) holds(domainID int, list *dnsRecordList) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.lists[domainID] == list
}

// find returns a copy of the record from a page that is still used.
func (l *dnsRecordList) find(recordID int, now time.Time, ttl time.Duration) *myrasec.DNSRecord {
	for _, page := range l.pages {
		if now.Sub(page.loaded) >= ttl {
			continue
		}
		if record, ok := page.records[recordID]; ok {
			return &record
		}
	}
	return nil
}

// next returns the number of the page to request: the first one that is too old or, behind
// the pages that are held, the next one. It returns 0 when every page is still used and the
// last one ends the list.
func (l *dnsRecordList) next(now time.Time, ttl time.Duration) int {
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
// are held or the one behind them. A page that is not full ends the list, the pages behind
// it are dropped.
func (l *dnsRecordList) store(page int, rows []myrasec.DNSRecord, loaded time.Time) {
	entry := dnsRecordListPage{loaded: loaded, records: make(map[int]myrasec.DNSRecord, len(rows)), full: len(rows) >= listPageSize}
	for _, row := range rows {
		if row.ID > 0 {
			entry.records[row.ID] = row
		}
	}

	// An endpoint that ignores the page parameter returns the same rows for every page. Such
	// a page ends the list, otherwise every read would request one more.
	if page > 1 && entry.full && sameDNSRecords(l.pages[page-2].records, entry.records) {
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

// sameDNSRecords reports whether both pages hold the records with the same IDs.
func sameDNSRecords(a, b map[int]myrasec.DNSRecord) bool {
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
