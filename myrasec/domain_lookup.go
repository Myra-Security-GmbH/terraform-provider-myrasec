package myrasec

import (
	"sync"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
)

// The provider knows a domain and a subdomain by their name, the API by the ID of the
// domain. A resource without that ID in its state looks it up: one request for the name of a
// domain, three for the name of a subdomain. That is every resource an apply creates, and
// its read after the create once more.
//
// The response cache of the API client does not help there: every write flushes it, so an
// apply that creates many objects asked for the same domain again for each of them. The
// lookups made up two thirds of the requests of such an apply. The domain of a name stays
// the same for a run unless the run writes domains itself, so it is remembered here.

// domainLookupKind tells the two kinds of names apart. The same name can be looked up as
// either one and the lookups differ.
type domainLookupKind int

const (
	domainLookupByDomainName domainLookupKind = iota
	domainLookupBySubdomainName
)

// domainLookupKey names a lookup. The name is the one that was passed, in its notation:
// the lookup of the API client tells notations apart, a remembered answer must not serve a
// notation the lookup itself would refuse.
type domainLookupKey struct {
	kind domainLookupKind
	name string
}

// domainLookupRun is a lookup that is on its way. done is closed when it has its answer.
type domainLookupRun struct {
	done   chan struct{}
	domain *myrasec.Domain
	err    error
}

// domainLookups are the remembered lookups of one client.
type domainLookups struct {
	mu sync.Mutex
	// epoch counts how often lookups were forgotten. A lookup that was on its way at that
	// moment can hold an answer from before the write and is not remembered.
	epoch   uint64
	domains map[domainLookupKey]myrasec.Domain
	running map[domainLookupKey]*domainLookupRun
}

// domainLookupsOfClients holds the lookups of every client of this provider process. A
// provider process configures one client per provider configuration and ends with the run.
var domainLookupsOfClients sync.Map // *myrasec.API to *domainLookups

// rememberedDomain returns the domain of a name, with lookup unless this client found it
// before. Callers that arrive while a lookup of the same name is on its way wait for it and
// share the domain it finds: Terraform creates the objects of a subdomain side by side.
//
// Only a domain that was found is remembered and shared. An error and a name without a
// domain are looked up again by the next caller, the domain may exist by then. That includes
// the callers that waited for such a lookup: an error only fails the caller whose lookup got
// it. The caller gets its own copy of the domain.
func rememberedDomain(client *myrasec.API, kind domainLookupKind, name string, lookup func() (*myrasec.Domain, error)) (*myrasec.Domain, error) {
	stored, _ := domainLookupsOfClients.LoadOrStore(client, &domainLookups{
		domains: map[domainLookupKey]myrasec.Domain{},
		running: map[domainLookupKey]*domainLookupRun{},
	})
	lookups := stored.(*domainLookups)
	key := domainLookupKey{kind: kind, name: name}

	var run *domainLookupRun
	var epoch uint64
	for run == nil {
		lookups.mu.Lock()
		if domain, ok := lookups.domains[key]; ok {
			lookups.mu.Unlock()
			return &domain, nil
		}

		running, ok := lookups.running[key]
		if !ok {
			run = &domainLookupRun{done: make(chan struct{})}
			lookups.running[key] = run
			epoch = lookups.epoch
			lookups.mu.Unlock()
			break
		}
		lookups.mu.Unlock()

		<-running.done
		if running.err == nil && running.domain != nil {
			domain := *running.domain
			return &domain, nil
		}
		// The lookup this caller waited for found no domain. The caller asks again: for
		// what is remembered by now, for a lookup to wait for or to look the name up itself.
	}

	run.domain, run.err = lookup()

	lookups.mu.Lock()
	// After a forget the entry is gone or belongs to a later lookup.
	if lookups.running[key] == run {
		delete(lookups.running, key)
	}
	if run.err == nil && run.domain != nil && lookups.epoch == epoch {
		lookups.domains[key] = *run.domain
	}
	lookups.mu.Unlock()
	close(run.done)

	if run.domain == nil {
		return nil, run.err
	}
	domain := *run.domain
	return &domain, run.err
}

// forgetDomainLookups drops what the client remembers about the domains of names. kinds
// limits it to the lookups of those kinds, without one every lookup is dropped. A lookup
// that is on its way keeps its callers but is not remembered, and a caller that arrives
// from now on starts a new one.
//
// Every write that can change the domain of a name calls it once the write is through,
// whatever its outcome: the API can have applied a write it answered with an error.
//   - A write to a domain: the name gets another ID when the domain is created again, and
//     the domain holds attributes the lookups return.
//   - The update and the delete of a DNS record: the subdomain of the record goes with its
//     last record, its name has no domain any more.
func forgetDomainLookups(meta any, kinds ...domainLookupKind) {
	client, _ := meta.(*myrasec.API)
	if client == nil {
		return
	}
	stored, ok := domainLookupsOfClients.Load(client)
	if !ok {
		return
	}
	lookups := stored.(*domainLookups)

	forgotten := func(key domainLookupKey) bool {
		if len(kinds) == 0 {
			return true
		}
		for _, kind := range kinds {
			if key.kind == kind {
				return true
			}
		}
		return false
	}

	lookups.mu.Lock()
	defer lookups.mu.Unlock()

	lookups.epoch++
	for key := range lookups.domains {
		if forgotten(key) {
			delete(lookups.domains, key)
		}
	}
	for key := range lookups.running {
		if forgotten(key) {
			delete(lookups.running, key)
		}
	}
}
