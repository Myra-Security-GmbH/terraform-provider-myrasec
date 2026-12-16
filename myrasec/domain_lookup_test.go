package myrasec

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
)

// domainLookupClient is a client that is never asked: the tests of the remembered lookups
// pass their own lookup.
func domainLookupClient(t *testing.T) *myrasec.API {
	t.Helper()
	client, err := myrasec.NewWithToken("token")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// countedLookup answers with the domain and the error and counts how often it is asked.
func countedLookup(count *atomic.Int32, domain *myrasec.Domain, err error) func() (*myrasec.Domain, error) {
	return func() (*myrasec.Domain, error) {
		count.Add(1)
		return domain, err
	}
}

// TestRememberedDomain pins what the lookups of a client remember: a domain that was found,
// per kind of name, per notation and per client.
func TestRememberedDomain(t *testing.T) {
	t.Parallel()

	t.Run("a found domain is looked up once", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var count atomic.Int32
		lookup := countedLookup(&count, &myrasec.Domain{ID: 1, Name: "example.com"}, nil)

		first, err := rememberedDomain(client, domainLookupByDomainName, "example.com", lookup)
		if err != nil || first == nil || first.ID != 1 {
			t.Fatalf("domain = %v, error = %v, want the domain 1", first, err)
		}
		// The caller gets a copy, what it does with it does not reach the next one.
		first.ID = 99

		second, err := rememberedDomain(client, domainLookupByDomainName, "example.com", lookup)
		if err != nil || second == nil || second.ID != 1 {
			t.Fatalf("domain = %v, error = %v, want the domain 1", second, err)
		}
		if got := count.Load(); got != 1 {
			t.Errorf("lookups = %d, want 1", got)
		}
	})

	t.Run("an error is looked up again", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var count atomic.Int32
		failure := errors.New("unable to find domain for passed subdomain")

		for range 2 {
			domain, err := rememberedDomain(client, domainLookupBySubdomainName, "www.example.com", countedLookup(&count, nil, failure))
			if !errors.Is(err, failure) || domain != nil {
				t.Fatalf("domain = %v, error = %v, want the error of the lookup", domain, err)
			}
		}
		// The subdomain can exist by now: another resource of the run created its record.
		domain, err := rememberedDomain(client, domainLookupBySubdomainName, "www.example.com", countedLookup(&count, &myrasec.Domain{ID: 1}, nil))
		if err != nil || domain == nil || domain.ID != 1 {
			t.Fatalf("domain = %v, error = %v, want the domain 1", domain, err)
		}
		if got := count.Load(); got != 3 {
			t.Errorf("lookups = %d, want 3", got)
		}
	})

	t.Run("a name without a domain is looked up again", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var count atomic.Int32

		for range 2 {
			domain, err := rememberedDomain(client, domainLookupByDomainName, "example.com", countedLookup(&count, nil, nil))
			if err != nil || domain != nil {
				t.Fatalf("domain = %v, error = %v, want neither", domain, err)
			}
		}
		if got := count.Load(); got != 2 {
			t.Errorf("lookups = %d, want 2", got)
		}
	})

	t.Run("the kinds, the notations and the clients are kept apart", func(t *testing.T) {
		t.Parallel()
		client, other := domainLookupClient(t), domainLookupClient(t)
		var count atomic.Int32
		lookup := countedLookup(&count, &myrasec.Domain{ID: 1}, nil)

		for _, ask := range []struct {
			client *myrasec.API
			kind   domainLookupKind
			name   string
		}{
			{client, domainLookupByDomainName, "example.com"},
			{client, domainLookupBySubdomainName, "example.com"},
			{client, domainLookupByDomainName, "Example.com"},
			{other, domainLookupByDomainName, "example.com"},
		} {
			for range 2 {
				if _, err := rememberedDomain(ask.client, ask.kind, ask.name, lookup); err != nil {
					t.Fatal(err)
				}
			}
		}
		if got := count.Load(); got != 4 {
			t.Errorf("lookups = %d, want 4", got)
		}
	})

	// Terraform creates the objects of a subdomain side by side. All of them miss at first.
	t.Run("callers that arrive during a lookup share it", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var count atomic.Int32
		const callers = 10
		release := make(chan struct{})
		lookup := func() (*myrasec.Domain, error) {
			count.Add(1)
			<-release
			return &myrasec.Domain{ID: 1}, nil
		}

		var wg sync.WaitGroup
		domains := make([]*myrasec.Domain, callers)
		for i := range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				domains[i], _ = rememberedDomain(client, domainLookupBySubdomainName, "www.example.com", lookup)
			}()
		}
		// The callers that are not the one looking up have to reach the wait first. One that
		// arrives after the answer is served from what is remembered, so the count holds
		// either way and the wait only makes the test cover the shared lookup.
		for count.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		close(release)
		wg.Wait()

		if got := count.Load(); got != 1 {
			t.Errorf("lookups = %d, want 1", got)
		}
		for i, domain := range domains {
			if domain == nil || domain.ID != 1 {
				t.Errorf("caller %d got %v, want the domain 1", i, domain)
			}
		}
		if domains[0] == domains[1] {
			t.Error("two callers share one domain value, want a copy each")
		}
	})

	// The error of a lookup only fails the caller whose lookup got it. The callers that
	// waited for it would have failed with it although their own lookup succeeds.
	t.Run("callers that waited for a failed lookup look the name up again", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var count atomic.Int32
		const callers = 4
		failure := errors.New("the API answered with a server error")
		release := make(chan struct{})
		lookup := func() (*myrasec.Domain, error) {
			if count.Add(1) == 1 {
				<-release
				return nil, failure
			}
			return &myrasec.Domain{ID: 1}, nil
		}

		var wg sync.WaitGroup
		domains := make([]*myrasec.Domain, callers)
		errs := make([]error, callers)
		for i := range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				domains[i], errs[i] = rememberedDomain(client, domainLookupBySubdomainName, "www.example.com", lookup)
			}()
		}
		// As above: the counts hold whenever the other callers arrive, the wait only makes
		// the test cover the callers that wait for the failed lookup.
		for count.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		close(release)
		wg.Wait()

		failed := 0
		for i := range callers {
			switch {
			case errors.Is(errs[i], failure) && domains[i] == nil:
				failed++
			case errs[i] != nil || domains[i] == nil || domains[i].ID != 1:
				t.Errorf("caller %d got %v and the error %v, want the domain 1", i, domains[i], errs[i])
			}
		}
		if failed != 1 {
			t.Errorf("callers with the error = %d, want 1", failed)
		}
		// The failed lookup and the one that found the domain for everybody else.
		if got := count.Load(); got != 2 {
			t.Errorf("lookups = %d, want 2", got)
		}
	})
}

// TestForgetDomainLookups pins what a write that can change the domain of a name drops.
func TestForgetDomainLookups(t *testing.T) {
	t.Parallel()

	remember := func(t *testing.T, client *myrasec.API, domains, subdomains *atomic.Int32) {
		t.Helper()
		if _, err := rememberedDomain(client, domainLookupByDomainName, "example.com", countedLookup(domains, &myrasec.Domain{ID: 1}, nil)); err != nil {
			t.Fatal(err)
		}
		if _, err := rememberedDomain(client, domainLookupBySubdomainName, "www.example.com", countedLookup(subdomains, &myrasec.Domain{ID: 1}, nil)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("without a kind every lookup is dropped", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var domains, subdomains atomic.Int32

		remember(t, client, &domains, &subdomains)
		forgetDomainLookups(client)
		remember(t, client, &domains, &subdomains)

		if domains.Load() != 2 || subdomains.Load() != 2 {
			t.Errorf("lookups = %d by domain name and %d by subdomain name, want 2 each", domains.Load(), subdomains.Load())
		}
	})

	t.Run("with a kind the lookups of the other kind stay", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var domains, subdomains atomic.Int32

		remember(t, client, &domains, &subdomains)
		forgetDomainLookups(client, domainLookupBySubdomainName)
		remember(t, client, &domains, &subdomains)

		if domains.Load() != 1 || subdomains.Load() != 2 {
			t.Errorf("lookups = %d by domain name and %d by subdomain name, want 1 and 2", domains.Load(), subdomains.Load())
		}
	})

	t.Run("the lookups of another client stay", func(t *testing.T) {
		t.Parallel()
		client, other := domainLookupClient(t), domainLookupClient(t)
		var domains, subdomains atomic.Int32

		remember(t, client, &domains, &subdomains)
		forgetDomainLookups(other)
		forgetDomainLookups(nil)
		remember(t, client, &domains, &subdomains)

		if domains.Load() != 1 || subdomains.Load() != 1 {
			t.Errorf("lookups = %d by domain name and %d by subdomain name, want 1 each", domains.Load(), subdomains.Load())
		}
	})

	// The answer of a lookup that was on its way during the write can be from before it.
	t.Run("a lookup on its way is not remembered", func(t *testing.T) {
		t.Parallel()
		client := domainLookupClient(t)
		var count atomic.Int32

		domain, err := rememberedDomain(client, domainLookupByDomainName, "example.com", func() (*myrasec.Domain, error) {
			count.Add(1)
			forgetDomainLookups(client)
			return &myrasec.Domain{ID: 1}, nil
		})
		if err != nil || domain == nil || domain.ID != 1 {
			t.Fatalf("domain = %v, error = %v, want the domain 1 for the caller of the lookup", domain, err)
		}

		domain, err = rememberedDomain(client, domainLookupByDomainName, "example.com", countedLookup(&count, &myrasec.Domain{ID: 2}, nil))
		if err != nil || domain == nil || domain.ID != 2 {
			t.Fatalf("domain = %v, error = %v, want the domain 2 of a new lookup", domain, err)
		}
		if got := count.Load(); got != 2 {
			t.Errorf("lookups = %d, want 2", got)
		}
	})
}

// TestCreateLooksTheDomainUpOnce pins the lookups of an apply that creates objects. A new
// object has no domain_id in its state, so the create and its read ask for the domain of the
// subdomain. The create flushes the response cache of the client, which is why the lookup is
// remembered apart from it: the read after the create and every further create of the
// subdomain send none.
func TestCreateLooksTheDomainUpOnce(t *testing.T) {
	t.Parallel()

	const create = "POST /domain/1/redirects/" + redirectSubdomain
	api, client := lifecycleClient(t, redirectDomainLookup(map[string]lifecycleAnswer{
		create: lifecycleData(redirectJSON(nil)),
		"GET /domain/1/redirects/" + redirectSubdomain: lifecycleData(),
		redirectSingle: lifecycleData(redirectJSON(nil)),
	}))

	lookups := func() int {
		count := 0
		for _, route := range api.routes() {
			if lifecycleLookup(route) {
				count++
			}
		}
		return count
	}

	state, diags := lifecycleApplyWritten(t, resourceMyrasecRedirect(), client, nil, redirectConfig(nil))
	if diags.HasError() || state == nil || state.Attributes["domain_id"] != "1" {
		t.Fatalf("state = %v, diagnostics = %v, want the redirect of the domain 1", state, diags)
	}
	routes := api.routes()
	created := slices.Index(routes, create)
	if created < 0 {
		t.Fatalf("requests = %v, want a create", routes)
	}
	if !slices.ContainsFunc(routes[:created], lifecycleLookup) {
		t.Errorf("requests = %v, want a lookup of the domain before the create", routes)
	}
	if slices.ContainsFunc(routes[created:], lifecycleLookup) {
		t.Errorf("requests = %v, want no lookup of the domain after the create", routes)
	}

	first := lookups()
	if _, diags := lifecycleApplyWritten(t, resourceMyrasecRedirect(), client, nil, redirectConfig(nil)); diags.HasError() {
		t.Fatalf("diagnostics = %v", diags)
	}
	if got := lookups(); got != first {
		t.Errorf("lookup requests = %d after the second create, want the %d of the first: %v", got, first, api.routes())
	}

	// The destroy of a domain is a write that changes what a lookup answers.
	api.mu.Lock()
	api.answers[domainDeleteRoute] = lifecycleDeleted
	api.mu.Unlock()
	if _, diags := lifecycleApply(t, resourceMyrasecDomain(), client, domainDeleteState(nil), nil); diags.HasError() {
		t.Fatalf("diagnostics = %v", diags)
	}
	if _, diags := lifecycleApplyWritten(t, resourceMyrasecRedirect(), client, nil, redirectConfig(nil)); diags.HasError() {
		t.Fatalf("diagnostics = %v", diags)
	}
	if got := lookups(); got <= first {
		t.Errorf("lookup requests = %d after the destroy of a domain, want more than %d: %v", got, first, api.routes())
	}
}

// TestDNSRecordDeleteForgetsSubdomainLookups pins that the destroy of a DNS record drops the
// remembered domains of subdomain names and keeps those of domain names: the subdomain of
// the record can go with it, the domain stays.
func TestDNSRecordDeleteForgetsSubdomainLookups(t *testing.T) {
	t.Parallel()

	_, client := dnsRecordClient(t, map[string]lifecycleAnswer{dnsRecordForward.delete(): lifecycleDeleted})
	var domains, subdomains atomic.Int32
	remember := func() {
		t.Helper()
		if _, err := rememberedDomain(client, domainLookupByDomainName, "example.com", countedLookup(&domains, &myrasec.Domain{ID: 1}, nil)); err != nil {
			t.Fatal(err)
		}
		if _, err := rememberedDomain(client, domainLookupBySubdomainName, "www.example.com", countedLookup(&subdomains, &myrasec.Domain{ID: 1}, nil)); err != nil {
			t.Fatal(err)
		}
	}

	remember()
	if _, diags := lifecycleApply(t, resourceMyrasecDNSRecord(), client, dnsRecordState(nil), nil); diags.HasError() {
		t.Fatalf("diagnostics = %v", diags)
	}
	remember()

	if domains.Load() != 1 || subdomains.Load() != 2 {
		t.Errorf("lookups = %d by domain name and %d by subdomain name, want 1 and 2", domains.Load(), subdomains.Load())
	}
}
