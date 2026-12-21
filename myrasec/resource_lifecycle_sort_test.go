package myrasec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"golang.org/x/sync/semaphore"
)

// lifecycleApplyWritten is lifecycleApply for a resource that reads its configuration as it
// is written: like Terraform it hands that configuration to the plan and to the apply. The
// resources with a sort tell a configured sort from none by it. It does not hand over the
// planned values, so it is not for a resource that reads those. The state of the caller
// stays as it is.
func lifecycleApplyWritten(t *testing.T, r *schema.Resource, client *myrasec.API, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceState, diag.Diagnostics) {
	t.Helper()
	if config == nil {
		return lifecycleApply(t, r, client, state, nil)
	}

	// The SDK takes the written configuration from the prior state. A new resource has an
	// empty one.
	prior := &terraform.InstanceState{RawConfig: lifecycleRawConfig(t, r, config)}
	if state != nil {
		prior.ID, prior.Attributes, prior.Meta, prior.Tainted = state.ID, maps.Clone(state.Attributes), maps.Clone(state.Meta), state.Tainted
	}
	return lifecycleApply(t, r, client, prior, config)
}

// lifecycleRawConfig builds the configuration as it is written from the one of a test: an
// attribute the test leaves out is null and unknownVariableValue stands for a value that is
// not known yet. A configuration that leaves out a required attribute fails the test.
func lifecycleRawConfig(t *testing.T, r *schema.Resource, config map[string]any) cty.Value {
	t.Helper()

	// The detour over JSON turns the typed lists and maps of a test into plain ones.
	text, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var plain any
	if err := json.Unmarshal(text, &plain); err != nil {
		t.Fatal(err)
	}

	var written func(value any) cty.Value
	written = func(value any) cty.Value {
		switch value := value.(type) {
		case string:
			if value == unknownVariableValue {
				return cty.DynamicVal
			}
			return cty.StringVal(value)
		case bool:
			return cty.BoolVal(value)
		case float64:
			return cty.NumberFloatVal(value)
		case []any:
			entries := make([]cty.Value, len(value))
			for i, entry := range value {
				entries[i] = written(entry)
			}
			return cty.TupleVal(entries)
		case map[string]any:
			attributes := make(map[string]cty.Value, len(value))
			for name, attribute := range value {
				attributes[name] = written(attribute)
			}
			return cty.ObjectVal(attributes)
		}
		return cty.NullVal(cty.DynamicPseudoType)
	}

	raw, err := r.CoreConfigSchema().CoerceValue(written(plain))
	if err != nil {
		t.Fatalf("the configuration of the test does not fit the schema: %v", err)
	}
	return raw
}

// lifecycleSorted stands in for the objects of one sort context of the API: the cache
// settings, the redirects or the WAF rules of one subdomain or the WAF rules of one tag.
// Like the API it keeps their sort values apart. A new object and an object whose sort
// changes get the value the write asks for. When another object of the context has that
// value, every other object with that value or a higher one is moved up by one first. The
// API moves nothing for a value nobody has and nothing for the highest value it stores.
// It has no cap for the move itself: a write that would move an object beyond the highest
// value fails. How the API reports that is not known here, the stand-in answers a server
// error.
//
// The API promises no order of a list without a sort parameter. The stand-in lists the
// objects in the order they were stored in, whatever the request asks for. That the
// provider asks for an order is checked on its requests.
//
// The stand-in does not check the version of an update and its dates never change.
type lifecycleSorted struct {
	// absent is the sort the API takes for a write without one. Below zero it refuses such
	// a write, like it does for a WAF rule.
	absent int
	// stored returns the object the API answers for the body of a write, without the sort
	stored func(id int, body map[string]any) map[string]any

	mu      sync.Mutex
	rows    []map[string]any
	created int
	seeded  int
	// moving lists the sort values of the writes that moved other objects
	moving []int
}

const (
	// lifecycleSortedSeed is the ID of the first object of the context a test does not
	// create. The objects a test creates get the IDs 1, 2 and so on.
	lifecycleSortedSeed = 1000
	// lifecycleSortedMax is the highest sort value the API stores.
	lifecycleSortedMax = 2147483647
)

// place gives the object the sort value like the API does on an insert and on a changed
// value. It reports false for a write the API cannot carry out.
func (s *lifecycleSorted) place(row map[string]any, sort int) bool {
	used := false
	for _, other := range s.rows {
		if other["id"] != row["id"] && other["sort"] == sort {
			used = true
		}
	}
	if used && sort < lifecycleSortedMax {
		for _, other := range s.rows {
			if other["id"] != row["id"] && other["sort"] == lifecycleSortedMax {
				return false
			}
		}
		s.moving = append(s.moving, sort)
		for _, other := range s.rows {
			if other["id"] != row["id"] && other["sort"].(int) >= sort {
				other["sort"] = other["sort"].(int) + 1
			}
		}
	}
	row["sort"] = sort
	return true
}

// add stores an object with the sort value that no test created, as a write outside of
// Terraform does. The body holds the values the object differs in from any other.
func (s *lifecycleSorted) add(sort int, body map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := lifecycleSortedSeed + s.seeded
	s.seeded++
	row := s.stored(id, body)
	row["id"] = id
	s.place(row, sort)
	s.rows = append(s.rows, row)
}

// drop deletes the object with the ID outside of Terraform.
func (s *lifecycleSorted) drop(id int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = slices.DeleteFunc(s.rows, func(row map[string]any) bool { return row["id"] == id })
}

// sorts returns the sort values the API holds by the ID of their object.
func (s *lifecycleSorted) sorts() map[int]int {
	s.mu.Lock()
	defer s.mu.Unlock()

	sorts := map[int]int{}
	for _, row := range s.rows {
		sorts[row["id"].(int)] = row["sort"].(int)
	}
	return sorts
}

// moved returns the sort values of the writes that moved other objects.
func (s *lifecycleSorted) moved() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.moving)
}

// asked returns the sort value a write asks for. The second result is false for a write
// the API refuses.
func (s *lifecycleSorted) asked(w http.ResponseWriter, body map[string]any) (int, bool) {
	sort, sent := body["sort"].(float64)
	switch {
	case sent:
		return int(sort), true
	case s.absent >= 0:
		return s.absent, true
	}
	accessError(w, http.StatusBadRequest, "This value should not be null.")
	return 0, false
}

func (s *lifecycleSorted) list(w http.ResponseWriter, r lifecycleRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lifecyclePages(s.rows)(w, r)
}

func (s *lifecycleSorted) create(w http.ResponseWriter, r lifecycleRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sort, ok := s.asked(w, r.body)
	if !ok {
		return
	}
	row := s.stored(s.created+1, r.body)
	row["id"] = s.created + 1
	if !s.place(row, sort) {
		accessError(w, http.StatusInternalServerError, "The object could not be saved.")
		return
	}
	s.created++
	s.rows = append(s.rows, row)
	lifecycleData(row)(w, r)
}

// find returns the position of the object with the ID, -1 when the context has none.
func (s *lifecycleSorted) find(id int) int {
	return slices.IndexFunc(s.rows, func(row map[string]any) bool { return row["id"] == id })
}

func (s *lifecycleSorted) single(id int) lifecycleAnswer {
	return func(w http.ResponseWriter, r lifecycleRequest) {
		s.mu.Lock()
		defer s.mu.Unlock()

		at := s.find(id)
		if at < 0 {
			accessError(w, http.StatusForbidden, "The entity does not exist.")
			return
		}
		lifecycleData(s.rows[at])(w, r)
	}
}

func (s *lifecycleSorted) update(id int) lifecycleAnswer {
	return func(w http.ResponseWriter, r lifecycleRequest) {
		s.mu.Lock()
		defer s.mu.Unlock()

		at := s.find(id)
		if at < 0 {
			accessError(w, http.StatusForbidden, "The entity does not exist.")
			return
		}
		sort, ok := s.asked(w, r.body)
		if !ok {
			return
		}
		row := s.stored(id, r.body)
		row["id"] = id
		row["sort"] = s.rows[at]["sort"]
		// The API only looks at the siblings when the value changes.
		if sort != row["sort"] && !s.place(row, sort) {
			accessError(w, http.StatusInternalServerError, "The object could not be saved.")
			return
		}
		s.rows[at] = row
		lifecycleData(row)(w, r)
	}
}

func (s *lifecycleSorted) remove(id int) lifecycleAnswer {
	return func(w http.ResponseWriter, r lifecycleRequest) {
		s.mu.Lock()
		defer s.mu.Unlock()

		at := s.find(id)
		if at < 0 {
			accessError(w, http.StatusForbidden, "The entity does not exist.")
			return
		}
		s.rows = slices.Delete(s.rows, at, at+1)
		lifecycleDeleted(w, r)
	}
}

// lifecycleSortFixture describes a resource whose objects the API sorts among their
// siblings, for lifecycleSortCases. All objects of a fixture belong to one context.
type lifecycleSortFixture struct {
	// resource is the type of the resource
	resource string
	// what names an object of the resource in a message of the provider
	what string
	// first is the sort a new object gets that is alone in its context and has none configured
	first int
	// absent is the sort the API takes for a write without one, see lifecycleSorted
	absent int

	// list and create are the routes of the context. item and removal are the paths of a
	// single object of it, with %d for its ID: the object is updated on item and deleted on
	// removal and can be read on both.
	list, create, item, removal string
	// current is the path on which an update without a sort reads the value the API holds
	// for its object, with %d for the ID. A resource without such a route leaves it empty
	// and finds its object in the list.
	current string
	// filter holds the query parameters the read of the siblings needs to get the objects
	// of the context and no others
	filter map[string]string
	// context is the name of the lock of the sort context, see lockSortContext
	context string
	// client starts the stand-in with the answers of the context and with what the resource
	// asks besides
	client func(*testing.T, map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API)
	// route returns the route of a request the way the fixture names it. Nil leaves the
	// routes as they are.
	route func(string) string

	// config returns the configuration of the object n of the context without a sort
	config func(n int) map[string]any
	// stored returns the object the API answers for the body of a write, without the sort
	stored func(id int, body map[string]any) map[string]any
	// change is another attribute of the configuration and the value an update gives it
	change string
	value  any
	// equal returns the body of an object the API holds that the resource takes over when
	// the create of the object n is refused. It is nil for a resource that takes none over.
	equal func(n int) map[string]any
	// readsBack tells that the create reads the new object after it was created. A resource
	// that does not takes its state from the answer to the create.
	readsBack bool
}

// lifecycleSortRun is a stand-in with one sort context and a client that talks to it.
type lifecycleSortRun struct {
	t      *testing.T
	f      lifecycleSortFixture
	api    *lifecycleAPI
	sorted *lifecycleSorted
	client *myrasec.API
	// p drives every object of the run, one step after the other
	p *protocolResource
}

// lifecycleSortObject is one object of the context a test manages like Terraform does.
type lifecycleSortObject struct {
	run *lifecycleSortRun
	p   *protocolResource
	n   int
	// state is the state after the last step
	state tftypes.Value
	// changed tells that the configuration of the object holds the new value of the other
	// attribute by now
	changed bool
	// timeouts holds the timeouts the configuration of the object sets, nil for none
	timeouts map[string]any
}

// start starts a stand-in whose context holds an object with each of the sort values. The
// answers can be changed before the stand-in starts.
func (f lifecycleSortFixture) start(t *testing.T, sorts []int, change func(map[string]lifecycleAnswer)) *lifecycleSortRun {
	t.Helper()

	sorted := &lifecycleSorted{absent: f.absent, stored: f.stored}
	for _, sort := range sorts {
		sorted.add(sort, map[string]any{})
	}
	answers := map[string]lifecycleAnswer{f.list: sorted.list, f.create: sorted.create}
	for _, id := range []int{1, 2, 3, 4, 5, lifecycleSortedSeed} {
		answers["GET "+fmt.Sprintf(f.item, id)] = sorted.single(id)
		answers["GET "+fmt.Sprintf(f.removal, id)] = sorted.single(id)
		answers["PUT "+fmt.Sprintf(f.item, id)] = sorted.update(id)
		answers["DELETE "+fmt.Sprintf(f.removal, id)] = sorted.remove(id)
	}
	if change != nil {
		change(answers)
	}
	api, client := f.client(t, answers)

	return &lifecycleSortRun{t: t, f: f, api: api, sorted: sorted, client: client}
}

// object returns the object n of the context, not created yet.
func (run *lifecycleSortRun) object(n int) *lifecycleSortObject {
	if run.p == nil {
		run.p = newProtocolResource(run.t, run.f.resource, run.client)
	}
	return &lifecycleSortObject{run: run, p: run.p, n: n, state: tftypes.NewValue(run.p.schema.ValueType(), nil)}
}

// config returns the configuration of the object. A nil sort is one that is not configured.
// With changed it holds the new value of the other attribute.
func (o *lifecycleSortObject) config(sort any, changed bool) tftypes.Value {
	config := o.run.f.config(o.n)
	if sort != nil {
		config["sort"] = sort
	}
	if changed {
		config[o.run.f.change] = o.run.f.value
	}
	if o.timeouts != nil {
		config["timeouts"] = o.timeouts
	}
	return wafRuleProtocolValue(o.p.schema.ValueType(), config)
}

// apply plans the configuration against the state of the object and applies the plan. It
// returns the plan.
func (o *lifecycleSortObject) apply(config tftypes.Value) tftypes.Value {
	o.run.t.Helper()
	planned := o.p.plan(o.state, config)
	o.state = o.p.apply(o.state, planned, config)
	return planned
}

// answer plans the configuration against the state of the object and applies the plan like
// apply. It returns what Terraform gets for the apply, also when the apply fails, and
// leaves the state of the object as it is.
func (o *lifecycleSortObject) answer(ctx context.Context, config tftypes.Value) *tfprotov5.ApplyResourceChangeResponse {
	o.run.t.Helper()
	planned := o.p.plan(o.state, config)
	resp, err := o.p.server.ApplyResourceChange(ctx, &tfprotov5.ApplyResourceChangeRequest{
		TypeName: o.p.name, PriorState: o.p.encode(o.state), PlannedState: o.p.encode(planned), Config: o.p.encode(config), PlannedPrivate: o.p.private,
	})
	if err != nil {
		o.run.t.Fatalf("the apply of %s failed: %v", o.p.name, err)
	}
	return resp
}

// refused checks that the answer to an apply is a single error with the summary whose
// detail holds every part.
func (o *lifecycleSortObject) refused(resp *tfprotov5.ApplyResourceChangeResponse, summary string, parts ...string) {
	o.run.t.Helper()
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Severity != tfprotov5.DiagnosticSeverityError || resp.Diagnostics[0].Summary != summary {
		o.run.t.Fatalf("diagnostics = %v, want one error %q", resp.Diagnostics, summary)
	}
	for _, part := range parts {
		if detail := resp.Diagnostics[0].Detail; !strings.Contains(detail, part) {
			o.run.t.Errorf("error = %s, want %q in it", detail, part)
		}
	}
}

// create creates the object n of the context with the sort, nil for none.
func (run *lifecycleSortRun) create(n int, sort any) *lifecycleSortObject {
	run.t.Helper()
	o := run.object(n)
	o.apply(o.config(sort, false))
	return o
}

// number reads a number of a value of the object. The second result is false for a number
// that is not known.
func (o *lifecycleSortObject) number(value tftypes.Value, attribute string) (int, bool) {
	o.run.t.Helper()
	number := o.p.attributes(value)[attribute]
	if !number.IsKnown() || number.IsNull() {
		return 0, false
	}
	var read big.Float
	if err := number.As(&read); err != nil {
		o.run.t.Fatal(err)
	}
	result, _ := read.Int64()
	return int(result), true
}

// id returns the ID the API gave the object.
func (o *lifecycleSortObject) id() int {
	o.run.t.Helper()
	var text string
	if err := o.p.attributes(o.state)["id"].As(&text); err != nil {
		o.run.t.Fatal(err)
	}
	id, err := strconv.Atoi(text)
	if err != nil {
		o.run.t.Fatal(err)
	}
	return id
}

// settled refreshes the objects and plans each with its configuration, sorts holds the
// configured sort of each, nil for none. No plan may change anything and each state has to
// hold the wanted sort, which is the one the API holds.
func (run *lifecycleSortRun) settled(objects []*lifecycleSortObject, sorts []any, want []int) {
	run.t.Helper()

	held := run.sorted.sorts()
	for i, o := range objects {
		o.state = o.p.read(o.state)
		if names := o.p.changed(o.state, o.p.plan(o.state, o.config(sorts[i], o.changed))); len(names) != 0 {
			run.t.Errorf("object %d: the plan after the refresh changes %v, want nothing", o.n, names)
		}
		if sort, known := o.number(o.state, "sort"); !known || sort != want[i] || held[o.id()] != want[i] {
			run.t.Errorf("object %d: sort = %d in the state (known = %t) and %d at the API, want %d", o.n, sort, known, held[o.id()], want[i])
		}
	}
}

// requests returns the recorded requests, each with its route the way the fixture names it.
func (run *lifecycleSortRun) requests() []lifecycleRequest {
	run.api.mu.Lock()
	requests := slices.Clone(run.api.requests)
	run.api.mu.Unlock()

	if run.f.route != nil {
		for i := range requests {
			requests[i].route = run.f.route(requests[i].route)
		}
	}
	return requests
}

// routes returns the routes of the recorded requests.
func (run *lifecycleSortRun) routes() []string {
	var routes []string
	for _, request := range run.requests() {
		routes = append(routes, request.route)
	}
	return routes
}

// sent returns the sort the last request to the route asked for.
func (run *lifecycleSortRun) sent(route string) int {
	run.t.Helper()

	for _, request := range slices.Backward(run.requests()) {
		if request.route != route {
			continue
		}
		if sort, sent := request.body["sort"].(float64); sent {
			return int(sort)
		}
		if run.f.absent < 0 {
			run.t.Fatalf("the request to %s holds no sort: %v", route, request.body)
		}
		return run.f.absent
	}
	run.t.Fatalf("no request to %s, got %v", route, run.routes())
	return 0
}

// listedBeforeCreate reports whether the siblings were read before the first create was
// sent. That read has to select the context and to ask for an order: without one the API
// promises none, so a walk through the pages of the list could miss a sibling.
func (run *lifecycleSortRun) listedBeforeCreate() bool {
	requests := run.requests()
	list := slices.IndexFunc(requests, func(r lifecycleRequest) bool { return r.route == run.f.list })
	create := slices.IndexFunc(requests, func(r lifecycleRequest) bool { return r.route == run.f.create })
	if list < 0 || (create >= 0 && list > create) {
		return false
	}

	wanted := map[string]string{"sort": "id:asc"}
	maps.Copy(wanted, run.f.filter)
	for name, value := range wanted {
		if got := requests[list].query.Get(name); got != value {
			run.t.Errorf("the read of the siblings asks for %s = %q, want %q", name, got, value)
		}
	}
	return true
}

// currentRoute returns the route on which an update without a sort reads the value the API
// holds for the object.
func (f lifecycleSortFixture) currentRoute(id int) string {
	if f.current == "" {
		return f.list
	}
	return "GET " + fmt.Sprintf(f.current, id)
}

// lifecycleHeldTogether holds every request to the route until a second one has arrived,
// for at most the wait. Two creates that both read their siblings before either of them is
// sent pass it together, creates that run one after the other pass it after the wait.
func lifecycleHeldTogether(next http.Handler, route string, wait time.Duration) http.Handler {
	var mu sync.Mutex
	arrived := 0
	second := make(chan struct{})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path == route {
			mu.Lock()
			if arrived++; arrived == 2 {
				close(second)
			}
			mu.Unlock()

			select {
			case <-second:
			case <-time.After(wait):
			}
		}
		next.ServeHTTP(w, r)
	})
}

// lifecycleWithoutNetwork hands the requests of a client to the stand-in without a network.
// The clock of a test (testing/synctest) only moves while nothing waits for the network.
type lifecycleWithoutNetwork struct {
	handler http.Handler
}

func (n lifecycleWithoutNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	n.handler.ServeHTTP(recorder, r)
	resp := recorder.Result()
	resp.Request = r
	return resp, nil
}

// afterCreate lets the client of the run talk to the stand-in through a filter: once the
// create was answered, every read the function picks is answered with the status and the
// message and does not reach the stand-in.
func (run *lifecycleSortRun) afterCreate(picked func(r *http.Request) bool, status int, message string) {
	var created atomic.Bool
	run.client = domainTestClient(run.t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if created.Load() && r.Method == http.MethodGet && picked(r) {
			accessError(w, status, message)
			return
		}
		run.api.ServeHTTP(w, r)

		route := r.Method + " " + r.URL.Path
		if run.f.route != nil {
			route = run.f.route(route)
		}
		if route == run.f.create {
			created.Store(true)
		}
	}))
}

// unlocked reports whether the lock of the sort context of the run is free.
func (run *lifecycleSortRun) unlocked() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	unlock, waited := lockSortContext(ctx, run.f.context, run.f.what)
	if waited != nil {
		return false
	}
	unlock()
	return true
}

// lifecycleDeadline is a context that ends like one whose deadline has passed once the
// test says so.
type lifecycleDeadline struct {
	context.Context
	passed chan struct{}
}

func (c lifecycleDeadline) Done() <-chan struct{} { return c.passed }

func (c lifecycleDeadline) Err() error {
	select {
	case <-c.passed:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// lifecycleEnding returns a context and the function that ends it: like the context of a
// cancelled run or like one whose timeout has passed. A test ends it at the request it is
// about, a duration could pass before or after that request.
func lifecycleEnding(cancelled bool) (context.Context, func()) {
	if cancelled {
		return context.WithCancel(context.Background())
	}

	ctx := lifecycleDeadline{Context: context.Background(), passed: make(chan struct{})}
	return ctx, sync.OnceFunc(func() { close(ctx.passed) })
}

// lifecycleHeldOpen holds every request the function picks until release is closed and
// passes it on then. The other requests are not held up by it.
func lifecycleHeldOpen(next http.Handler, held func(route string) bool, release <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if held(r.Method + " " + r.URL.Path) {
			<-release
		}
		next.ServeHTTP(w, r)
	})
}

// lifecycleSortScopes counts the domains and tags handed out by lifecycleSortScope.
var lifecycleSortScopes atomic.Int64

// lifecycleSortScope returns the ID of a domain or a tag no other case uses. The locks of
// the sort contexts are shared by all tests of the process, so cases on the same domain or
// tag would wait for each other.
func lifecycleSortScope() int {
	return 1000 + int(lifecycleSortScopes.Add(1))
}

// lifecycleSortCases pins what a resource does with the sort of its objects. The API keeps
// the values of the objects of a context apart: a write that asks for a value in use moves
// the object that has it and every one behind it. An object without a configured sort must
// therefore never ask for a value of its own choice. It is created behind the objects the
// context has and an update of it sends the value the API holds for it.
//
// fixture returns the fixture for the domain or the tag with the passed ID. Every case gets
// one of its own.
func lifecycleSortCases(t *testing.T, fixture func(scope int) lifecycleSortFixture) {
	t.Helper()
	// What does not depend on the domain or the tag is taken from this one.
	common := fixture(0)
	low := common.first

	// Next to a sibling with the lowest value an object without a sort used to ask for that
	// value with every apply, which moved the sibling each time. Created first, the object
	// without a sort gets the lowest value and the API moves it when the sibling with that
	// value arrives. Its state follows without a planned change.
	for name, order := range map[string][]int{
		"in the order of the configuration": {0, 1, 2},
		"the one without a sort first":      {1, 0, 2},
	} {
		t.Run("siblings with the lowest value, without a sort and with a higher value/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, nil, nil)

			sorts := []any{low, nil, low + 2}
			objects := make([]*lifecycleSortObject, len(sorts))
			for _, n := range order {
				objects[n] = run.create(n, sorts[n])
			}
			run.settled(objects, sorts, []int{low, low + 1, low + 2})
		})
	}

	// A sibling whose configured value an object without a sort already has moves that
	// object and every object behind it when it is created, the ones with a configured sort
	// too. The plans of those set them back. Such an update can land on the object without
	// a sort again and move the siblings behind it once more, so the number of applies it
	// takes depends on the order the updates arrive in. Four siblings with the values 0 to 3
	// (1 to 4 for a rule) and one without, created in the order none, third, fourth, first,
	// second: the third and the fourth are moved. Set back in this order one apply settles
	// them, in the other order the third moves the fourth again and it takes two.
	for name, tc := range map[string]struct {
		descending bool
		applies    int
	}{
		"set back from the lowest value up":    {applies: 1},
		"set back from the highest value down": {descending: true, applies: 2},
	} {
		t.Run("siblings the API moved together are set back by further applies/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, nil, nil)

			sorts := []any{low, low + 1, low + 2, low + 3, nil}
			objects := make([]*lifecycleSortObject, len(sorts))
			for _, n := range []int{4, 2, 3, 0, 1} {
				objects[n] = run.create(n, sorts[n])
			}

			applies := 0
			for ; applies < len(sorts); applies++ {
				// Terraform refreshes and plans everything before it applies anything.
				var changed []int
				for i, o := range objects {
					o.state = o.p.read(o.state)
					if len(o.p.changed(o.state, o.p.plan(o.state, o.config(sorts[i], false)))) != 0 {
						changed = append(changed, i)
					}
				}
				if len(changed) == 0 {
					break
				}
				if tc.descending {
					slices.Reverse(changed)
				}
				for _, i := range changed {
					objects[i].apply(objects[i].config(sorts[i], false))
				}
			}
			if applies != tc.applies {
				t.Errorf("further applies until no plan changes anything = %d, want %d", applies, tc.applies)
			}
			run.settled(objects, sorts, []int{low, low + 1, low + 2, low + 3, low + 4})
		})
	}

	for _, tc := range []struct {
		name string
		// siblings are the sort values the context holds
		siblings []int
		want     int
	}{
		{name: "into an empty context", want: common.first},
		{name: "behind one sibling", siblings: []int{4}, want: 5},
		{name: "behind several siblings with gaps", siblings: []int{3, 10, 7}, want: 11},
		// The sibling with the highest value is the first one of the second page.
		{name: "behind more siblings than one page holds", siblings: append(pageOfInts(0, listPageSize), 1000), want: 1001},
		{name: "onto the last value below the highest one", siblings: []int{5, lifecycleSortedMax - 2}, want: lifecycleSortedMax - 1},
	} {
		t.Run("a create without a sort goes "+tc.name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, tc.siblings, nil)

			o := run.object(1)
			config := o.config(nil, false)
			planned := o.apply(config)
			if _, known := o.number(planned, "sort"); known {
				t.Errorf("planned sort is known, want it open until the apply")
			}
			if !run.listedBeforeCreate() {
				t.Errorf("requests = %v, want the siblings read before the create", run.routes())
			}
			if sent := run.sent(f.create); sent != tc.want {
				t.Errorf("create asks for the sort %d, want %d", sent, tc.want)
			}
			if moved := run.sorted.moved(); len(moved) != 0 {
				t.Errorf("the create moved siblings with the sort %v, want nobody moved", moved)
			}
			run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{tc.want})
		})
	}

	// A new object must not get the highest value the API stores: the next write that moves
	// it would fail. It must not share a value either. With a guessed value the create could
	// move the siblings. In all of these cases it is not sent and the error asks for a sort.
	for _, tc := range []struct {
		name string
		// siblings are the sort values the context holds and listed is the answer to the read
		// of them, nil for the siblings themselves
		siblings []int
		listed   lifecycleAnswer
		// details are the parts the error has to hold
		details []string
	}{
		{name: "a sibling has the value below the highest one", siblings: []int{5, lifecycleSortedMax - 1}, details: []string{"the highest sort value in use is 2147483646 and the provider places no object behind a value of 2147483646 or more"}},
		{name: "a sibling has the highest value", siblings: []int{lifecycleSortedMax, 5}, details: []string{"the highest sort value in use is 2147483647 and the provider places no object behind a value of 2147483646 or more"}},
		{name: "the read of the siblings is refused", listed: lifecycleRefusal(http.StatusForbidden, ""), details: []string{"the existing ones could not be read", wantErrorDetail(http.StatusForbidden, "")}},
		{name: "the read of the siblings fails", listed: lifecycleRefusal(http.StatusInternalServerError, "server error"), details: []string{"the existing ones could not be read", "server error"}},
	} {
		t.Run("a create without a sort is not sent when "+tc.name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, tc.siblings, func(answers map[string]lifecycleAnswer) {
				if tc.listed != nil {
					answers[f.list] = tc.listed
				}
			})

			o := run.object(1)
			resp := o.answer(context.Background(), o.config(nil, false))
			o.refused(resp, "Error placing the new "+f.what+" behind the existing ones", append(tc.details, "the configuration sets no sort", "Set sort in the configuration")...)
			if state, err := resp.NewState.Unmarshal(o.p.schema.ValueType()); err != nil || !state.IsNull() {
				t.Errorf("state = %v (%v), want none", state, err)
			}
			if routes := run.routes(); slices.Contains(routes, f.create) {
				t.Errorf("requests = %v, want no create", routes)
			}
		})
	}

	// A configured 0 is a value like any other. The client leaves a sort of 0 out of the
	// body of a cache setting and of a redirect and the API takes 0 for those.
	t.Run("a configured sort of 0 is kept", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, []int{8}, nil)

		o := run.object(1)
		planned := o.apply(o.config(0, false))
		if planned, known := o.number(planned, "sort"); !known || planned != 0 {
			t.Errorf("planned sort = %d (known = %t), want 0", planned, known)
		}
		if run.listedBeforeCreate() {
			t.Errorf("requests = %v, want no read of the siblings before the create", run.routes())
		}
		if sent := run.sent(f.create); sent != 0 {
			t.Errorf("create asks for the sort %d, want 0", sent)
		}
		run.settled([]*lifecycleSortObject{o}, []any{0}, []int{0})
	})

	// Terraform always hands the configuration to a create, so this is no path of a run. It
	// guards the code that reads the configuration: called without one, as by a test that
	// calls the create itself, it must take the sort for not configured and must not panic.
	t.Run("a create without a configuration goes behind the siblings", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, []int{4}, nil)

		r := Provider().ResourcesMap[f.resource]
		d := r.TestResourceData()
		for name, value := range f.config(1) {
			if err := d.Set(name, value); err != nil {
				t.Fatal(err)
			}
		}
		if diags := r.CreateContext(context.Background(), d, run.client); len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if sent := run.sent(f.create); !run.listedBeforeCreate() || sent != 5 {
			t.Errorf("requests = %v with the sort %d, want the siblings read and the sort 5", run.routes(), sent)
		}
	})

	// The provider does not look for a sibling with the configured value. The API moves it.
	t.Run("a configured sort a sibling has is sent as it is", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, []int{5, 6}, nil)

		o := run.create(1, 5)
		if run.listedBeforeCreate() {
			t.Errorf("requests = %v, want no read of the siblings before the create", run.routes())
		}
		if sent := run.sent(f.create); sent != 5 {
			t.Errorf("create asks for the sort %d, want 5", sent)
		}
		run.settled([]*lifecycleSortObject{o}, []any{5}, []int{5})
	})

	// A state the provider wrote while sort had a default holds that default for a
	// configuration without a sort.
	for name, moved := range map[string]bool{"the API holds the value of the state": false, "the API holds another value": true} {
		t.Run("a state with the former default and a configuration without a sort/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, nil, nil)

			o := run.create(1, f.first)
			want := f.first
			if moved {
				run.sorted.add(f.first, map[string]any{})
				want++
			}
			run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{want})
		})
	}

	t.Run("a sort that is taken out of the configuration stays", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, []int{3}, nil)

		o := run.create(1, 7)
		run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{7})
	})

	// The state can hold an older value than the API: the API moves an object when another
	// write asks for its value, in the same apply or since the last refresh. An update that
	// sent the value of the state would ask for the old place again and move the sibling
	// that has it now. The update reads the value the API holds and sends that one.
	t.Run("an update without a sort sends the value the API holds", func(t *testing.T) {
		for name, moved := range map[string]bool{"which is the one of the state": false, "which a sibling changed in the same apply": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := fixture(lifecycleSortScope())
				run := f.start(t, []int{3, 10}, nil)

				o := run.create(1, nil)
				objects, sorts, want := []*lifecycleSortObject{o}, []any{nil}, []int{11}
				if moved {
					// The sibling arrives with the value of the object, which the API moves.
					objects, sorts, want = append(objects, run.create(2, 11)), append(sorts, 11), []int{12, 11}
				}
				before := run.sorted.sorts()
				moves := len(run.sorted.moved())
				sent := len(run.routes())

				// The state of the object is the one from before the sibling.
				config := o.config(nil, true)
				if names := o.p.changed(o.state, o.p.plan(o.state, config)); !slices.Equal(names, []string{f.change}) {
					t.Fatalf("plan changes %v, want %s only", names, f.change)
				}
				resp := o.answer(context.Background(), config)
				if len(resp.Diagnostics) != 0 {
					t.Fatalf("diagnostics = %v, want none", resp.Diagnostics)
				}
				// The state after the apply can differ from the plan in the sort. Terraform takes
				// that from a provider that marks its answer like this and refuses it otherwise.
				if !resp.UnsafeToUseLegacyTypeSystem {
					t.Errorf("the answer is not marked as one whose values may differ from the plan")
				}
				o.state, o.changed = o.p.decode("apply", resp.NewState, resp.Diagnostics), true

				update := "PUT " + fmt.Sprintf(f.item, o.id())
				requests := run.requests()[sent:]
				if len(requests) != 2 || requests[0].route != f.currentRoute(o.id()) || requests[1].route != update {
					t.Fatalf("requests of the update = %v, want the read of the value on %s and the update", run.routes()[sent:], f.currentRoute(o.id()))
				}
				// A resource that finds its object in the list walks through its pages.
				if order := requests[0].query.Get("sort"); f.current == "" && order != "id:asc" {
					t.Errorf("the read of the value asks for the order %q, want id:asc", order)
				}
				if sent := run.sent(update); sent != want[0] {
					t.Errorf("update asks for the sort %d, want %d", sent, want[0])
				}
				if after := run.sorted.sorts(); fmt.Sprint(after) != fmt.Sprint(before) || len(run.sorted.moved()) != moves {
					t.Errorf("sort values after the update = %v, want the unchanged %v", after, before)
				}
				run.settled(objects, sorts, want)
			})
		}
	})

	// With the value of the state the update could move a sibling, so it is not sent. An
	// object the API no longer holds is not written at all: the next refresh drops it. The
	// API answers "does not exist" for an object that is gone and for one whose subdomain,
	// domain or tag is gone.
	for _, tc := range []struct {
		name string
		// gone tells that the object was deleted outside of Terraform. failing is the answer
		// to the read of the value otherwise.
		gone    bool
		failing lifecycleAnswer
		summary string
		parts   []string
	}{
		{
			name: "the value cannot be read", failing: lifecycleRefusal(http.StatusInternalServerError, "server error"),
			summary: "Error reading the sort value of the " + common.what, parts: []string{"the configuration sets no sort", "server error"},
		},
		{name: "the object is gone", gone: true, summary: common.what + " 1 no longer exists, run terraform plan again"},
		{name: "the API answers that it does not exist", failing: lifecycleGone, summary: common.what + " 1 no longer exists, run terraform plan again"},
	} {
		t.Run("an update without a sort is not sent when "+tc.name, func(t *testing.T) {
			t.Parallel()
			// The value is read on the route of the object or in the list the create reads too.
			var failing atomic.Bool
			f := fixture(lifecycleSortScope())
			run := f.start(t, []int{3}, func(answers map[string]lifecycleAnswer) {
				answer := answers[f.currentRoute(1)]
				answers[f.currentRoute(1)] = func(w http.ResponseWriter, r lifecycleRequest) {
					if failing.Load() {
						tc.failing(w, r)
						return
					}
					answer(w, r)
				}
			})

			o := run.create(1, nil)
			if tc.gone {
				run.sorted.drop(o.id())
			} else {
				failing.Store(true)
			}
			o.refused(o.answer(context.Background(), o.config(nil, true)), tc.summary, tc.parts...)
			if routes := run.routes(); slices.Contains(routes, "PUT "+fmt.Sprintf(f.item, o.id())) {
				t.Errorf("requests = %v, want no update", routes)
			}
		})
	}

	// A replacement is a destroy and a create with a plan of its own: the provider does not
	// get to know that the new object replaces another. Without a sort it goes behind the
	// siblings like every new object and does not take the place of the old one.
	t.Run("an object without a sort that is destroyed and created again goes behind the siblings", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, nil, nil)

		o := run.create(1, nil)
		run.sorted.add(f.first+1, map[string]any{})
		run.sorted.add(f.first+5, map[string]any{})

		none := tftypes.NewValue(o.p.schema.ValueType(), nil)
		o.state = o.p.apply(o.state, none, none)
		if !o.state.IsNull() {
			t.Fatalf("state after the destroy = %v, want none", o.state)
		}
		o.apply(o.config(nil, false))
		run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{f.first + 6})
	})

	// After a refused create the cache setting and the redirect take over an object the API
	// holds that equals the configuration. It keeps the sort it has.
	if common.equal != nil {
		t.Run("an object taken over after a refused create keeps its sort", func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, nil, func(answers map[string]lifecycleAnswer) {
				answers[f.create] = lifecycleRefusal(http.StatusBadRequest, "create refused")
			})
			run.sorted.add(4, f.equal(1))
			run.sorted.add(9, map[string]any{})

			o := run.create(1, nil)
			if id := o.id(); id != lifecycleSortedSeed {
				t.Fatalf("ID = %d, want the one of the object the API holds", id)
			}
			if sent := run.sent(f.create); !run.listedBeforeCreate() || sent != 10 {
				t.Errorf("requests = %v with the sort %d, want the siblings read and the sort 10", run.routes(), sent)
			}
			run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{4})
		})
	}

	// A create whose request went through keeps the ID of the new object also when the read
	// after it does not find the object: Terraform then holds the resource as tainted. The
	// lock was given back with the answer to the create, the read runs outside of it.
	if common.readsBack {
		t.Run("a new object without a sort that its read does not find keeps its ID", func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, []int{3}, nil)
			run.afterCreate(func(*http.Request) bool { return true }, http.StatusForbidden, "The entity does not exist.")

			o := run.object(1)
			resp := o.answer(context.Background(), o.config(nil, false))
			o.refused(resp, "created "+f.what+" 1 could not be found during read-back")
			if sent := run.sent(f.create); !run.listedBeforeCreate() || sent != 4 {
				t.Errorf("requests = %v with the sort %d, want the siblings read and the sort 4", run.routes(), sent)
			}
			state, err := resp.NewState.Unmarshal(o.p.schema.ValueType())
			if err != nil || state.IsNull() {
				t.Fatalf("state = %v (%v), want the new object kept", state, err)
			}
			if o.state = state; o.id() != 1 {
				t.Errorf("ID in the state = %d, want 1", o.id())
			}
			if !run.unlocked() {
				t.Error("the lock of the context is still held after the create")
			}
		})
	}

	// An object taken over after a refused create is not one this run created. When its
	// read fails or does not find it the create keeps no ID and nothing of the sort it asked
	// for: the object stays where it is. The search for the equal object passes here, the
	// read after it is the one that is answered with the failure.
	if common.equal != nil {
		for name, tc := range map[string]struct {
			status  int
			message string
			summary string
		}{
			"does not find": {status: http.StatusForbidden, message: "The entity does not exist.", summary: "existing " + common.what + " 1000 could not be found during read-back"},
			"cannot read":   {status: http.StatusInternalServerError, message: "server error"},
		} {
			t.Run("an object taken over without a sort that its read "+name+" keeps no ID", func(t *testing.T) {
				t.Parallel()
				f := fixture(lifecycleSortScope())
				run := f.start(t, nil, func(answers map[string]lifecycleAnswer) {
					answers[f.create] = lifecycleRefusal(http.StatusBadRequest, "create refused")
				})
				run.sorted.add(4, f.equal(1))
				run.afterCreate(func(r *http.Request) bool { return r.URL.Query().Get("search") == "" }, tc.status, tc.message)

				o := run.object(1)
				resp := o.answer(context.Background(), o.config(nil, false))
				if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Severity != tfprotov5.DiagnosticSeverityError || (tc.summary != "" && resp.Diagnostics[0].Summary != tc.summary) {
					t.Fatalf("diagnostics = %v, want one error %q", resp.Diagnostics, tc.summary)
				}
				if tc.summary == "" && !strings.Contains(resp.Diagnostics[0].Detail, tc.message) {
					t.Errorf("error = %s, want %q in it", resp.Diagnostics[0].Detail, tc.message)
				}
				if state, err := resp.NewState.Unmarshal(o.p.schema.ValueType()); err != nil || !state.IsNull() {
					t.Errorf("state = %v (%v), want none", state, err)
				}
				if !run.unlocked() {
					t.Error("the lock of the context is still held after the create")
				}
				if held := run.sorted.sorts(); held[lifecycleSortedSeed] != 4 || len(run.sorted.moved()) != 0 {
					t.Errorf("sort values at the API = %v, want the object left at 4 and nobody moved", held)
				}
			})
		}
	}

	// The timeout of a create and of an update covers the wait for the other writes to the
	// context. Its default has to leave room for a queue of them: a write that waits for
	// more than half a minute, which was the default, still gets its turn. The clock of the
	// test stands in for the wait. It only moves while nothing waits for the network, so the
	// client talks to the stand-in without one.
	t.Run("a write that waits longer than half a minute for its turn succeeds", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, []int{3}, nil)
		resource := Provider().ResourcesMap[f.resource]

		synctest.Test(t, func(t *testing.T) {
			if err := run.client.SetHTTPClient(&http.Client{Transport: lifecycleWithoutNetwork{run.api}}); err != nil {
				t.Fatal(err)
			}

			// write applies the configuration while another write holds the lock for 31 seconds.
			write := func(state *terraform.InstanceState, config map[string]any) *terraform.InstanceState {
				prior := &terraform.InstanceState{RawConfig: lifecycleRawConfig(t, resource, config)}
				if state != nil {
					prior.ID, prior.Attributes = state.ID, maps.Clone(state.Attributes)
				}
				diff, err := resource.Diff(context.Background(), prior, terraform.NewResourceConfigRaw(config), run.client)
				if err != nil || diff == nil {
					t.Fatalf("plan = %v (%v), want a change", diff, err)
				}

				unlock, waited := lockSortContext(context.Background(), f.context, f.what)
				if waited != nil {
					t.Fatal(waited)
				}
				type result struct {
					state *terraform.InstanceState
					diags diag.Diagnostics
				}
				done := make(chan result, 1)
				go func() {
					state, diags := resource.Apply(context.Background(), prior, diff, run.client)
					done <- result{state, diags}
				}()
				time.Sleep(31 * time.Second)
				unlock()

				applied := <-done
				if len(applied.diags) != 0 || applied.state == nil || applied.state.ID == "" {
					t.Fatalf("state = %v, diagnostics = %v, want the write done after the wait", applied.state, applied.diags)
				}
				return applied.state
			}

			created := write(nil, f.config(1))
			changed := f.config(1)
			changed[f.change] = f.value
			write(created, changed)
		})

		if held := run.sorted.sorts(); held[1] != 4 {
			t.Errorf("sort values at the API = %v, want the new object at 4", held)
		}
	})

	// Terraform creates siblings at the same time. Two creates that both read the highest
	// value before either is sent would ask for the same one and the second would move the
	// first, with everything behind it. The stand-in holds the read of the siblings until a
	// second one arrives, which only happens when the creates do not wait for each other.
	t.Run("creates without a sort that run at the same time get values of their own", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())

		sorted := &lifecycleSorted{absent: f.absent, stored: f.stored}
		sorted.add(4, map[string]any{})
		answers := map[string]lifecycleAnswer{f.list: sorted.list, f.create: sorted.create}
		for id := 1; id <= 2; id++ {
			answers["GET "+fmt.Sprintf(f.item, id)] = sorted.single(id)
		}
		// The answers are the ones of the fixture. The client talks to them through the hold.
		api, _ := f.client(t, answers)
		client := domainTestClient(t, lifecycleHeldTogether(api, f.list, time.Second))

		t.Run("creates", func(t *testing.T) {
			for n := 1; n <= 2; n++ {
				t.Run(strconv.Itoa(n), func(t *testing.T) {
					t.Parallel()
					run := &lifecycleSortRun{t: t, f: f, api: api, sorted: sorted, client: client}
					run.create(n, nil)
				})
			}
		})

		if moved := sorted.moved(); len(moved) != 0 {
			t.Errorf("a create moved siblings with the sort %v, want nobody moved", moved)
		}
		held := sorted.sorts()
		if got := []int{held[1], held[2]}; !slices.Equal(got, []int{5, 6}) {
			t.Errorf("sort values of the new objects = %v, want 5 and 6", got)
		}
	})

	// Every create and every update of a context waits for the one before it, with or
	// without a configured sort: its request must not land between the read and the request
	// of another one. The wait ends with the context of the write. For the create that is
	// the timeout of the resource, set to one second here. For the update it is the run,
	// which is cancelled. By then the write has neither read a value nor written anything.
	for name, sort := range map[string]any{"without a sort": nil, "with a configured sort": 7} {
		t.Run("a write that waits for its turn ends with the timeout of the resource or the run/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, []int{3}, nil)
			o := run.create(1, sort)
			other := run.object(2)
			other.timeouts = map[string]any{"create": "1s"}
			sent := len(run.routes())

			unlock, waited := lockSortContext(context.Background(), f.context, f.what)
			if waited != nil {
				t.Fatal(waited)
			}
			defer unlock()

			summary := "Error waiting for the other writes to the " + f.what + "s"
			other.refused(other.answer(context.Background(), other.config(sort, false)), summary, "still waiting for its turn", context.DeadlineExceeded.Error(), "timeouts block")

			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(200*time.Millisecond, cancel)
			resp := o.answer(ctx, o.config(sort, true))
			o.refused(resp, summary, "still waiting for its turn", context.Canceled.Error())
			if strings.Contains(resp.Diagnostics[0].Detail, "timeouts block") {
				t.Errorf("detail = %q, want no word about the timeout in a cancelled run", resp.Diagnostics[0].Detail)
			}

			if routes := run.routes()[sent:]; slices.ContainsFunc(routes, func(route string) bool {
				return route == f.list || route == f.currentRoute(o.id()) || route == f.create || strings.HasPrefix(route, "PUT ")
			}) {
				t.Errorf("requests while the context was locked = %v, want no read of a sort value and no write", routes)
			}
		})
	}

	// A write also waits for its turn in the write order of the client: no other write is sent
	// while a settings write is on its way (see orderedTransport). That wait counts against the
	// operation like the one for the context. It ends with the timeout of the timeouts block,
	// with the default timeout of the resource and with the run. A write that ends there was
	// not sent, so nothing reaches the API once the operation has failed, also not when the
	// order is free again. The order of the test is one of its own, held the way a settings
	// write holds it. The clock of the test stands in for the wait.
	for _, tc := range []struct {
		name     string
		timeouts map[string]any
		cancel   bool
	}{
		{name: "the timeout of its timeouts block", timeouts: map[string]any{schema.TimeoutCreate: "1m", schema.TimeoutUpdate: "1m"}},
		{name: "its default timeout"},
		{name: "the run", cancel: true},
	} {
		t.Run("a write that waits behind a settings write ends with "+tc.name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			// A delete asks for the user of the credentials first, see apiBaseURLGuard.
			run := f.start(t, []int{3}, func(answers map[string]lifecycleAnswer) {
				answers["GET /user/me"] = lifecycleData(map[string]any{"id": 1})
			})
			resource := Provider().ResourcesMap[f.resource]

			// limit is the time the operation has: the one of the timeouts block, else the
			// default of the resource, else the 20 minutes of the plugin SDK. The timeouts
			// block of these resources has no delete.
			limit := func(operation string) time.Duration {
				if _, set := tc.timeouts[operation]; set {
					return time.Minute
				}
				defaults := map[string]*time.Duration{schema.TimeoutCreate: resource.Timeouts.Create, schema.TimeoutUpdate: resource.Timeouts.Update, schema.TimeoutDelete: resource.Timeouts.Delete}
				if set := defaults[operation]; set != nil {
					return *set
				}
				return 20 * time.Minute
			}
			config := func(n int, changed bool) map[string]any {
				config := f.config(n)
				if changed {
					config[f.change] = f.value
				}
				if tc.timeouts != nil {
					config[schema.TimeoutsConfigKey] = tc.timeouts
				}
				return config
			}

			synctest.Test(t, func(t *testing.T) {
				order := semaphore.NewWeighted(writeOrderSlots)
				transport := &orderedTransport{next: lifecycleWithoutNetwork{run.api}, order: order, timeout: apiRequestTimeout}
				if err := run.client.SetHTTPClient(&http.Client{Transport: transport}); err != nil {
					t.Fatal(err)
				}
				writes := func() int {
					count := 0
					for _, route := range run.routes() {
						if !strings.HasPrefix(route, http.MethodGet+" ") {
							count++
						}
					}
					return count
				}

				// operate plans the operation and applies the plan, a nil configuration destroys
				// the object. With held a settings write holds the order meanwhile: the
				// operation has to fail when its time or its run ends and must not write.
				operate := func(operation string, state *terraform.InstanceState, config map[string]any, held bool) *terraform.InstanceState {
					t.Helper()
					prior, diff := state, &terraform.InstanceDiff{Destroy: true}
					if config != nil {
						prior = &terraform.InstanceState{RawConfig: lifecycleRawConfig(t, resource, config)}
						if state != nil {
							prior.ID, prior.Attributes, prior.Meta = state.ID, maps.Clone(state.Attributes), state.Meta
						}
						var err error
						diff, err = resource.Diff(context.Background(), prior, terraform.NewResourceConfigRaw(config), run.client)
						if err != nil || diff == nil {
							t.Fatalf("%s: plan = %v (%v), want a change", operation, diff, err)
						}
					}
					if !held {
						applied, diags := resource.Apply(context.Background(), prior, diff, run.client)
						if diags.HasError() || applied == nil || applied.ID == "" {
							t.Fatalf("%s: state = %v, diagnostics = %v, want the write done", operation, applied, diags)
						}
						return applied
					}

					if !order.TryAcquire(writeOrderSlots) {
						t.Fatalf("%s: the write order is not free", operation)
					}
					sent := writes()
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					done := make(chan diag.Diagnostics, 1)
					go func() {
						_, diags := resource.Apply(ctx, prior, diff, run.client)
						done <- diags
					}()

					// Just before its time ends the operation still waits for its turn.
					early, ending := limit(operation)-time.Second, context.DeadlineExceeded
					if tc.cancel {
						early, ending = 45*time.Second, context.Canceled
					}
					time.Sleep(early)
					synctest.Wait()
					select {
					case diags := <-done:
						t.Fatalf("%s: the operation ended after %v with %v, want it to wait for its turn", operation, early, diags)
					default:
					}
					if tc.cancel {
						cancel()
					} else {
						time.Sleep(2 * time.Second)
					}
					synctest.Wait()

					select {
					case diags := <-done:
						if text := fmt.Sprint(diags); !diags.HasError() || !strings.Contains(text, "it waited for other writes") || !strings.Contains(text, ending.Error()) {
							t.Errorf("%s: diagnostics = %v, want the write that waited for other writes ended with %q", operation, diags, ending)
						}
					default:
						t.Fatalf("%s: the operation did not end with %s", operation, tc.name)
					}

					// The settings write is done. A write that only gave up its answer would be
					// sent now.
					order.Release(writeOrderSlots)
					time.Sleep(time.Minute)
					synctest.Wait()
					if got := writes() - sent; got != 0 {
						t.Errorf("%s: %d writes reached the API, want none of an operation that has ended", operation, got)
					}
					if !order.TryAcquire(writeOrderSlots) {
						t.Errorf("%s: the ended write still holds its place in the write order", operation)
					} else {
						order.Release(writeOrderSlots)
					}
					return nil
				}

				created := operate(schema.TimeoutCreate, nil, config(1, false), false)
				operate(schema.TimeoutUpdate, created, config(1, true), true)
				operate(schema.TimeoutDelete, created, nil, true)
				operate(schema.TimeoutCreate, nil, config(2, false), true)
			})
		})
	}

	// The lock is held up to the answer to the create and no longer: what the create does
	// with the answer needs no lock. The stand-in holds the first request after the create,
	// which is the read of the new object. For a cache setting and a redirect it is the
	// search for an equal object after a refused create. The lock has to be free meanwhile.
	t.Run("the lock of the context is free once the create is answered", func(t *testing.T) {
		t.Parallel()
		f := fixture(lifecycleSortScope())
		run := f.start(t, nil, func(answers map[string]lifecycleAnswer) {
			if f.equal != nil {
				answers[f.create] = lifecycleRefusal(http.StatusBadRequest, "create refused")
			}
		})

		var created atomic.Bool
		arrived, release := make(chan struct{}), make(chan struct{})
		hold := sync.OnceFunc(func() {
			close(arrived)
			<-release
		})
		run.client = domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := r.Method + " " + r.URL.Path
			if f.route != nil {
				route = f.route(route)
			}
			if created.Load() {
				hold()
			}
			run.api.ServeHTTP(w, r)
			if route == f.create {
				created.Store(true)
			}
		}))

		free := make(chan bool, 1)
		go func() {
			defer close(release)
			select {
			case <-arrived:
			case <-time.After(10 * time.Second):
				free <- false
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			unlock, waited := lockSortContext(ctx, f.context, f.what)
			if waited == nil {
				unlock()
			}
			free <- waited == nil
		}()

		o := run.object(1)
		o.answer(context.Background(), o.config(7, false))
		if !<-free {
			t.Errorf("the lock was not free while the create worked on its answer, requests = %v", run.routes())
		}
	})

	// The lock is held until the write is answered. A write that gave it back before could be
	// overtaken: another one would land on the value that was just read. The stand-in tries
	// to take the lock while the request is open.
	for name, tc := range map[string]struct {
		sort   any
		update bool
	}{
		"a create without a sort":          {},
		"a create with a configured sort":  {sort: 7},
		"an update without a sort":         {update: true},
		"an update with a configured sort": {sort: 7, update: true},
	} {
		t.Run("the lock of the context is held while the write is open/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, []int{3}, nil)

			target := f.create
			if tc.update {
				target = "PUT " + fmt.Sprintf(f.item, 1)
			}
			var watching atomic.Bool
			taken := make(chan bool, 10)
			run.client = domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				route := r.Method + " " + r.URL.Path
				if f.route != nil {
					route = f.route(route)
				}
				if watching.Load() && route == target {
					ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
					defer cancel()
					unlock, waited := lockSortContext(ctx, f.context, f.what)
					if waited == nil {
						unlock()
					}
					taken <- waited == nil
				}
				run.api.ServeHTTP(w, r)
			}))

			o := run.object(1)
			if tc.update {
				o.apply(o.config(tc.sort, false))
			}
			watching.Store(true)

			if resp := o.answer(context.Background(), o.config(tc.sort, tc.update)); len(resp.Diagnostics) != 0 {
				t.Fatalf("diagnostics = %v", resp.Diagnostics)
			}
			if len(taken) != 1 {
				t.Fatalf("%d writes were sent, want one", len(taken))
			}
			if <-taken {
				t.Error("the lock of the context was free while the write was open")
			}
			if !run.unlocked() {
				t.Error("the lock of the context is still held after the write")
			}
		})
	}

	// A read a write needs while it holds the lock ends with the context. One that is still
	// open then is given up, nothing is written and the lock is free for the next write. The
	// context ends when the read has arrived.
	for name, tc := range map[string]struct {
		update    bool
		cancelled bool
	}{
		"the read of the siblings at the timeout":             {},
		"the read of the siblings in a cancelled run":         {cancelled: true},
		"the read of the value of the API at the timeout":     {update: true},
		"the read of the value of the API in a cancelled run": {update: true, cancelled: true},
	} {
		t.Run("a read that is open when the context ends is given up/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, []int{3}, nil)

			target, write, summary := f.list, f.create, "Error placing the new "+f.what+" behind the existing ones"
			if tc.update {
				target, write, summary = f.currentRoute(1), "PUT "+fmt.Sprintf(f.item, 1), "Error reading the sort value of the "+f.what
			}
			ctx, end := lifecycleEnding(tc.cancelled)
			defer end()
			var holding atomic.Bool
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			defer free()
			// Without the context the request would stay open until this gives it up.
			defer time.AfterFunc(10*time.Second, free).Stop()
			run.client = domainTestClient(t, lifecycleHeldOpen(run.api, func(route string) bool {
				if f.route != nil {
					route = f.route(route)
				}
				if !holding.Load() || route != target {
					return false
				}
				end()
				return true
			}, release))

			o := run.object(1)
			if tc.update {
				o.apply(o.config(nil, false))
			}
			sent := len(run.routes())
			holding.Store(true)

			started := time.Now()
			resp := o.answer(ctx, o.config(nil, tc.update))
			if tc.cancelled {
				o.refused(resp, summary, context.Canceled.Error())
			} else {
				o.refused(resp, summary, context.DeadlineExceeded.Error(), "timeouts block")
			}
			// The advice to configure a sort is for a read that failed. The timeout is none of
			// the reasons of a cancelled run.
			detail := resp.Diagnostics[0].Detail
			if strings.Contains(detail, "Set sort") || (tc.cancelled && strings.Contains(detail, "timeouts block")) {
				t.Errorf("detail = %q, want no advice that does not help", detail)
			}
			if waited := time.Since(started); waited > 5*time.Second {
				t.Errorf("the write returned after %s, want it to end with its context", waited)
			}
			if !run.unlocked() {
				t.Error("the lock of the context is still held")
			}
			free()
			if routes := run.routes()[sent:]; slices.Contains(routes, write) {
				t.Errorf("requests = %v, want no write after the read that was given up", routes)
			}
		})
	}

	// A write that is sent is finished, whatever happens to the context. Its timeout also
	// covers the wait for the lock. A request the client gave up could still be stored by the
	// API: the object would then exist without a state and the next apply would create it a
	// second time. The context ends when the write has arrived and the stand-in answers it
	// a moment later, when a client that follows the context would be gone.
	for name, tc := range map[string]struct {
		sort      any
		update    bool
		cancelled bool
	}{
		"a create without a sort at the timeout":             {},
		"a create with a configured sort in a cancelled run": {sort: 7, cancelled: true},
		"an update without a sort in a cancelled run":        {update: true, cancelled: true},
		"an update with a configured sort at the timeout":    {sort: 7, update: true},
	} {
		t.Run("a write that is open when the context ends is finished/"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(lifecycleSortScope())
			run := f.start(t, []int{3}, nil)

			target := f.create
			if tc.update {
				target = "PUT " + fmt.Sprintf(f.item, 1)
			}
			ctx, end := lifecycleEnding(tc.cancelled)
			defer end()
			var holding atomic.Bool
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			defer free()
			run.client = domainTestClient(t, lifecycleHeldOpen(run.api, func(route string) bool {
				if f.route != nil {
					route = f.route(route)
				}
				if !holding.Load() || route != target {
					return false
				}
				end()
				time.AfterFunc(300*time.Millisecond, free)
				return true
			}, release))

			o := run.object(1)
			if tc.update {
				o.apply(o.config(tc.sort, false))
			}
			holding.Store(true)

			resp := o.answer(ctx, o.config(tc.sort, tc.update))
			if ctx.Err() == nil {
				t.Fatal("the write was answered before its context ended")
			}
			if len(resp.Diagnostics) != 0 {
				t.Fatalf("diagnostics = %v, want the write finished", resp.Diagnostics)
			}
			o.state, o.changed = o.p.decode("apply", resp.NewState, resp.Diagnostics), tc.update
			if o.state.IsNull() || o.id() != 1 {
				t.Fatalf("state = %v, want the object 1", o.state)
			}
			if !run.unlocked() {
				t.Error("the lock of the context is still held after the write")
			}

			want := 4
			if tc.sort != nil {
				want = tc.sort.(int)
			}
			run.settled([]*lifecycleSortObject{o}, []any{tc.sort}, []int{want})
		})
	}
}

// lifecycleSortSubdomainCases runs the cases that depend on the subdomain of the objects
// for a fixture whose context is a subdomain of its own. Its domain is looked up by the
// name of the subdomain, the stand-in knows example.com with the ID 1 and www.example.com.
func lifecycleSortSubdomainCases(t *testing.T, f lifecycleSortFixture) {
	t.Helper()

	t.Run("a create without a sort goes behind the siblings of its subdomain", func(t *testing.T) {
		t.Parallel()
		run := f.start(t, []int{3, 10, 7}, nil)

		o := run.create(1, nil)
		if !run.listedBeforeCreate() {
			t.Errorf("requests = %v, want the siblings read before the create", run.routes())
		}
		if sent := run.sent(f.create); sent != 11 {
			t.Errorf("create asks for the sort %d, want 11", sent)
		}

		sent := len(run.routes())
		o.apply(o.config(nil, true))
		o.changed = true
		update := "PUT " + fmt.Sprintf(f.item, o.id())
		if routes := run.routes()[sent:]; !slices.Equal(routes, []string{f.currentRoute(o.id()), update}) {
			t.Errorf("requests of the update = %v, want the read of the value on %s and the update", routes, f.currentRoute(o.id()))
		}
		if sent := run.sent(update); sent != 11 || len(run.sorted.moved()) != 0 {
			t.Errorf("update asks for the sort %d and moved %v, want 11 and nobody moved", sent, run.sorted.moved())
		}
		run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{11})
	})

	// The lock of the subdomain is the one the resource takes, whatever the notation.
	t.Run("a create waits for the writes to its subdomain", func(t *testing.T) {
		t.Parallel()
		run := f.start(t, nil, nil)
		o := run.object(1)

		unlock, waited := lockSortContext(context.Background(), f.context, f.what)
		if waited != nil {
			t.Fatal(waited)
		}
		defer unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		o.refused(o.answer(ctx, o.config(nil, false)), "Error waiting for the other writes to the "+f.what+"s")
		if routes := run.routes(); slices.Contains(routes, f.list) || slices.Contains(routes, f.create) {
			t.Errorf("requests = %v, want neither the read of the siblings nor the create", routes)
		}
	})
}

// TestSortContext pins the names of the sort contexts and their locks. Objects that the API
// sorts together have one name and one lock, all others must not wait for each other.
func TestSortContext(t *testing.T) {
	t.Parallel()

	t.Run("names", func(t *testing.T) {
		t.Parallel()
		subdomain := subdomainSortContext("redirect", 1, "www.example.com")
		for name, other := range map[string]string{
			"upper case":             subdomainSortContext("redirect", 1, "WWW.Example.com"),
			"trailing dot":           subdomainSortContext("redirect", 1, "www.example.com."),
			"general level by ID":    subdomainSortContext("redirect", 1, "ALL-1"),
			"another subdomain":      subdomainSortContext("redirect", 1, "shop.example.com"),
			"another domain":         subdomainSortContext("redirect", 2, "www.example.com"),
			"another kind":           subdomainSortContext("cache_setting", 1, "www.example.com"),
			"a tag with the same ID": tagSortContext("redirect", 1),
		} {
			if same, want := other == subdomain, name == "upper case" || name == "trailing dot"; same != want {
				t.Errorf("%s: context %q, same as %q: %t, want %t", name, other, subdomain, same, want)
			}
		}

		general := subdomainSortContext("waf_rule", 1, "ALL-1")
		for name, other := range map[string]string{
			"with a trailing dot":       subdomainSortContext("waf_rule", 1, "ALL-1."),
			"with leading zeros":        subdomainSortContext("waf_rule", 1, "ALL-0001"),
			"by the name of the domain": subdomainSortContext("waf_rule", 1, "ALL:example.com"),
			"of another domain":         subdomainSortContext("waf_rule", 2, "ALL-2"),
		} {
			if same, want := other == general, name != "of another domain"; same != want {
				t.Errorf("general level %s: context %q, same as %q: %t, want %t", name, other, general, same, want)
			}
		}

		if a, b := tagSortContext("tag_waf_rule", 3), tagSortContext("tag_waf_rule", 4); a == b || a != tagSortContext("tag_waf_rule", 3) {
			t.Errorf("tag contexts %q and %q, want one per tag", a, b)
		}
	})

	t.Run("locks", func(t *testing.T) {
		t.Parallel()
		held, other := "test/"+t.Name()+"/held", "test/"+t.Name()+"/other"

		unlock, waited := lockSortContext(context.Background(), held, "object")
		if waited != nil {
			t.Fatal(waited)
		}

		// Another context does not wait.
		free, waited := lockSortContext(context.Background(), other, "object")
		if waited != nil {
			t.Fatalf("the lock of another context waited: %v", waited)
		}
		free()

		// The same context waits until the context of the caller ends.
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, waited := lockSortContext(ctx, held, "object"); len(waited) != 1 || waited[0].Severity != diag.Error || !strings.Contains(waited[0].Detail, context.DeadlineExceeded.Error()) {
			t.Fatalf("the lock of a held context: %v, want the error of the wait", waited)
		}

		// A caller whose context has ended never gets a lock, also when it is free. It leaves
		// the lock free.
		ended, end := context.WithCancel(context.Background())
		end()
		for range 100 {
			if _, waited := lockSortContext(ended, other, "object"); waited == nil {
				t.Fatal("a caller whose context has ended got the lock")
			}
		}
		if free, waited = lockSortContext(context.Background(), other, "object"); waited != nil {
			t.Fatalf("the lock is held by a caller whose context has ended: %v", waited)
		}
		free()

		// A lock that is given back twice lets one caller in and not two.
		unlock()
		unlock()
		again, waited := lockSortContext(context.Background(), held, "object")
		if waited != nil {
			t.Fatal(waited)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, waited := lockSortContext(ctx, held, "object"); waited == nil {
			t.Error("the lock was given to a second caller")
		}
		again()
	})
}

// TestSortErrorAdvice pins the advice of the errors of a placement. The end of the operation
// points to the timeout, also when the rate limiter of the client gave up before it. A failed
// read and a single request that timed out point to the configuration.
func TestSortErrorAdvice(t *testing.T) {
	t.Parallel()

	ended, end := context.WithCancel(context.Background())
	end()
	late, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()

	for _, tc := range []struct {
		name               string
		ctx                context.Context
		err                error
		timeout, configure bool
	}{
		{name: "a failed read", ctx: context.Background(), err: errors.New("server error"), configure: true},
		{name: "a request that timed out", ctx: context.Background(), err: fmt.Errorf("Client.Timeout exceeded: %w", context.DeadlineExceeded), configure: true},
		{name: "the timeout of the resource", ctx: late, err: context.DeadlineExceeded, timeout: true},
		{name: "the rate limiter before the timeout", ctx: context.Background(), err: fmt.Errorf("%s: %w", myrasec.ErrorMsgRateLimitReached, context.DeadlineExceeded), timeout: true},
		{name: "a cancelled run", ctx: ended, err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			placing, reading := sortPlacementError(tc.ctx, "redirect", tc.err)[0].Detail, sortReadError(tc.ctx, "redirect", 7, tc.err)[0].Detail
			if strings.Contains(placing, "timeouts block") != tc.timeout || strings.Contains(placing, "Set sort") != tc.configure {
				t.Errorf("detail of the create = %q", placing)
			}
			if strings.Contains(reading, "timeouts block") != tc.timeout || strings.Contains(reading, "Set sort") {
				t.Errorf("detail of the update = %q", reading)
			}
		})
	}
}

// containsAll reports whether the text holds every part.
func containsAll(text string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(text, part) {
			return false
		}
	}
	return true
}
