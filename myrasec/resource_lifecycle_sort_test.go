package myrasec

import (
	"context"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// lifecycleSorted stands in for the objects of one sort context of the API: the cache
// settings, the redirects or the WAF rules of one subdomain or the WAF rules of one tag.
// Like the API it keeps their sort values apart. A new object and an object whose sort
// changes get the value the write asks for. When another object of the context has that
// value, every other object with that value or a higher one is moved up by one first. The
// API does not move anything for a value nobody has and for the highest value it stores.
//
// It does not check the version of an update and its dates never change.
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
// value.
func (s *lifecycleSorted) place(row map[string]any, sort int) {
	used := false
	for _, other := range s.rows {
		if other["id"] != row["id"] && other["sort"] == sort {
			used = true
		}
	}
	if used && sort < lifecycleSortedMax {
		s.moving = append(s.moving, sort)
		for _, other := range s.rows {
			if other["id"] != row["id"] && other["sort"].(int) >= sort {
				other["sort"] = other["sort"].(int) + 1
			}
		}
	}
	row["sort"] = sort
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
	s.created++
	row := s.stored(s.created, r.body)
	row["id"] = s.created
	s.place(row, sort)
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
		s.rows[at] = row
		// The API only looks at the siblings when the value changes.
		if sort != row["sort"] {
			s.place(row, sort)
		}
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
	// single object of it, with %d for its ID: the object is read and updated on item and
	// deleted on removal.
	list, create, item, removal string
	// filter holds the query parameters the read of the siblings needs to get the objects
	// of the context and no others
	filter map[string]string
	// client starts the stand-in with the answers of the context and with what the resource
	// asks besides
	client func(*testing.T, map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API)
	// routes returns the route of every recorded request the way list and create name them
	routes func(*lifecycleAPI) []string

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
	for _, id := range []int{1, 2, 3, 4, lifecycleSortedSeed} {
		answers["GET "+fmt.Sprintf(f.item, id)] = sorted.single(id)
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
		if names := o.p.changed(o.state, o.p.plan(o.state, o.config(sorts[i], false))); len(names) != 0 {
			run.t.Errorf("object %d: the plan after the refresh changes %v, want nothing", o.n, names)
		}
		if sort, known := o.number(o.state, "sort"); !known || sort != want[i] || held[o.id()] != want[i] {
			run.t.Errorf("object %d: sort = %d in the state (known = %t) and %d at the API, want %d", o.n, sort, known, held[o.id()], want[i])
		}
	}
}

// sent returns the sort the last request to the route asked for.
func (run *lifecycleSortRun) sent(route string) int {
	run.t.Helper()

	routes := run.f.routes(run.api)
	for i, recorded := range slices.Backward(routes) {
		if recorded != route {
			continue
		}
		run.api.mu.Lock()
		body := run.api.requests[i].body
		run.api.mu.Unlock()
		if sort, sent := body["sort"].(float64); sent {
			return int(sort)
		}
		if run.f.absent < 0 {
			run.t.Fatalf("the request to %s holds no sort: %v", route, body)
		}
		return run.f.absent
	}
	run.t.Fatalf("no request to %s, got %v", route, routes)
	return 0
}

// listedBeforeCreate reports whether the siblings were read before the first create was
// sent, with the filter that selects the context.
func (run *lifecycleSortRun) listedBeforeCreate() bool {
	routes := run.f.routes(run.api)
	list, create := slices.Index(routes, run.f.list), slices.Index(routes, run.f.create)
	if list < 0 || (create >= 0 && list > create) {
		return false
	}

	run.api.mu.Lock()
	query := run.api.requests[list].query
	run.api.mu.Unlock()
	for name, value := range run.f.filter {
		if query.Get(name) != value {
			run.t.Errorf("the read of the siblings asks for %s = %q, want %q", name, query.Get(name), value)
		}
	}
	return true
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

// lifecycleSortCases pins what a resource does with the sort of its objects. The API keeps
// the value unique among the objects of a context: a write that asks for a value in use
// moves the object that has it and every one behind it. An object without a configured sort
// must therefore never ask for a fixed value. It is created behind the objects the context
// has and keeps the value the API holds for it.
func lifecycleSortCases(t *testing.T, f lifecycleSortFixture) {
	t.Helper()
	low := f.first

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
	// too. The plans of those set them back once. How many plans do so is not asserted.
	t.Run("a sibling created onto the value of an object without a sort settles with one more apply", func(t *testing.T) {
		t.Parallel()
		run := f.start(t, nil, nil)

		sorts := []any{low, nil, low + 2}
		objects := make([]*lifecycleSortObject, len(sorts))
		for _, n := range []int{1, 2, 0} {
			objects[n] = run.create(n, sorts[n])
		}
		for i, o := range objects {
			o.state = o.p.read(o.state)
			if config := o.config(sorts[i], false); len(o.p.changed(o.state, o.p.plan(o.state, config))) != 0 {
				o.apply(config)
			}
		}

		run.settled(objects, sorts, []int{low, low + 1, low + 2})
	})

	for _, tc := range []struct {
		name string
		// siblings are the sort values the context holds
		siblings []int
		want     int
	}{
		{name: "into an empty context", want: f.first},
		{name: "behind one sibling", siblings: []int{4}, want: 5},
		{name: "behind several siblings with gaps", siblings: []int{3, 10, 7}, want: 11},
		// The sibling with the highest value is the first one of the second page.
		{name: "behind more siblings than one page holds", siblings: append(pageOfInts(0, listPageSize), 1000), want: 1001},
		// The API stores no higher value and moves nobody for a write that asks for this one.
		{name: "next to a sibling with the highest value", siblings: []int{5, lifecycleSortedMax}, want: lifecycleSortedMax},
	} {
		t.Run("a create without a sort goes "+tc.name, func(t *testing.T) {
			t.Parallel()
			run := f.start(t, tc.siblings, nil)

			o := run.object(1)
			config := o.config(nil, false)
			planned := o.apply(config)
			if _, known := o.number(planned, "sort"); known {
				t.Errorf("planned sort is known, want it open until the apply")
			}
			if !run.listedBeforeCreate() {
				t.Errorf("requests = %v, want the siblings read before the create", run.f.routes(run.api))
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

	// A configured 0 is a value like any other. The client leaves a sort of 0 out of the
	// body of a cache setting and of a redirect and the API takes 0 for those.
	t.Run("a configured sort of 0 is kept", func(t *testing.T) {
		t.Parallel()
		run := f.start(t, []int{8}, nil)

		o := run.object(1)
		planned := o.apply(o.config(0, false))
		if planned, known := o.number(planned, "sort"); !known || planned != 0 {
			t.Errorf("planned sort = %d (known = %t), want 0", planned, known)
		}
		if run.listedBeforeCreate() {
			t.Errorf("requests = %v, want no read of the siblings before the create", run.f.routes(run.api))
		}
		if sent := run.sent(f.create); sent != 0 {
			t.Errorf("create asks for the sort %d, want 0", sent)
		}
		run.settled([]*lifecycleSortObject{o}, []any{0}, []int{0})
	})

	// Terraform always hands the configuration to a create. Without one no sort is set.
	t.Run("a create without a configuration goes behind the siblings", func(t *testing.T) {
		t.Parallel()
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
			t.Errorf("requests = %v with the sort %d, want the siblings read and the sort 5", run.f.routes(run.api), sent)
		}
	})

	// The provider does not look for a sibling with the configured value. The API moves it.
	t.Run("a configured sort a sibling has is sent as it is", func(t *testing.T) {
		t.Parallel()
		run := f.start(t, []int{5, 6}, nil)

		o := run.create(1, 5)
		if run.listedBeforeCreate() {
			t.Errorf("requests = %v, want no read of the siblings before the create", run.f.routes(run.api))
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
		run := f.start(t, []int{3}, nil)

		o := run.create(1, 7)
		run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{7})
	})

	t.Run("an update of an object without a sort sends the stored one", func(t *testing.T) {
		t.Parallel()
		run := f.start(t, []int{3, 10}, nil)

		o := run.create(1, nil)
		before := run.sorted.sorts()
		config := o.config(nil, true)
		planned := o.p.plan(o.state, config)
		if names := o.p.changed(o.state, planned); !slices.Equal(names, []string{f.change}) {
			t.Fatalf("plan changes %v, want %s only", names, f.change)
		}
		o.state = o.p.apply(o.state, planned, config)

		update := "PUT " + fmt.Sprintf(f.item, o.id())
		if sent := run.sent(update); sent != 11 {
			t.Errorf("update asks for the sort %d, want the stored 11", sent)
		}
		if after := run.sorted.sorts(); fmt.Sprint(after) != fmt.Sprint(before) || len(run.sorted.moved()) != 0 {
			t.Errorf("sort values after the update = %v, want the unchanged %v", after, before)
		}
		if names := o.p.changed(o.state, o.p.plan(o.state, config)); len(names) != 0 {
			t.Errorf("the plan after the update changes %v, want nothing", names)
		}
	})

	// A new object replaces the old one: without a sort it goes behind the siblings again
	// and does not take the place of the old one.
	t.Run("a replacement without a sort goes behind the siblings", func(t *testing.T) {
		t.Parallel()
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

	// With a guessed value the create could move the siblings, so it is not sent.
	for _, tc := range []apiErrorCase{
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("a create without a sort fails when the siblings cannot be read/"+tc.name, func(t *testing.T) {
			t.Parallel()
			run := f.start(t, nil, func(answers map[string]lifecycleAnswer) {
				answers[f.list] = lifecycleRefusal(tc.status, tc.message)
			})

			o := run.object(1)
			config := o.config(nil, false)
			resp, err := o.p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
				TypeName: o.p.name, PriorState: o.p.encode(o.state), PlannedState: o.p.encode(o.p.plan(o.state, config)), Config: o.p.encode(config), PlannedPrivate: o.p.private,
			})
			if err != nil {
				t.Fatal(err)
			}
			summary := "Error reading the sort values of the existing " + f.what + "s"
			if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Severity != tfprotov5.DiagnosticSeverityError || resp.Diagnostics[0].Summary != summary {
				t.Fatalf("diagnostics = %v, want one error %q", resp.Diagnostics, summary)
			}
			if detail := resp.Diagnostics[0].Detail; !containsAll(detail, "the configuration sets no sort", wantErrorDetail(tc.status, tc.message)) {
				t.Errorf("error = %s, want the reason and the answer of the API in it", detail)
			}
			if state, err := resp.NewState.Unmarshal(o.p.schema.ValueType()); err != nil || !state.IsNull() {
				t.Errorf("state = %v (%v), want none", state, err)
			}
			if routes := run.f.routes(run.api); slices.Contains(routes, f.create) {
				t.Errorf("requests = %v, want no create", routes)
			}
		})
	}

	// After a refused create the cache setting and the redirect take over an object the API
	// holds that equals the configuration. It keeps the sort it has.
	if f.equal != nil {
		t.Run("an object taken over after a refused create keeps its sort", func(t *testing.T) {
			t.Parallel()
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
				t.Errorf("requests = %v with the sort %d, want the siblings read and the sort 10", run.f.routes(run.api), sent)
			}
			run.settled([]*lifecycleSortObject{o}, []any{nil}, []int{4})
		})
	}

	// Terraform creates siblings at the same time. Two creates that both read the highest
	// value before either is sent would ask for the same one and the second would move the
	// first, with everything behind it. The stand-in holds the read of the siblings until a
	// second one arrives, which only happens when the creates do not wait for each other.
	t.Run("creates without a sort that run at the same time get values of their own", func(t *testing.T) {
		t.Parallel()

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
