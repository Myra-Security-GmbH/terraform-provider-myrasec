package myrasec

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// lifecycleRequest is a request the stand-in received.
type lifecycleRequest struct {
	// route is the method and the path, for example "GET /waiting-room/7"
	route string
	query url.Values
	// body is the JSON body, nil for a request without one
	body map[string]any
}

// lifecycleAnswer writes the answer to a request.
type lifecycleAnswer func(w http.ResponseWriter, r lifecycleRequest)

// lifecycleAPI stands in for the API in the tests of the create, read, update, delete and
// import of a resource. It records every request and answers it with the answer registered
// for its route. A request to another route fails the test.
type lifecycleAPI struct {
	t        *testing.T
	mu       sync.Mutex
	answers  map[string]lifecycleAnswer
	requests []lifecycleRequest
}

func (a *lifecycleAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()

	request := lifecycleRequest{route: r.Method + " " + r.URL.Path, query: r.URL.Query()}
	if r.Method != http.MethodGet {
		request.body = accessRequest(a.t, r)
	}
	a.requests = append(a.requests, request)

	answer, ok := a.answers[request.route]
	if !ok {
		a.t.Errorf("unexpected request: %s", request.route)
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	answer(w, request)
}

// routes returns the routes of the recorded requests in their order.
func (a *lifecycleAPI) routes() []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	routes := make([]string, len(a.requests))
	for i, request := range a.requests {
		routes[i] = request.route
	}
	return routes
}

// last returns the last recorded request to the route.
func (a *lifecycleAPI) last(route string) lifecycleRequest {
	a.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, request := range slices.Backward(a.requests) {
		if request.route == route {
			return request
		}
	}
	a.t.Fatalf("no request to %s, got %v", route, a.requests)
	return lifecycleRequest{}
}

// lifecycleClient starts the stand-in with the passed answers and returns it with a client
// that talks to it.
func lifecycleClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	api := &lifecycleAPI{t: t, answers: answers}
	return api, domainTestClient(t, api)
}

// lifecycleData answers with the rows as the data of the API.
func lifecycleData(rows ...map[string]any) lifecycleAnswer {
	return func(w http.ResponseWriter, _ lifecycleRequest) {
		data := make([]any, len(rows))
		for i, row := range rows {
			data[i] = row
		}
		accessResponse(w, data)
	}
}

// lifecyclePages answers a list request with the page of the rows the request asks for.
func lifecyclePages(rows []map[string]any) lifecycleAnswer {
	return func(w http.ResponseWriter, r lifecycleRequest) {
		size, _ := strconv.Atoi(r.query.Get("pageSize"))
		page, _ := strconv.Atoi(r.query.Get("page"))
		start := min((max(page, 1)-1)*size, len(rows))
		lifecycleData(rows[start:min(start+size, len(rows))]...)(w, r)
	}
}

// lifecycleRefusal answers with the status and the violation message. The API denies access
// with an empty body, an empty message models that.
func lifecycleRefusal(status int, message string) lifecycleAnswer {
	return func(w http.ResponseWriter, _ lifecycleRequest) {
		if message == "" {
			w.WriteHeader(status)
			return
		}
		accessError(w, status, message)
	}
}

// lifecycleText renders a JSON object with sorted keys for a comparison.
func lifecycleText(t *testing.T, object map[string]any) string {
	t.Helper()
	text, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// lifecycleApply plans the configuration against the state and applies the plan, like a
// terraform apply without the refresh. A nil configuration destroys the resource.
func lifecycleApply(t *testing.T, r *schema.Resource, client *myrasec.API, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceState, diag.Diagnostics) {
	t.Helper()
	if config == nil {
		return r.Apply(context.Background(), state, &terraform.InstanceDiff{Destroy: true}, client)
	}

	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil {
		t.Fatal("the plan holds no change to apply")
	}
	return r.Apply(context.Background(), state, diff, client)
}

// lifecyclePlan plans the configuration against the state. It returns the attributes the
// plan changes and those of them that force a new resource.
func lifecyclePlan(t *testing.T, r *schema.Resource, state *terraform.InstanceState, config map[string]any) (changed, replacing []string) {
	t.Helper()
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil {
		return nil, nil
	}

	for _, name := range slices.Sorted(maps.Keys(diff.Attributes)) {
		changed = append(changed, name)
		if diff.Attributes[name].RequiresNew {
			replacing = append(replacing, name)
		}
	}
	return changed, replacing
}

// lifecycleImport runs the importer of the resource for the ID and returns the imported
// states.
func lifecycleImport(t *testing.T, r *schema.Resource, client *myrasec.API, id string) ([]*terraform.InstanceState, error) {
	t.Helper()
	d := r.TestResourceData()
	d.SetId(id)

	imported, err := r.Importer.StateContext(context.Background(), d, client)
	states := make([]*terraform.InstanceState, len(imported))
	for i, data := range imported {
		states[i] = data.State()
	}
	return states, err
}

// lifecycleWantError checks that diags is a single error with the summary whose detail
// holds the text.
func lifecycleWantError(t *testing.T, diags diag.Diagnostics, summary, detail string) {
	t.Helper()
	if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != summary || !strings.Contains(diags[0].Detail, detail) {
		t.Fatalf("diagnostics = %v, want one error %q that holds %q", diags, summary, detail)
	}
}

// lifecycleDeleted answers a delete like the API: 204 without a body.
func lifecycleDeleted(w http.ResponseWriter, _ lifecycleRequest) {
	w.WriteHeader(http.StatusNoContent)
}

// The routes on which the provider and the API client find the domain of a name. The
// provider knows a domain and a subdomain by their name and the API by the ID of the domain.
const (
	lifecycleDomainList          = "GET /domains"
	lifecycleSubdomainList       = "GET /subdomains"
	lifecycleDomainSubdomainList = "GET /domain/1/subdomains"
)

// lifecycleDomains answers the domain list with those of the passed domains the search of
// the request finds, see domainFound. A domain is a row with its "id" and its "name".
func lifecycleDomains(domains ...map[string]any) lifecycleAnswer {
	return func(w http.ResponseWriter, r lifecycleRequest) {
		found := []map[string]any{}
		for _, domain := range domains {
			if domainFound(domain, r.query.Get("search")) {
				found = append(found, domain)
			}
		}
		lifecycleData(found...)(w, r)
	}
}

// lifecycleSubdomains answers a subdomain list with those of the passed subdomains the
// search of the request finds, see subdomainFound and subdomainRow.
func lifecycleSubdomains(subdomains ...map[string]any) lifecycleAnswer {
	return func(w http.ResponseWriter, r lifecycleRequest) {
		found := []map[string]any{}
		for _, subdomain := range subdomains {
			if subdomainFound(subdomain, r.query.Get("search")) {
				found = append(found, subdomain)
			}
		}
		lifecycleData(found...)(w, r)
	}
}

// lifecycleLookupClient is lifecycleClient for a resource that belongs to a domain or to a
// subdomain. Unless the answers say otherwise the stand-in knows the domain example.com
// with the ID 1 and its subdomain www.example.com on the lookup routes.
func lifecycleLookupClient(t *testing.T, answers map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API) {
	t.Helper()
	if answers == nil {
		answers = map[string]lifecycleAnswer{}
	}

	subdomains := lifecycleSubdomains(subdomainRow(11, "www.example.com", "example.com", false))
	for route, answer := range map[string]lifecycleAnswer{
		lifecycleDomainList:          lifecycleDomains(map[string]any{"id": 1, "name": "example.com"}),
		lifecycleSubdomainList:       subdomains,
		lifecycleDomainSubdomainList: subdomains,
	} {
		if _, ok := answers[route]; !ok {
			answers[route] = answer
		}
	}
	return lifecycleClient(t, answers)
}

// lifecycleLookup reports whether the route is one of the lookup routes.
func lifecycleLookup(route string) bool {
	return route == lifecycleDomainList || route == lifecycleSubdomainList || route == lifecycleDomainSubdomainList
}

// lifecycleRoutesWithoutLookups returns the routes of the recorded requests without the
// lookups of the domain. How often and in which order the provider and the API client ask
// for the domain is not compared.
func lifecycleRoutesWithoutLookups(api *lifecycleAPI) []string {
	return slices.DeleteFunc(api.routes(), lifecycleLookup)
}

// lifecycleLookedUp reports whether the stand-in was asked for the domain on a lookup route.
func lifecycleLookedUp(api *lifecycleAPI) bool {
	return slices.ContainsFunc(api.routes(), lifecycleLookup)
}

// lifecyclePlanWith plans the configuration against the state like lifecyclePlan, for a
// resource whose plan reads from the API. It returns the attributes the plan changes and
// the error of the plan.
func lifecyclePlanWith(t *testing.T, r *schema.Resource, client *myrasec.API, state *terraform.InstanceState, config map[string]any) ([]string, error) {
	t.Helper()
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
	if err != nil || diff == nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(diff.Attributes)), nil
}

// lifecycleSettings answers the read of the settings of a domain like the API: with the
// settings themselves, without the envelope of the other answers.
func lifecycleSettings(settings map[string]any) lifecycleAnswer {
	return func(w http.ResponseWriter, _ lifecycleRequest) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(settings)
	}
}

// lifecycleAttributes returns the attributes of a state in a form that can be compared
// without the hash of a set element: a list, a set or a block is one attribute that holds
// its sorted values, joined by commas. An attribute without a value is left out, the SDK
// writes it as an empty one or not at all.
func lifecycleAttributes(state *terraform.InstanceState) map[string]string {
	if state == nil {
		return nil
	}

	attributes := map[string]string{}
	collections := map[string][]string{}
	for name, value := range state.Attributes {
		collection, element, nested := strings.Cut(name, ".")
		switch {
		case !nested:
			if value != "" {
				attributes[name] = value
			}
		case element != "#":
			collections[collection] = append(collections[collection], value)
		}
	}
	for collection, values := range collections {
		slices.Sort(values)
		attributes[collection] = strings.Join(values, ",")
	}
	return attributes
}

// lifecycleGone answers like the API for an object that does not exist. The API answers
// every route below a domain or a tag that no longer exists the same way.
func lifecycleGone(w http.ResponseWriter, r lifecycleRequest) {
	lifecycleRefusal(http.StatusForbidden, "The entity does not exist.")(w, r)
}

// lifecycleLostConnection closes the connection without an answer.
func lifecycleLostConnection(http.ResponseWriter, lifecycleRequest) {
	panic(http.ErrAbortHandler)
}

// lifecycleInTurn answers the first request to a route with the first answer, the next one
// with the second and so on. Every further request gets the last answer.
func lifecycleInTurn(answers ...lifecycleAnswer) lifecycleAnswer {
	requests := 0
	return func(w http.ResponseWriter, r lifecycleRequest) {
		answer := answers[min(requests, len(answers)-1)]
		requests++
		answer(w, r)
	}
}

// lifecycleApplyAnswer applies a plan over the protocol like protocolResource.apply and
// returns what Terraform gets for it, also when the apply fails: the diagnostics and the new
// state, which is null when the provider returns none.
func lifecycleApplyAnswer(t *testing.T, p *protocolResource, prior, planned, config tftypes.Value) (tftypes.Value, []*tfprotov5.Diagnostic) {
	t.Helper()

	resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName:       p.name,
		PriorState:     p.encode(prior),
		PlannedState:   p.encode(planned),
		Config:         p.encode(config),
		PlannedPrivate: p.private,
	})
	if err != nil {
		t.Fatalf("the apply of %s failed: %v", p.name, err)
	}
	state, err := resp.NewState.Unmarshal(p.schema.ValueType())
	if err != nil {
		t.Fatalf("decoding the answer to the apply of %s failed: %v", p.name, err)
	}

	return state, resp.Diagnostics
}

// lifecycleWantProtocolError checks that the diagnostics of a step over the protocol are a
// single error with the summary.
func lifecycleWantProtocolError(t *testing.T, diagnostics []*tfprotov5.Diagnostic, summary string) {
	t.Helper()
	if len(diagnostics) != 1 || diagnostics[0].Severity != tfprotov5.DiagnosticSeverityError || diagnostics[0].Summary != summary {
		t.Fatalf("diagnostics = %v, want one error %q", diagnostics, summary)
	}
}

// lifecycleReadRequest is a request the read of a resource sends: a name for the test, the
// route and the summary of the error the read reports when the request fails.
type lifecycleReadRequest struct {
	name    string
	route   string
	summary string
}

// lifecycleGoneRead refreshes the state once for every request of the read and every answer
// of readErrorCases to it, the other requests are answered by found. An object the API
// answers "does not exist" for is gone, alone or with the domain or the tag it belongs to:
// the refresh ends without an error, with one warning and without the state. Every other
// answer and a lost connection are reported with the summary of the request and keep the
// state as it is.
func lifecycleGoneRead(
	t *testing.T,
	resource func() *schema.Resource,
	start func(*testing.T, map[string]lifecycleAnswer) (*lifecycleAPI, *myrasec.API),
	state func() *terraform.InstanceState,
	found func() map[string]lifecycleAnswer,
	requests ...lifecycleReadRequest,
) {
	t.Helper()

	type failure struct {
		name    string
		answer  lifecycleAnswer
		detail  string
		removed bool
	}
	// The text of a lost connection depends on the moment it is lost and is not compared.
	failures := []failure{{name: "lost connection", answer: lifecycleLostConnection}}
	for _, tc := range readErrorCases {
		failures = append(failures, failure{name: tc.name, answer: lifecycleRefusal(tc.status, tc.message), detail: wantErrorDetail(tc.status, tc.message), removed: tc.removed})
	}

	for _, request := range requests {
		for _, tc := range failures {
			t.Run(request.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				answers := found()
				answers[request.route] = tc.answer
				_, client := start(t, answers)

				refreshed, diags := resource().RefreshWithoutUpgrade(context.Background(), state(), client)
				if tc.removed {
					if len(diags) != 1 || diags[0].Severity != diag.Warning || refreshed != nil {
						t.Fatalf("state = %v, diagnostics = %v, want no state and one warning", refreshed, diags)
					}
					return
				}
				lifecycleWantError(t, diags, request.summary, tc.detail)
				if want := state(); refreshed == nil || !maps.Equal(refreshed.Attributes, want.Attributes) {
					t.Errorf("state after the error = %v, want the unchanged %v", refreshed, want.Attributes)
				}
			})
		}
	}
}
