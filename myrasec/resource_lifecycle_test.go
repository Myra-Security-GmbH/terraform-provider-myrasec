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
