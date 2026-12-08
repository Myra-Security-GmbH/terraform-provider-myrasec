package myrasec

import (
	"context"
	"maps"
	"net/http"
	"reflect"
	"slices"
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

// apiBaseURLUser is the request of the guard: the user of the credentials.
const apiBaseURLUser = apiKeyUser

// know marks the base URL of the client as known, like a probe the API answered with the
// user of the credentials.
func (g *apiBaseURLGuard) know(client *myrasec.API) {
	stored, _ := g.probes.LoadOrStore(client, &apiBaseURLProbe{})
	probe := stored.(*apiBaseURLProbe)

	probe.mu.Lock()
	defer probe.mu.Unlock()
	probe.verdict = apiBaseURLKnown
}

// apiBaseURLAnswer is an answer to the request for the user of the credentials with what it
// says about the base URL.
type apiBaseURLAnswer struct {
	name    string
	answer  lifecycleAnswer
	verdict apiBaseURLVerdict
}

// apiBaseURLAnswers returns the answers the guard has to tell apart. The API answers a route
// it does not know with "does not exist". A host that is no API at all may answer every path
// with a 404. The API refuses a request only for a route it knows: it looks for the route
// before it looks at the credentials. A server error and a lost connection say nothing.
func apiBaseURLAnswers() []apiBaseURLAnswer {
	return []apiBaseURLAnswer{
		{name: "the user", answer: lifecycleData(map[string]any{"id": 12, "login": "user@example.com"}), verdict: apiBaseURLKnown},
		{name: "does not exist", answer: lifecycleGone, verdict: apiBaseURLUnknown},
		{name: "HTTP not found", answer: lifecycleRefusal(http.StatusNotFound, ""), verdict: apiBaseURLUnknown},
		{name: "unauthorized", answer: lifecycleRefusal(http.StatusUnauthorized, ""), verdict: apiBaseURLKnown},
		{name: "forbidden without body", answer: lifecycleRefusal(http.StatusForbidden, ""), verdict: apiBaseURLKnown},
		{name: "forbidden with another message", answer: lifecycleRefusal(http.StatusForbidden, "access denied"), verdict: apiBaseURLKnown},
		{name: "server error", answer: lifecycleRefusal(http.StatusInternalServerError, "server error")},
		{name: "lost connection", answer: lifecycleLostConnection},
	}
}

// apiBaseURLWantError checks that the diagnostics are the one error of the guard.
func apiBaseURLWantError(t *testing.T, diags diag.Diagnostics) {
	t.Helper()
	lifecycleWantError(t, diags, apiBaseURLUnknownSummary, "api_base_url")
	for _, part := range []string{"user of the credentials", "does not exist", "Nothing was removed from the state"} {
		if !strings.Contains(diags[0].Detail, part) {
			t.Errorf("detail = %q, want %q in it", diags[0].Detail, part)
		}
	}
}

// apiBaseURLTemplate returns the maintenance template resource of a new provider, with the
// guard around its read, its delete and its import.
func apiBaseURLTemplate() *schema.Resource {
	return Provider().ResourcesMap["myrasec_maintenance_template"]
}

// TestAPIBaseURLGuardRead pins the guard around a read that drops the resource, because the
// list of its domain answers "does not exist" or because the list does not hold it. The
// read asks for the user of the credentials before the drop goes through. An API that does
// not know that user either does not know the base URL: the read ends with an error and the
// state stays as it was. With every other answer the resource is dropped as before.
func TestAPIBaseURLGuardRead(t *testing.T) {
	t.Parallel()

	other := maintenanceTemplateCrudJSON(map[string]any{"id": 3, "name": "other"})

	for name, listed := range map[string]lifecycleAnswer{"the list does not exist": lifecycleGone, "the template is not listed": lifecycleData(other)} {
		for _, tc := range apiBaseURLAnswers() {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudList: listed, apiBaseURLUser: tc.answer})

				state, diags := apiBaseURLTemplate().RefreshWithoutUpgrade(context.Background(), maintenanceTemplateCrudState(nil), client)
				if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudList, apiBaseURLUser}; !slices.Equal(got, want) {
					t.Errorf("requests = %v, want %v", got, want)
				}
				if tc.verdict == apiBaseURLUnknown {
					apiBaseURLWantError(t, diags)
					if want := maintenanceTemplateCrudState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
						t.Errorf("state = %v, want the unchanged %v", state, want.Attributes)
					}
					return
				}
				if len(diags) != 1 || diags[0].Severity != diag.Warning || state != nil {
					t.Errorf("state = %v, diagnostics = %v, want no state and the warning of the read", state, diags)
				}
			})
		}
	}
}

// TestAPIBaseURLGuardFailedRead pins the guard around a read that fails: it asks for the user
// of the credentials as well. With an unknown base URL the error of the guard comes first and
// the read's own error after it. With every other answer the read returns what it returned.
// The state stays as it was in every case.
func TestAPIBaseURLGuardFailedRead(t *testing.T) {
	t.Parallel()

	for _, tc := range apiBaseURLAnswers() {
		t.Run("the list answers with a server error/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
				maintenanceTemplateCrudList: lifecycleRefusal(http.StatusInternalServerError, "server error"),
				apiBaseURLUser:              tc.answer,
			})

			state, diags := apiBaseURLTemplate().RefreshWithoutUpgrade(context.Background(), maintenanceTemplateCrudState(nil), client)
			if got, want := lifecycleRoutesWithoutLookups(api), []string{maintenanceTemplateCrudList, apiBaseURLUser}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
			if state == nil || state.ID != "9" {
				t.Errorf("state = %v, want the template 9", state)
			}
			if tc.verdict == apiBaseURLUnknown {
				if len(diags) != 2 {
					t.Fatalf("diagnostics = %v, want the error of the guard and the one of the read", diags)
				}
				apiBaseURLWantError(t, diags[:1])
				diags = diags[1:]
			}
			lifecycleWantError(t, diags, "Error loading maintenance template", "server error")
		})
	}

	// No read of the provider clears the ID and fails. If one did, the resource would keep
	// its ID with an unknown base URL and the read would stay as it is with a known one.
	for _, tc := range apiBaseURLAnswers()[:2] {
		t.Run("a read that clears the ID and fails/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{apiBaseURLUser: tc.answer})
			read := (&apiBaseURLGuard{}).read(func(_ context.Context, d *schema.ResourceData, _ any) diag.Diagnostics {
				d.SetId("")
				return diag.Errorf("the read failed")
			})

			d := apiBaseURLTemplate().Data(maintenanceTemplateCrudState(nil))
			diags := read(context.Background(), d, client)
			wantID := ""
			if tc.verdict == apiBaseURLUnknown {
				if len(diags) != 2 {
					t.Fatalf("diagnostics = %v, want the error of the guard and the one of the read", diags)
				}
				apiBaseURLWantError(t, diags[:1])
				diags, wantID = diags[1:], "9"
			}
			lifecycleWantError(t, diags, "the read failed", "")
			if d.Id() != wantID {
				t.Errorf("ID after the read = %q, want %q", d.Id(), wantID)
			}
		})
	}
}

// TestAPIBaseURLGuardDelete pins the guard around a destroy: it asks for the user of the
// credentials first. With an unknown base URL the delete is not sent and the state keeps the
// resource. With every other answer the destroy runs as before.
func TestAPIBaseURLGuardDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range apiBaseURLAnswers() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudDelete: lifecycleData(), apiBaseURLUser: tc.answer})

			state, diags := lifecycleApply(t, apiBaseURLTemplate(), client, maintenanceTemplateCrudState(nil), nil)
			if tc.verdict == apiBaseURLUnknown {
				apiBaseURLWantError(t, diags)
				if state == nil || state.ID != "9" {
					t.Errorf("state = %v, want the template 9", state)
				}
				if got, want := api.routes(), []string{apiBaseURLUser}; !slices.Equal(got, want) {
					t.Errorf("requests = %v, want %v and no delete", got, want)
				}
				return
			}
			if len(diags) != 0 || state != nil {
				t.Errorf("state = %v, diagnostics = %v, want the template deleted", state, diags)
			}
			if got, want := api.routes(), []string{apiBaseURLUser, maintenanceTemplateCrudDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestAPIBaseURLGuardAsksNothingInARunThatWorks pins what the guard costs: nothing as long
// as no resource is dropped, none is destroyed and no read or import fails. The stand-in has
// no answer for the user of the credentials and fails the test for a request to it.
func TestAPIBaseURLGuardAsksNothingInARunThatWorks(t *testing.T) {
	t.Parallel()

	t.Run("a read that finds the template", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleData(maintenanceTemplateCrudJSON(nil))})

		state, diags := apiBaseURLTemplate().RefreshWithoutUpgrade(context.Background(), maintenanceTemplateCrudState(nil), client)
		if len(diags) != 0 || state == nil || state.ID != "9" {
			t.Errorf("state = %v, diagnostics = %v, want the template 9", state, diags)
		}
	})

	t.Run("a create and an update", func(t *testing.T) {
		t.Parallel()
		renamed := maintenanceTemplateCrudJSON(map[string]any{"name": "Closed"})
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
			maintenanceTemplateCrudCreate:           lifecycleData(maintenanceTemplateCrudJSON(nil)),
			maintenanceTemplateCrudList:             lifecycleData(maintenanceTemplateCrudJSON(nil)),
			"PUT /domain/1/maintenance-templates/9": lifecycleData(renamed),
		})

		config := map[string]any{"domain_name": "example.com", "name": "Back soon", "content": maintenanceTemplateCrudPage}
		state, diags := lifecycleApply(t, apiBaseURLTemplate(), client, nil, config)
		if len(diags) != 0 || state == nil {
			t.Fatalf("create: state = %v, diagnostics = %v", state, diags)
		}
		config["name"] = "Closed"
		state, diags = lifecycleApply(t, apiBaseURLTemplate(), client, state, config)
		if len(diags) != 0 || state == nil || state.Attributes["name"] != "Closed" {
			t.Errorf("update: state = %v, diagnostics = %v, want the renamed template", state, diags)
		}
	})

	t.Run("a read of a resource without an ID", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, nil)
		read := (&apiBaseURLGuard{}).read(func(context.Context, *schema.ResourceData, any) diag.Diagnostics { return nil })

		d := apiBaseURLTemplate().Data(nil)
		if diags := read(context.Background(), d, client); len(diags) != 0 || d.Id() != "" {
			t.Errorf("ID after the read = %q, diagnostics = %v, want neither", d.Id(), diags)
		}
	})

	// An import that works asks for nothing but the template.
	t.Run("an import", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleData(maintenanceTemplateCrudJSON(nil))})

		states, err := lifecycleImport(t, apiBaseURLTemplate(), client, "example.com:9")
		if err != nil || len(states) != 1 {
			t.Errorf("imported = %v, error = %v, want the template", states, err)
		}
	})
}

// TestAPIBaseURLGuardWithoutAClient pins that the guard makes no statement and sends nothing
// when the provider holds no client.
func TestAPIBaseURLGuardWithoutAClient(t *testing.T) {
	t.Parallel()

	for name, meta := range map[string]any{"nothing": nil, "an empty client": (*myrasec.API)(nil), "something else": "client"} {
		if verdict := (&apiBaseURLGuard{}).check(context.Background(), meta); verdict != apiBaseURLNoStatement {
			t.Errorf("%s: verdict = %v, want no statement", name, verdict)
		}
	}
}

// apiBaseURLBlockedUser answers the request for the user of the credentials when the test
// lets it: asked is closed with the first request and the answer waits for release.
type apiBaseURLBlockedUser struct {
	answer  lifecycleAnswer
	once    sync.Once
	asked   chan struct{}
	release chan struct{}
}

func newAPIBaseURLBlockedUser(answer lifecycleAnswer) *apiBaseURLBlockedUser {
	return &apiBaseURLBlockedUser{answer: answer, asked: make(chan struct{}), release: make(chan struct{})}
}

func (b *apiBaseURLBlockedUser) serve(w http.ResponseWriter, r lifecycleRequest) {
	b.once.Do(func() { close(b.asked) })
	<-b.release
	b.answer(w, r)
}

// apiBaseURLObservedContext tells the test when it is asked for its end. A caller of the
// guard does that when it sends the request for the user of the credentials and when it
// starts to wait for the request of another caller.
type apiBaseURLObservedContext struct {
	context.Context
	once sync.Once
	seen func()
}

func (c *apiBaseURLObservedContext) Done() <-chan struct{} {
	c.once.Do(c.seen)

	return c.Context.Done()
}

// TestAPIBaseURLGuardAsksOnce pins that the user of the credentials is asked for once per
// client: by the first of many callers that arrive together and never again once the API has
// made a statement about the base URL. A refusal of the request is such a statement. An
// answer that says nothing is not remembered.
func TestAPIBaseURLGuardAsksOnce(t *testing.T) {
	t.Parallel()

	for _, tc := range apiBaseURLAnswers() {
		if !slices.Contains([]string{"the user", "does not exist", "server error"}, tc.name) {
			continue
		}
		t.Run("twenty reads that drop at the same moment/"+tc.name, func(t *testing.T) {
			t.Parallel()
			user := newAPIBaseURLBlockedUser(tc.answer)
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{apiBaseURLUser: user.serve})
			// This read drops the resource without a request of its own, so the guard is
			// the only one that asks the context of a reader for its end.
			read := (&apiBaseURLGuard{}).read(func(_ context.Context, d *schema.ResourceData, _ any) diag.Diagnostics {
				d.SetId("")
				return nil
			})
			template := apiBaseURLTemplate()

			const readers = 20
			type result struct {
				id    string
				diags diag.Diagnostics
			}
			var arrived sync.WaitGroup
			arrived.Add(readers)
			results := make(chan result)
			for range readers {
				go func() {
					d := template.Data(maintenanceTemplateCrudState(nil))
					diags := read(&apiBaseURLObservedContext{Context: context.Background(), seen: arrived.Done}, d, client)
					results <- result{id: d.Id(), diags: diags}
				}()
			}
			// Every reader has sent the request or waits for the reader that did.
			arrived.Wait()
			<-user.asked
			close(user.release)

			for range readers {
				got := <-results
				if tc.verdict == apiBaseURLUnknown {
					apiBaseURLWantError(t, got.diags)
					if got.id != "9" {
						t.Errorf("ID after the read = %q, want the template 9 kept", got.id)
					}
					continue
				}
				if len(got.diags) != 0 || got.id != "" {
					t.Errorf("ID after the read = %q, diagnostics = %v, want the template dropped", got.id, got.diags)
				}
			}
			if got, want := api.routes(), []string{apiBaseURLUser}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// A caller that arrives while the request is on its way waits for its answer, but not
	// longer than its own context allows.
	t.Run("a waiting caller gives up with its context", func(t *testing.T) {
		t.Parallel()
		user := newAPIBaseURLBlockedUser(apiBaseURLAnswers()[1].answer)
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{apiBaseURLUser: user.serve})
		guard := &apiBaseURLGuard{}

		first := make(chan apiBaseURLVerdict)
		go func() { first <- guard.check(context.Background(), client) }()
		<-user.asked

		ended, cancel := context.WithCancel(context.Background())
		cancel()
		if verdict := guard.check(ended, client); verdict != apiBaseURLNoStatement {
			t.Errorf("verdict of the caller whose context ended = %v, want no statement", verdict)
		}

		close(user.release)
		if verdict := <-first; verdict != apiBaseURLUnknown {
			t.Errorf("verdict of the first caller = %v, want the unknown base URL", verdict)
		}
		if got, want := api.routes(), []string{apiBaseURLUser}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	// The caller that sent the request gives up with its own context. That is no answer for
	// a caller that waited for it and whose context goes on: it asks again.
	t.Run("a waiting caller asks again when the asking one gave up", func(t *testing.T) {
		t.Parallel()
		user := newAPIBaseURLBlockedUser(apiBaseURLAnswers()[1].answer)
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{apiBaseURLUser: user.serve})
		guard := &apiBaseURLGuard{}

		asking, giveUp := context.WithCancel(context.Background())
		defer giveUp()
		first := make(chan apiBaseURLVerdict)
		go func() { first <- guard.check(asking, client) }()
		<-user.asked

		waiting := make(chan struct{})
		second := make(chan apiBaseURLVerdict)
		go func() {
			second <- guard.check(&apiBaseURLObservedContext{Context: context.Background(), seen: func() { close(waiting) }}, client)
		}()
		<-waiting
		giveUp()
		if verdict := <-first; verdict != apiBaseURLNoStatement {
			t.Errorf("verdict of the caller that gave up = %v, want no statement", verdict)
		}

		close(user.release)
		if verdict := <-second; verdict != apiBaseURLUnknown {
			t.Errorf("verdict of the caller that waited = %v, want the unknown base URL", verdict)
		}
		if got, want := api.routes(), []string{apiBaseURLUser, apiBaseURLUser}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	for _, tc := range apiBaseURLAnswers() {
		switch tc.verdict {
		// The user and a refusal are remembered: a read that drops asks, the read that fails
		// after it and the destroys of the same client do not.
		case apiBaseURLKnown:
			t.Run("a known base URL is remembered/"+tc.name, func(t *testing.T) {
				t.Parallel()
				template := apiBaseURLTemplate()
				api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
					maintenanceTemplateCrudList:   lifecycleInTurn(lifecycleGone, lifecycleRefusal(http.StatusInternalServerError, "server error")),
					maintenanceTemplateCrudDelete: lifecycleData(),
					apiBaseURLUser:                tc.answer,
				})

				if state, diags := template.RefreshWithoutUpgrade(context.Background(), maintenanceTemplateCrudState(nil), client); state != nil || diags.HasError() {
					t.Fatalf("read: state = %v, diagnostics = %v, want the template dropped", state, diags)
				}
				_, diags := template.RefreshWithoutUpgrade(context.Background(), maintenanceTemplateCrudState(nil), client)
				lifecycleWantError(t, diags, "Error loading maintenance template", "server error")
				for range 2 {
					if state, diags := lifecycleApply(t, template, client, maintenanceTemplateCrudState(nil), nil); state != nil || len(diags) != 0 {
						t.Fatalf("destroy: state = %v, diagnostics = %v, want the template deleted", state, diags)
					}
				}
				want := []string{maintenanceTemplateCrudList, apiBaseURLUser, maintenanceTemplateCrudList, maintenanceTemplateCrudDelete, maintenanceTemplateCrudDelete}
				if got := lifecycleRoutesWithoutLookups(api); !slices.Equal(got, want) {
					t.Errorf("requests = %v, want %v", got, want)
				}
			})

		// A server error and a lost connection are not remembered: the read that fails and
		// the first destroy both ask. The second destroy gets the user and is the last to ask.
		case apiBaseURLNoStatement:
			t.Run("an answer that says nothing is not remembered/"+tc.name, func(t *testing.T) {
				t.Parallel()
				template := apiBaseURLTemplate()
				api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{
					maintenanceTemplateCrudList:   lifecycleRefusal(http.StatusInternalServerError, "server error"),
					maintenanceTemplateCrudDelete: lifecycleData(),
					apiBaseURLUser:                lifecycleInTurn(tc.answer, tc.answer, apiBaseURLAnswers()[0].answer),
				})

				_, diags := template.RefreshWithoutUpgrade(context.Background(), maintenanceTemplateCrudState(nil), client)
				lifecycleWantError(t, diags, "Error loading maintenance template", "server error")
				for range 3 {
					if state, diags := lifecycleApply(t, template, client, maintenanceTemplateCrudState(nil), nil); state != nil || len(diags) != 0 {
						t.Fatalf("destroy: state = %v, diagnostics = %v, want the template deleted", state, diags)
					}
				}
				want := []string{
					maintenanceTemplateCrudList, apiBaseURLUser,
					apiBaseURLUser, maintenanceTemplateCrudDelete,
					apiBaseURLUser, maintenanceTemplateCrudDelete,
					maintenanceTemplateCrudDelete,
				}
				if got := lifecycleRoutesWithoutLookups(api); !slices.Equal(got, want) {
					t.Errorf("requests = %v, want %v", got, want)
				}
			})
		}
	}

	t.Run("every client is asked for itself", func(t *testing.T) {
		t.Parallel()
		template := apiBaseURLTemplate()

		for range 2 {
			api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudDelete: lifecycleData(), apiBaseURLUser: apiBaseURLAnswers()[0].answer})
			if state, diags := lifecycleApply(t, template, client, maintenanceTemplateCrudState(nil), nil); state != nil || len(diags) != 0 {
				t.Fatalf("destroy: state = %v, diagnostics = %v, want the template deleted", state, diags)
			}
			if got, want := lifecycleRoutesWithoutLookups(api), []string{apiBaseURLUser, maintenanceTemplateCrudDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		}
	})

	t.Run("an unknown base URL is remembered", func(t *testing.T) {
		t.Parallel()
		template := apiBaseURLTemplate()
		api, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{apiBaseURLUser: lifecycleGone})

		for range 2 {
			_, diags := lifecycleApply(t, template, client, maintenanceTemplateCrudState(nil), nil)
			apiBaseURLWantError(t, diags)
		}
		if got, want := api.routes(), []string{apiBaseURLUser}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})
}

// apiBaseURLUnknownAPI stands in for an API the base URL of the client does not lead to. It
// answers every request the way the API answers a route it does not know and records them.
type apiBaseURLUnknownAPI struct {
	mu       sync.Mutex
	requests []string
}

func (a *apiBaseURLUnknownAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)
	a.mu.Unlock()

	accessError(w, http.StatusForbidden, "The entity does not exist.")
}

func (a *apiBaseURLUnknownAPI) sent() []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.requests)
}

// TestAPIBaseURLGuardCoversEveryResource pins that no resource of the provider is left out
// of the guard, also one that is added later.
func TestAPIBaseURLGuardCoversEveryResource(t *testing.T) {
	t.Parallel()

	code := func(function any) uintptr { return reflect.ValueOf(function).Pointer() }
	guard := &apiBaseURLGuard{}
	read, remove, imported := code(guard.read(nil)), code(guard.delete(nil)), code(guard.importer(nil))

	for name, resource := range Provider().ResourcesMap {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The guard wraps ReadContext, DeleteContext and the StateContext of the importer.
			// Every other form of a read, a delete or an import would run past it. So would
			// Exists, which drops a resource before its read is called.
			if resource.Read != nil || resource.ReadWithoutTimeout != nil || resource.Delete != nil || resource.DeleteWithoutTimeout != nil ||
				resource.Exists != nil || (resource.Importer != nil && resource.Importer.State != nil) {
				t.Error("the resource has a read, a delete, an import or an Exists in a form the guard does not wrap")
			}
			if resource.ReadContext == nil || code(resource.ReadContext) != read {
				t.Error("ReadContext is not wrapped by the guard")
			}
			if resource.DeleteContext == nil || code(resource.DeleteContext) != remove {
				t.Error("DeleteContext is not wrapped by the guard")
			}
			if resource.Importer != nil && (resource.Importer.StateContext == nil || code(resource.Importer.StateContext) != imported) {
				t.Error("the import is not wrapped by the guard")
			}

			// The destroy of every resource asks for the user first and sends nothing else
			// to an API that does not know the base URL.
			api := &apiBaseURLUnknownAPI{}
			state := &terraform.InstanceState{ID: "1", Attributes: map[string]string{"id": "1"}}
			after, diags := lifecycleApply(t, resource, domainTestClient(t, api), state, nil)
			apiBaseURLWantError(t, diags)
			if after == nil || after.ID != "1" {
				t.Errorf("state = %v, want the resource kept", after)
			}
			if got, want := api.sent(), []string{apiBaseURLUser}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestAPIBaseURLGuardImport pins the import. The importers look the object up themselves
// and report one they do not find as missing. With an unknown base URL that is not the
// reason: the import ends with the error of the guard and its own error after it.
func TestAPIBaseURLGuardImport(t *testing.T) {
	t.Parallel()

	other := maintenanceTemplateCrudJSON(map[string]any{"id": 3, "name": "other"})

	t.Run("the API does not know the base URL", func(t *testing.T) {
		t.Parallel()
		api := &apiBaseURLUnknownAPI{}

		states, err := lifecycleImport(t, apiBaseURLTemplate(), domainTestClient(t, api), "example.com:9")
		if err == nil {
			t.Fatal("the import worked, want the unknown base URL reported")
		}
		guard, own := strings.Index(err.Error(), apiBaseURLUnknownSummary+": "+apiBaseURLUnknownDetail), strings.Index(err.Error(), "Error fetching domain for given domain name")
		if guard != 0 || own <= guard {
			t.Errorf("error = %v, want the unknown base URL first and the error of the import after it", err)
		}
		if len(states) != 0 {
			t.Errorf("imported = %v, want nothing", states)
		}
		if got := api.sent(); !slices.Contains(got, apiBaseURLUser) {
			t.Errorf("requests = %v, want the request for the user among them", got)
		}
	})

	for _, tc := range apiBaseURLAnswers() {
		if tc.verdict == apiBaseURLUnknown {
			continue
		}
		t.Run("a template that is not listed/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleLookupClient(t, map[string]lifecycleAnswer{maintenanceTemplateCrudList: lifecycleData(other), apiBaseURLUser: tc.answer})

			const want = "unable to find maintenance template for domain [example.com] with ID = [9]"
			states, err := lifecycleImport(t, apiBaseURLTemplate(), client, "example.com:9")
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want one that holds %q", err, want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v, want nothing", states)
			}
		})
	}
}

// TestAPIBaseURLGuardOverTheProtocol runs a provider against an API that answers every
// request with "does not exist", which is what a wrong path in api_base_url looks like. A
// refresh of resources of several types reports the base URL for each and hands Terraform no
// new state, so the prior one stays. A read that fails on its own reports the base URL
// first. A destroy deletes nothing. The settings are imported without a request, their first
// read ends the same way. All of it asks for the user of the credentials once.
func TestAPIBaseURLGuardOverTheProtocol(t *testing.T) {
	t.Parallel()

	api := &apiBaseURLUnknownAPI{}
	provider := Provider()
	provider.SetMeta(domainTestClient(t, api))
	server := schema.NewGRPCProviderServer(provider)
	schemas, err := server.GetProviderSchema(context.Background(), &tfprotov5.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("reading the provider schema failed: %v", err)
	}
	resource := func(name string) *protocolResource {
		return &protocolResource{t: t, server: server, name: name, schema: schemas.ResourceSchemas[name]}
	}
	states := map[string]map[string]any{
		"myrasec_tag":                  {"id": "21", "name": "Shop cache", "type": "CACHE"},
		"myrasec_dns_record":           {"id": "5", "domain_name": "example.com", "domain_id": 1, "name": "www.example.com", "record_type": "A", "value": "192.0.2.10", "ttl": 300},
		"myrasec_ip_filter":            {"id": "7", "subdomain_name": "www.example.com", "domain_id": 1, "type": "BLACKLIST", "value": "192.0.2.10/32"},
		"myrasec_maintenance_template": {"id": "9", "domain_name": "example.com", "domain_id": 1, "name": "Back soon"},
		"myrasec_waitingroom":          {"id": "7", "name": "Checkout"},
		"myrasec_settings":             {"id": "1", "subdomain_name": "ALL-1"},
	}
	for name, values := range states {
		p := resource(name)
		resp, err := server.ReadResource(context.Background(), &tfprotov5.ReadResourceRequest{TypeName: name, CurrentState: p.encode(p.object(values))})
		if err != nil {
			t.Fatalf("the read of %s failed: %v", name, err)
		}
		lifecycleWantProtocolError(t, resp.Diagnostics, apiBaseURLUnknownSummary)
		if resp.NewState != nil {
			t.Errorf("read of %s: a new state came back with the error, want none so that Terraform keeps the prior one", name)
		}
	}

	// The settings of a subdomain look for its domain first and fail when the API does not
	// find it. That error follows the one of the guard.
	settings := resource("myrasec_settings")
	failed, err := server.ReadResource(context.Background(), &tfprotov5.ReadResourceRequest{
		TypeName: settings.name, CurrentState: settings.encode(settings.object(map[string]any{"id": "www.example.com", "subdomain_name": "www.example.com"})),
	})
	if err != nil {
		t.Fatalf("the read of the settings of a subdomain failed: %v", err)
	}
	if len(failed.Diagnostics) != 2 {
		t.Fatalf("diagnostics of a read that fails = %v, want the error of the guard and the one of the read", failed.Diagnostics)
	}
	lifecycleWantProtocolError(t, failed.Diagnostics[:1], apiBaseURLUnknownSummary)
	lifecycleWantProtocolError(t, failed.Diagnostics[1:], "Error fetching domain for given subdomain name")
	if failed.NewState != nil {
		t.Error("read that fails: a new state came back with the errors, want none")
	}

	tag := resource("myrasec_tag")
	none := tftypes.NewValue(tag.schema.ValueType(), nil)
	// The SDK answers a destroy with a null state also when it failed, so the error and the
	// requests are all there is to check.
	_, diagnostics := lifecycleApplyAnswer(t, tag, tag.object(states["myrasec_tag"]), none, none)
	lifecycleWantProtocolError(t, diagnostics, apiBaseURLUnknownSummary)

	imported, err := server.ImportResourceState(context.Background(), &tfprotov5.ImportResourceStateRequest{TypeName: "myrasec_settings", ID: "ALL-1"})
	if err != nil || len(imported.Diagnostics) != 0 || len(imported.ImportedResources) != 1 {
		t.Fatalf("import of the settings: %v, diagnostics = %v, resources = %v", err, imported.Diagnostics, imported.ImportedResources)
	}
	read, err := server.ReadResource(context.Background(), &tfprotov5.ReadResourceRequest{
		TypeName: "myrasec_settings", CurrentState: imported.ImportedResources[0].State, Private: imported.ImportedResources[0].Private,
	})
	if err != nil {
		t.Fatalf("the read after the import failed: %v", err)
	}
	lifecycleWantProtocolError(t, read.Diagnostics, apiBaseURLUnknownSummary)

	sent := api.sent()
	if asked := len(slices.DeleteFunc(slices.Clone(sent), func(request string) bool { return request != apiBaseURLUser })); asked != 1 {
		t.Errorf("requests = %v, want the user of the credentials asked for once", sent)
	}
	if slices.ContainsFunc(sent, func(request string) bool { return !strings.HasPrefix(request, http.MethodGet+" ") }) {
		t.Errorf("requests = %v, want nothing but reads", sent)
	}
}
