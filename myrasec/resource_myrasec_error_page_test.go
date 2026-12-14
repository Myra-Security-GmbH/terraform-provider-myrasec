package myrasec

import (
	"context"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	errorPageSubdomain = "www.example.com"
	errorPageContent   = "<html><body><h1>Error 500</h1></body></html>"

	// The routes of the error pages of the domain 1. The API saves and deletes an error page
	// by its subdomain and error code, so these routes carry no ID.
	errorPageList   = "GET /domain/1/errorpages"
	errorPageSingle = "GET /domain/1/errorpages/5"
	errorPageSave   = "POST /domain/1/errorpages"
	errorPageDelete = "DELETE /domain/1/errorpages"
)

// errorPageJSON is the error page 5 the way the API returns it for a single page. The API
// writes the offset of a date without the colon.
func errorPageJSON(overrides map[string]any) map[string]any {
	page := map[string]any{
		"id": 5, "errorCode": 500, "subDomainName": errorPageSubdomain, "content": errorPageContent,
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(page, overrides)
	return page
}

// errorPageListed is a row of the list. The list leaves out the content, it is read with
// the single page. The tests answer a save with such a row as well: the state is never
// taken from the answer to a save.
func errorPageListed(overrides map[string]any) map[string]any {
	page := errorPageJSON(overrides)
	delete(page, "content")
	return page
}

// errorPageSelection is the body of a save or a delete: the content and the subdomain and
// error code it is for. A delete sends no content.
func errorPageSelection(subdomain string, code int, content string) map[string]any {
	body := map[string]any{"selection": map[string]any{subdomain: map[string]any{strconv.Itoa(code): true}}}
	if content != "" {
		body["pageContent"] = content
	}
	return body
}

// errorPageState is the state a read of errorPageJSON writes: the dates in RFC3339, the hash
// of the content in place of the content and the ID of the domain.
func errorPageState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "5", "subdomain_name": errorPageSubdomain, "error_code": "500", "domain_id": "1",
		"content": "", "content_hash": createContentHash(errorPageContent),
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

func errorPageConfig(overrides map[string]any) map[string]any {
	config := map[string]any{"subdomain_name": errorPageSubdomain, "error_code": 500, "content": errorPageContent}
	maps.Copy(config, overrides)
	return config
}

// errorPageDomainLookup adds the answers to the lookup of the domain 1 of the subdomain.
func errorPageDomainLookup(answers map[string]lifecycleAnswer) map[string]lifecycleAnswer {
	vhost := map[string]any{"id": 42, "label": errorPageSubdomain, "value": errorPageSubdomain + ".", "domainName": "example.com"}
	answers["GET /subdomains"] = lifecycleData(vhost)
	answers["GET /domains"] = lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"})
	answers["GET /domain/1/subdomains"] = lifecycleData(vhost)
	return answers
}

// TestErrorPageCreateOverTheProtocol creates an error page the way Terraform does. The
// domain of the subdomain is looked up and the page is saved for the subdomain and the
// error code. The state holds the hash of the content in place of the content, so the next
// plan is empty, also when the subdomain is written in another notation.
func TestErrorPageCreateOverTheProtocol(t *testing.T) {
	t.Parallel()

	api, client := lifecycleClient(t, errorPageDomainLookup(map[string]lifecycleAnswer{
		errorPageSave:   lifecycleData(errorPageListed(nil)),
		errorPageList:   lifecycleData(errorPageListed(map[string]any{"id": 4, "errorCode": 404}), errorPageListed(nil)),
		errorPageSingle: lifecycleData(errorPageJSON(nil)),
	}))
	p := newProtocolResource(t, "myrasec_error_page", client)

	none := tftypes.NewValue(p.schema.ValueType(), nil)
	config := p.object(map[string]any{"subdomain_name": errorPageSubdomain, "error_code": big.NewFloat(500), "content": errorPageContent})
	state := p.apply(none, p.plan(none, config), config)
	if got := api.routes(); !slices.Contains(got, errorPageSave) || got[0] != "GET /subdomains" || got[len(got)-1] != errorPageSingle {
		t.Fatalf("requests = %v, want the lookup of the domain, the save and the read of the page", got)
	}
	if search := api.last("GET /subdomains").query.Get("search"); search != errorPageSubdomain {
		t.Errorf("domain lookup searched for %q, want %q", search, errorPageSubdomain)
	}
	if got, want := lifecycleText(t, api.last(errorPageSave).body), lifecycleText(t, errorPageSelection(errorPageSubdomain, 500, errorPageContent)); got != want {
		t.Errorf("create body = %s, want %s", got, want)
	}

	want := p.object(map[string]any{
		"id": "5", "subdomain_name": errorPageSubdomain, "error_code": big.NewFloat(500), "domain_id": big.NewFloat(1),
		"content": "", "content_hash": createContentHash(errorPageContent),
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	})
	if names := p.changed(want, state); len(names) != 0 {
		t.Errorf("state differs in %v: %v", names, state)
	}

	for _, name := range []string{errorPageSubdomain, "WWW.Example.com."} {
		config := p.object(map[string]any{"subdomain_name": name, "error_code": big.NewFloat(500), "content": errorPageContent})
		if names := p.changed(state, p.plan(state, config)); len(names) != 0 {
			t.Errorf("the plan after the create changes %v for the subdomain %s, want nothing", names, name)
		}
	}
}

// TestErrorPageCreate pins the create for a subdomain whose domain needs no lookup and the
// errors of a create.
func TestErrorPageCreate(t *testing.T) {
	t.Parallel()

	// general is the name for all subdomains of the domain 1. It carries the ID of the domain.
	const general = "ALL-1"

	t.Run("general domain name", func(t *testing.T) {
		t.Parallel()
		blocked := map[string]any{"id": 5, "errorCode": 9999, "subDomainName": general}
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{
			errorPageSave:   lifecycleData(errorPageListed(blocked)),
			errorPageList:   lifecycleData(errorPageListed(blocked)),
			errorPageSingle: lifecycleData(errorPageJSON(blocked)),
		})

		state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, nil, errorPageConfig(map[string]any{"subdomain_name": general, "error_code": 9999}))
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := api.routes(), []string{errorPageSave, errorPageList, errorPageSingle}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v", got, want)
		}
		if got, want := lifecycleText(t, api.last(errorPageSave).body), lifecycleText(t, errorPageSelection(general, 9999, errorPageContent)); got != want {
			t.Errorf("create body = %s, want %s", got, want)
		}
		if want := errorPageState(map[string]string{"subdomain_name": general, "error_code": "9999"}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "Unsupported error code."},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the create/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{errorPageSave: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, nil, errorPageConfig(map[string]any{"subdomain_name": general}))
			lifecycleWantError(t, diags, "Error creating error page", wantErrorDetail(tc.status, tc.message))
			if state != nil {
				t.Errorf("state = %v after a refused create, want none", state)
			}
			if got, want := api.routes(), []string{errorPageSave}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The ID of a new page comes from the read after the save. A create that ends without
	// one has to say so, otherwise Terraform would end the apply without a resource and
	// without a reason.
	for _, tc := range []struct {
		name string
		// listed is the answer to the list after the save
		listed  lifecycleAnswer
		summary string
		detail  string
	}{
		{
			name:    "the created page is not found at the read",
			listed:  lifecycleData(errorPageListed(map[string]any{"id": 3, "errorCode": 404, "subDomainName": general})),
			summary: "created error page [500] of subdomain [" + general + "] could not be found during read-back",
		},
		{
			name:    "the list does not exist at the read",
			listed:  lifecycleGone,
			summary: "created error page [500] of subdomain [" + general + "] could not be found during read-back",
		},
		{
			name:    "the read after the create is refused",
			listed:  lifecycleRefusal(http.StatusInternalServerError, "server error"),
			summary: "Error loading error pages",
			detail:  "server error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				errorPageSave: lifecycleData(errorPageListed(map[string]any{"subDomainName": general})),
				errorPageList: tc.listed,
			})

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, nil, errorPageConfig(map[string]any{"subdomain_name": general}))
			lifecycleWantError(t, diags, tc.summary, tc.detail)
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := api.routes(), []string{errorPageSave, errorPageList}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// Without the domain of the subdomain there is no route to save the page to.
	for _, tc := range []struct {
		name   string
		answer lifecycleAnswer
		detail string
	}{
		{name: "no subdomain has the name", answer: lifecycleData(), detail: "unable to find domain for passed subdomain"},
		{name: "the lookup is refused", answer: lifecycleRefusal(http.StatusForbidden, "list denied"), detail: "list denied"},
	} {
		t.Run("domain lookup/"+tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /subdomains": tc.answer})

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, nil, errorPageConfig(nil))
			lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", tc.detail)
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got := api.routes(); slices.Contains(got, errorPageSave) {
				t.Errorf("requests = %v, want no save", got)
			}
		})
	}
}

// TestErrorPageRead pins the refresh. The page is found in the list of the domain by its
// subdomain and error code, its content is read with the single page. A page that is not
// listed is dropped from the state with a warning, like a page the API answers "does not
// exist" for. Every other API error keeps the state and fails the run.
func TestErrorPageRead(t *testing.T) {
	t.Parallel()

	// stale differs from the error page of the API in everything a refresh can change. The
	// subdomain and the error code identify the page.
	stale := func() *terraform.InstanceState {
		return errorPageState(map[string]string{
			"id": "4", "subdomain_name": errorPageSubdomain + ".", "content": "stale", "content_hash": "stale",
			"created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
		})
	}
	// others are the rows next to the page: another code of the subdomain and the code of
	// another subdomain.
	others := []map[string]any{
		errorPageListed(map[string]any{"id": 3, "errorCode": 404}),
		errorPageListed(map[string]any{"id": 6, "subDomainName": "shop.example.com"}),
	}

	t.Run("refreshes every attribute", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{
			errorPageList:   lifecycleData(append(slices.Clone(others), errorPageListed(nil))...),
			errorPageSingle: lifecycleData(errorPageJSON(nil)),
		})

		state, diags := resourceMyrasecErrorPage().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := errorPageState(nil); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
		if got, want := api.routes(), []string{errorPageList, errorPageSingle}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
		if search := api.last(errorPageList).query.Get("search"); search != errorPageSubdomain {
			t.Errorf("list request searched for %q, want %q", search, errorPageSubdomain)
		}
	})

	t.Run("reads a page without dates", func(t *testing.T) {
		t.Parallel()
		page := errorPageJSON(nil)
		delete(page, "created")
		delete(page, "modified")
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			errorPageList:   lifecycleData(errorPageListed(nil)),
			errorPageSingle: lifecycleData(page),
		})

		state, diags := resourceMyrasecErrorPage().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := errorPageState(map[string]string{"created": "", "modified": ""}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("takes the domain from a general domain name", func(t *testing.T) {
		t.Parallel()
		general := map[string]any{"subDomainName": "ALL-1"}
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			errorPageList:   lifecycleData(errorPageListed(general)),
			errorPageSingle: lifecycleData(errorPageJSON(general)),
		})

		prior := errorPageState(map[string]string{"subdomain_name": "ALL-1"})
		delete(prior.Attributes, "domain_id")
		state, diags := resourceMyrasecErrorPage().RefreshWithoutUpgrade(context.Background(), prior, client)
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if want := errorPageState(map[string]string{"subdomain_name": "ALL-1"}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	t.Run("drops a page that is not listed", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{errorPageList: lifecycleData(others...)})

		state, diags := resourceMyrasecErrorPage().RefreshWithoutUpgrade(context.Background(), stale(), client)
		if len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find error page" || state != nil {
			t.Fatalf("missing error page was not dropped with a warning: state=%v diags=%v", state, diags)
		}
		if got, want := api.routes(), []string{errorPageList}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})

	// The list answers "does not exist" for a domain that is gone, the single page for a
	// page that was deleted after the list was read.
	lifecycleGoneRead(t, resourceMyrasecErrorPage, lifecycleClient, stale, func() map[string]lifecycleAnswer {
		return map[string]lifecycleAnswer{errorPageList: lifecycleData(errorPageListed(nil)), errorPageSingle: lifecycleData(errorPageJSON(nil))}
	},
		lifecycleReadRequest{name: "list", route: errorPageList, summary: "Error loading error pages"},
		lifecycleReadRequest{name: "single page", route: errorPageSingle, summary: "Error loading error page content"},
	)
}

// TestErrorPageUpdate pins the update: the new content is saved for the subdomain and error
// code and the state is read back from the API.
func TestErrorPageUpdate(t *testing.T) {
	t.Parallel()

	const changedContent = "<html><body><h1>Back soon</h1></body></html>"
	changed := func() map[string]any { return errorPageConfig(map[string]any{"content": changedContent}) }

	t.Run("saves the new content and reads the page back", func(t *testing.T) {
		t.Parallel()
		saved := map[string]any{"content": changedContent, "modified": "2026-10-03T09:00:00+0200"}
		api, client := lifecycleClient(t, map[string]lifecycleAnswer{
			errorPageSave:   lifecycleData(errorPageListed(saved)),
			errorPageList:   lifecycleData(errorPageListed(saved)),
			errorPageSingle: lifecycleData(errorPageJSON(saved)),
		})

		state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(nil), changed())
		if len(diags) != 0 {
			t.Fatalf("diagnostics = %v, want none", diags)
		}
		if got, want := api.routes(), []string{errorPageSave, errorPageList, errorPageSingle}; !slices.Equal(got, want) {
			t.Fatalf("requests = %v, want %v", got, want)
		}
		if got, want := lifecycleText(t, api.last(errorPageSave).body), lifecycleText(t, errorPageSelection(errorPageSubdomain, 500, changedContent)); got != want {
			t.Errorf("update body = %s, want %s", got, want)
		}
		want := errorPageState(map[string]string{"content_hash": createContentHash(changedContent), "modified": "2026-10-03T09:00:00+02:00"})
		if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
			t.Errorf("state = %v, want %v", state, want.Attributes)
		}
	})

	for _, tc := range updateErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{errorPageSave: lifecycleRefusal(tc.status, tc.message)})

			_, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(nil), changed())
			lifecycleWantError(t, diags, "Error updating error page", wantErrorDetail(tc.status, tc.message))
			if got, want := api.routes(), []string{errorPageSave}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	// The state of an update is read back from the API. A read that fails or does not find
	// the page is reported, the save itself went through.
	for _, tc := range []struct {
		name string
		// answers are the answers to the read after the save
		answers  map[string]lifecycleAnswer
		summary  string
		detail   string
		requests []string
	}{
		{
			name:     "the list is refused",
			answers:  map[string]lifecycleAnswer{errorPageList: lifecycleRefusal(http.StatusInternalServerError, "server error")},
			summary:  "Error loading error pages",
			detail:   "server error",
			requests: []string{errorPageSave, errorPageList},
		},
		{
			name:     "the page is not listed",
			answers:  map[string]lifecycleAnswer{errorPageList: lifecycleData(errorPageListed(map[string]any{"id": 3, "errorCode": 404}))},
			summary:  "updated error page [500] of subdomain [" + errorPageSubdomain + "] could not be found during read-back",
			requests: []string{errorPageSave, errorPageList},
		},
		{
			name: "the read of the page is refused",
			answers: map[string]lifecycleAnswer{
				errorPageList:   lifecycleData(errorPageListed(nil)),
				errorPageSingle: lifecycleRefusal(http.StatusInternalServerError, "server error"),
			},
			summary:  "Error loading error page content",
			detail:   "server error",
			requests: []string{errorPageSave, errorPageList, errorPageSingle},
		},
		{
			name:     "the list does not exist",
			answers:  map[string]lifecycleAnswer{errorPageList: lifecycleGone},
			summary:  "updated error page [500] of subdomain [" + errorPageSubdomain + "] could not be found during read-back",
			requests: []string{errorPageSave, errorPageList},
		},
		{
			name:     "the page does not exist",
			answers:  map[string]lifecycleAnswer{errorPageList: lifecycleData(errorPageListed(nil)), errorPageSingle: lifecycleGone},
			summary:  "updated error page [500] of subdomain [" + errorPageSubdomain + "] could not be found during read-back",
			requests: []string{errorPageSave, errorPageList, errorPageSingle},
		},
	} {
		t.Run("read-back/"+tc.name, func(t *testing.T) {
			t.Parallel()
			tc.answers[errorPageSave] = lifecycleData(errorPageListed(nil))
			api, client := lifecycleClient(t, tc.answers)

			_, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(nil), changed())
			lifecycleWantError(t, diags, tc.summary, tc.detail)
			if got := api.routes(); !slices.Equal(got, tc.requests) {
				t.Errorf("requests = %v, want %v", got, tc.requests)
			}
		})
	}

	for _, attribute := range []string{"created", "modified"} {
		t.Run(attribute+" is not a date", func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, nil)

			_, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(map[string]string{attribute: "yesterday"}), changed())
			lifecycleWantError(t, diags, "Error building error page", "yesterday")
			if got := api.routes(); len(got) != 0 {
				t.Errorf("requests = %v, want none", got)
			}
		})
	}
}

// TestErrorPageDelete pins the destroy: the page is deleted by its subdomain and error code
// on the route of its domain. The destroy still needs the ID of the resource and the domain.
// It does not need the stored content and dates, the request carries neither. A page that is
// gone already is deleted, also when the API answers its delete with a server error.
func TestErrorPageDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state
		state map[string]string
	}{
		{name: "sends the subdomain and the error code"},
		{name: "does not need the dates of the state", state: map[string]string{"created": "yesterday", "modified": "yesterday"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{errorPageDelete: lifecycleData()})

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(tc.state), nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{errorPageDelete}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := lifecycleText(t, api.last(errorPageDelete).body), lifecycleText(t, errorPageSelection(errorPageSubdomain, 500, "")); got != want {
				t.Errorf("delete body = %s, want %s", got, want)
			}
		})
	}

	// A page the API no longer holds, alone or with its domain, counts as deleted.
	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the page is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{errorPageDelete: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing error page failed: state=%v diags=%v", state, diags)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The page still exists: a lookup after the refusal finds it.
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				errorPageDelete: lifecycleRefusal(tc.status, tc.message),
				errorPageList:   lifecycleData(errorPageListed(nil)),
				errorPageSingle: lifecycleData(errorPageJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting error page", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "5" {
				t.Errorf("state = %v after a refused delete, want the error page 5", state)
			}
			// Only a server error makes the destroy look for the page
			if looked := slices.Contains(api.routes(), errorPageList); looked != (tc.status >= http.StatusInternalServerError) {
				t.Errorf("requests = %v: the lookup of the page after HTTP %d is %v", api.routes(), tc.status, looked)
			}
		})
	}

	// The API answers the delete of a page that is gone with a server error. After a server
	// error the destroy looks the page up like the read, by its subdomain and error code: a
	// page the list no longer holds and a page of a domain that no longer exists are deleted.
	// A page that was saved again has another ID and is still there. A lookup that fails
	// proves nothing, the page stays in the state with the error of the delete.
	for _, tc := range []struct {
		name    string
		list    lifecycleAnswer
		single  map[string]lifecycleAnswer
		deleted bool
	}{
		{name: "the list holds no page", list: lifecycleData(), deleted: true},
		{name: "the domain is gone", list: lifecycleGone, deleted: true},
		{
			name:    "the list holds other pages only",
			list:    lifecycleData(errorPageListed(map[string]any{"id": 6, "errorCode": 502}), errorPageListed(map[string]any{"id": 7, "subDomainName": "shop.example.com"})),
			deleted: true,
		},
		{name: "the list holds the page", list: lifecycleData(errorPageListed(nil)), single: map[string]lifecycleAnswer{errorPageSingle: lifecycleData(errorPageJSON(nil))}},
		{
			name:   "the page was saved again under another ID",
			list:   lifecycleData(errorPageListed(map[string]any{"id": 9})),
			single: map[string]lifecycleAnswer{"GET /domain/1/errorpages/9": lifecycleData(errorPageJSON(map[string]any{"id": 9}))},
		},
		{name: "the list is denied", list: lifecycleRefusal(http.StatusForbidden, "list denied")},
		{name: "the list fails as well", list: lifecycleRefusal(http.StatusInternalServerError, "list failed")},
	} {
		t.Run("server error on the delete/"+tc.name, func(t *testing.T) {
			t.Parallel()
			answers := map[string]lifecycleAnswer{
				errorPageDelete: lifecycleRefusal(http.StatusInternalServerError, "An internal error occurred."),
				errorPageList:   tc.list,
			}
			maps.Copy(answers, tc.single)
			api, client := lifecycleClient(t, answers)

			state, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(nil), nil)
			if tc.deleted {
				if state != nil || len(diags) != 1 || diags[0].Severity != diag.Warning || diags[0].Summary != "Unable to find error page" || !strings.Contains(diags[0].Detail, "An internal error occurred.") {
					t.Fatalf("the destroy of a page the API no longer holds: state=%v diags=%v, want no state and one warning with the answer to the delete", state, diags)
				}
				if search := api.last(errorPageList).query.Get("search"); search != errorPageSubdomain {
					t.Errorf("the lookup searched the pages of %q, want those of the subdomain in the state", search)
				}
				return
			}
			lifecycleWantError(t, diags, "Error deleting error page", "An internal error occurred.")
			if state == nil || state.ID != "5" {
				t.Errorf("state = %v after a failed delete, want the error page 5", state)
			}
		})
	}

	// The destroy of a replacement gets the private data of the plan of the new page, from
	// which the SDK reads the new subdomain. The lookup after a server error still has to
	// search the pages of the subdomain in the state: the new one has no page of the code yet.
	t.Run("server error on the delete of a replaced page", func(t *testing.T) {
		t.Parallel()
		_, client := lifecycleClient(t, map[string]lifecycleAnswer{
			errorPageDelete: lifecycleRefusal(http.StatusInternalServerError, "An internal error occurred."),
			errorPageList: func(w http.ResponseWriter, r lifecycleRequest) {
				if search := r.query.Get("search"); search != errorPageSubdomain {
					t.Errorf("the list was searched for the pages of %q, want those of %s", search, errorPageSubdomain)
					lifecycleData()(w, r)
					return
				}
				lifecycleData(errorPageListed(nil))(w, r)
			},
			errorPageSingle: lifecycleData(errorPageJSON(nil)),
		})
		p := newProtocolResource(t, "myrasec_error_page", client)
		none := tftypes.NewValue(p.schema.ValueType(), nil)
		config := map[string]any{"subdomain_name": errorPageSubdomain, "error_code": 500, "content": errorPageContent}
		state := p.read(p.object(map[string]any{"id": "5", "subdomain_name": errorPageSubdomain, "error_code": 500, "domain_id": 1}))

		config["subdomain_name"] = "shop.example.com"
		moved := p.object(config)
		plan, err := p.server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(none), ProposedNewState: p.encode(moved), Config: p.encode(moved),
		})
		if err != nil || len(plan.Diagnostics) != 0 {
			t.Fatalf("plan of the new page: %v, diagnostics = %v", err, plan.Diagnostics)
		}

		destroy, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
			TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(none), Config: p.encode(none), PlannedPrivate: plan.PlannedPrivate,
		})
		if err != nil {
			t.Fatal(err)
		}
		lifecycleWantProtocolError(t, destroy.Diagnostics, "Error deleting error page")
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecErrorPage(), client, errorPageState(map[string]string{"id": "five"}), nil)
		lifecycleWantError(t, diags, "Error parsing error page ID", "five")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestErrorPageDomainLookupFails covers a state without the ID of the domain: the domain of
// the subdomain is looked up first. When that fails nothing else is sent and the state stays.
func TestErrorPageDomainLookupFails(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		run  func(t *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics)
	}{
		{name: "read", run: func(_ *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics) {
			return resourceMyrasecErrorPage().RefreshWithoutUpgrade(context.Background(), state, client)
		}},
		{name: "update", run: func(t *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics) {
			return lifecycleApply(t, resourceMyrasecErrorPage(), client, state, errorPageConfig(map[string]any{"content": "<html><body>Back soon</body></html>"}))
		}},
		{name: "delete", run: func(t *testing.T, client *myrasec.API, state *terraform.InstanceState) (*terraform.InstanceState, diag.Diagnostics) {
			return lifecycleApply(t, resourceMyrasecErrorPage(), client, state, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

			prior := errorPageState(nil)
			delete(prior.Attributes, "domain_id")
			state, diags := tc.run(t, client, prior)
			lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
			if state == nil || state.ID != "5" {
				t.Errorf("state = %v, want the error page 5", state)
			}
			if got, want := api.routes(), []string{"GET /subdomains"}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestErrorPageImport pins the import. The ID names the subdomain and the error code or the
// ID of the page. A number that is an error code is taken as the code.
func TestErrorPageImport(t *testing.T) {
	t.Parallel()

	const general = "ALL-1"
	domain := lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"})
	// listed are the error pages of the general domain name. The page 404 is the one for the
	// error code 502, the page for the error code 404 has another ID.
	listed := lifecycleData(
		errorPageListed(map[string]any{"id": 404, "errorCode": 502, "subDomainName": general}),
		errorPageListed(map[string]any{"id": 5, "errorCode": 404, "subDomainName": general}),
		errorPageListed(map[string]any{"id": 8, "errorCode": 500, "subDomainName": general}),
	)

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecErrorPage(), client, id)
		return api, states, err
	}

	for _, tc := range []struct {
		name string
		id   string
		// single is the route of the page the import has to read and code its error code
		single string
		code   int
	}{
		{name: "subdomain and error code", id: general + ":500", single: "GET /domain/1/errorpages/8", code: 500},
		{name: "subdomain and ID", id: general + ":8", single: "GET /domain/1/errorpages/8", code: 500},
		{name: "a number that is an error code is taken as the code", id: general + ":404", single: errorPageSingle, code: 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id, _ := strconv.Atoi(strings.TrimPrefix(tc.single, "GET /domain/1/errorpages/"))
			api, states, err := run(t, tc.id, map[string]lifecycleAnswer{
				"GET /domains/1": domain,
				errorPageList:    listed,
				tc.single:        lifecycleData(errorPageJSON(map[string]any{"id": id, "errorCode": tc.code, "subDomainName": general})),
			})
			if err != nil {
				t.Fatal(err)
			}
			if search := api.last(errorPageList).query.Get("search"); search != general {
				t.Errorf("list request searched for %q, want %q", search, general)
			}
			want := errorPageState(map[string]string{"id": strconv.Itoa(id), "error_code": strconv.Itoa(tc.code), "subdomain_name": general})
			if len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
				t.Errorf("imported = %v, want %v", states, want.Attributes)
			}
		})
	}

	t.Run("looks up the domain of a subdomain", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, errorPageSubdomain+":500", errorPageDomainLookup(map[string]lifecycleAnswer{
			errorPageList:   lifecycleData(errorPageListed(nil)),
			errorPageSingle: lifecycleData(errorPageJSON(nil)),
		}))
		if err != nil {
			t.Fatal(err)
		}
		if want := errorPageState(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	for _, id := range []string{"", "500", errorPageSubdomain, ":500", errorPageSubdomain + ":", errorPageSubdomain + ":five", errorPageSubdomain + ":500:5"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing ID or error code") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		id      string
		answers map[string]lifecycleAnswer
		want    string
	}{
		{
			name:    "no page for the error code",
			id:      general + ":503",
			answers: map[string]lifecycleAnswer{"GET /domains/1": domain, errorPageList: listed},
			want:    "unable to find error page [503] for subdomain [" + general + "]",
		},
		{
			name:    "no page with the ID",
			id:      general + ":9",
			answers: map[string]lifecycleAnswer{"GET /domains/1": domain, errorPageList: listed},
			want:    "unable to find error page [9] for subdomain [" + general + "]",
		},
		{
			name:    "the domain does not exist",
			id:      general + ":500",
			answers: map[string]lifecycleAnswer{"GET /domains/1": lifecycleRefusal(http.StatusForbidden, "The entity does not exist.")},
			want:    "The entity does not exist.",
		},
		{
			name:    "the list is refused",
			id:      general + ":500",
			answers: map[string]lifecycleAnswer{"GET /domains/1": domain, errorPageList: lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
		{
			name:    "the list does not exist",
			id:      general + ":500",
			answers: map[string]lifecycleAnswer{"GET /domains/1": domain, errorPageList: lifecycleGone},
			want:    "unable to find error page [500] for subdomain [" + general + "]",
		},
		{
			name: "the page does not exist",
			id:   general + ":500",
			answers: map[string]lifecycleAnswer{
				"GET /domains/1": domain, errorPageList: listed,
				"GET /domain/1/errorpages/8": lifecycleGone,
			},
			want: "unable to find error page [500] for subdomain [" + general + "]",
		},
		{
			name: "the read of the page is refused",
			id:   general + ":500",
			answers: map[string]lifecycleAnswer{
				"GET /domains/1": domain, errorPageList: listed,
				"GET /domain/1/errorpages/8": lifecycleRefusal(http.StatusInternalServerError, "server error"),
			},
			want: "server error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, tc.id, tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}

// TestErrorPagePlan pins what the plan takes for a change. The state holds only the hash of
// the content, so the configured content is compared by its hash. The name of a subdomain is
// stored in lower case and without the trailing dot, a general domain name as it is written.
// Another subdomain or error code replaces the error page.
func TestErrorPagePlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
		// changed are the attributes the plan changes
		changed []string
		// replaced is the attribute that forces a new error page
		replaced string
	}{
		{name: "same content", config: errorPageConfig(nil)},
		{name: "other content", config: errorPageConfig(map[string]any{"content": "<html><body>Back soon</body></html>"}), changed: []string{"content"}},
		{name: "subdomain in upper case with a trailing dot", config: errorPageConfig(map[string]any{"subdomain_name": "WWW.Example.com."})},
		{name: "other subdomain", config: errorPageConfig(map[string]any{"subdomain_name": "shop.example.com"}), replaced: "subdomain_name"},
		{name: "other error code", config: errorPageConfig(map[string]any{"error_code": 404}), replaced: "error_code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changed, replacing := lifecyclePlan(t, resourceMyrasecErrorPage(), errorPageState(nil), tc.config)
			if tc.replaced != "" {
				if !slices.Contains(replacing, tc.replaced) {
					t.Errorf("plan replaces because of %v, want a new error page because of %s", replacing, tc.replaced)
				}
				return
			}
			if len(replacing) != 0 || !slices.Equal(changed, tc.changed) {
				t.Errorf("plan changes %v and replaces because of %v, want the changes %v", changed, replacing, tc.changed)
			}
		})
	}

	for name, want := range map[string]string{
		"WWW.Example.com.": "www.example.com",
		"www.example.com":  "www.example.com",
		"ALL-1":            "ALL-1",
		"ALL:Example.com":  "ALL:Example.com",
	} {
		t.Run("planned name of "+name, func(t *testing.T) {
			t.Parallel()
			diff, err := resourceMyrasecErrorPage().Diff(context.Background(), nil, terraform.NewResourceConfigRaw(errorPageConfig(map[string]any{"subdomain_name": name})), nil)
			if err != nil {
				t.Fatal(err)
			}
			if diff == nil || diff.Attributes["subdomain_name"] == nil || diff.Attributes["subdomain_name"].New != want {
				t.Errorf("plan = %v, want the subdomain_name %q", diff, want)
			}
		})
	}

	for code, valid := range map[int]bool{400: true, 404: true, 405: true, 413: true, 429: true, 500: true, 502: true, 503: true, 504: true, 9999: true, 200: false, 418: false, 501: false} {
		t.Run("error code "+strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()
			diags := Provider().ValidateResource("myrasec_error_page", terraform.NewResourceConfigRaw(errorPageConfig(map[string]any{"error_code": code})))
			if diags.HasError() == valid {
				t.Errorf("validation of the error code %d = %v, want valid = %t", code, diags, valid)
			}
		})
	}
}
