package myrasec

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	redirectSubdomain = "www.example.com"

	redirectSingle = "GET /domain/1/redirects/www.example.com/7"
	redirectWrite  = "PUT /domain/1/redirects/www.example.com/7"
	redirectDelete = "DELETE /domain/1/redirects/www.example.com/7"
)

// redirectJSON is the redirect 7 the way the API answers it. The API writes the offset of a
// date without the colon and returns no expert mode: it does not store it.
func redirectJSON(overrides map[string]any) map[string]any {
	redirect := map[string]any{
		"id": 7, "subDomainName": redirectSubdomain, "source": "/old", "destination": "/new",
		"type": "permanent", "matchingType": "prefix", "comment": "moved", "sort": 5, "enabled": true,
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(redirect, overrides)
	return redirect
}

// redirectState is the state a read of redirectJSON writes: the dates in RFC3339 and the ID
// of the domain. The expert mode is the one of the configuration.
func redirectState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "redirect_id": "7", "subdomain_name": redirectSubdomain, "domain_id": "1",
		"source": "/old", "destination": "/new", "type": "permanent", "matching_type": "prefix",
		"comment": "moved", "sort": "5", "enabled": "true", "expert_mode": "false",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

func redirectConfig(overrides map[string]any) map[string]any {
	config := map[string]any{
		"subdomain_name": redirectSubdomain, "source": "/old", "destination": "/new",
		"type": "permanent", "matching_type": "prefix", "comment": "moved", "sort": 5,
	}
	maps.Copy(config, overrides)
	return config
}

// redirectDomainLookup adds the answers to the lookup of the domain 1 of the subdomain.
func redirectDomainLookup(answers map[string]lifecycleAnswer) map[string]lifecycleAnswer {
	vhost := map[string]any{"id": 42, "label": redirectSubdomain, "value": redirectSubdomain + ".", "domainName": "example.com"}
	answers["GET /subdomains"] = lifecycleData(vhost)
	answers["GET /domains"] = lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"})
	answers["GET /domain/1/subdomains"] = lifecycleData(vhost)
	return answers
}

// redirectStored are the answers of an API that holds the redirect 7. Like the API it takes
// the modified date of an update for the version the update is based on and refuses another
// one than its own. An update it accepts replaces the values of the redirect: a body without
// a comment removes the comment and one without a sort sets the sort to 0.
func redirectStored(overrides map[string]any) map[string]lifecycleAnswer {
	redirect := redirectJSON(overrides)
	return map[string]lifecycleAnswer{
		redirectWrite: func(w http.ResponseWriter, r lifecycleRequest) {
			if r.body["modified"] != redirect["modified"] {
				accessError(w, http.StatusBadRequest, staleMessage)
				return
			}
			for _, name := range []string{"type", "source", "destination", "matchingType", "enabled"} {
				redirect[name] = r.body[name]
			}
			delete(redirect, "comment")
			if comment, ok := r.body["comment"]; ok {
				redirect["comment"] = comment
			}
			redirect["sort"] = 0
			if sort, ok := r.body["sort"]; ok {
				redirect["sort"] = sort
			}
			redirect["modified"] = "2026-10-03T09:00:00+0200"
			lifecycleData(redirect)(w, r)
		},
	}
}

// redirectBody renders what the API reads from the body of an update. It takes the subdomain
// from the route and keeps the date of the creation. A body without a comment, a sort or an
// expert mode is one with the empty value.
func redirectBody(t *testing.T, body map[string]any) string {
	t.Helper()
	read := map[string]any{"comment": "", "sort": 0, "expertMode": false}
	maps.Copy(read, body)
	delete(read, "created")
	delete(read, "subDomainName")
	return lifecycleText(t, read)
}

// TestRedirectRead pins what a refresh takes from the API: every attribute of the redirect
// and its ID in redirect_id. The API does not return the expert mode, so the one of the state
// stays.
func TestRedirectRead(t *testing.T) {
	t.Parallel()

	// stale differs from the redirect of the API in every attribute it returns and holds no
	// redirect_id.
	stale := redirectState(map[string]string{
		"source": "/stale", "destination": "/stale", "type": "redirect", "matching_type": "exact",
		"comment": "stale", "sort": "1", "enabled": "false", "expert_mode": "true",
		"created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z",
	})
	delete(stale.Attributes, "redirect_id")
	_, client := lifecycleClient(t, map[string]lifecycleAnswer{redirectSingle: lifecycleData(redirectJSON(nil))})

	state, diags := resourceMyrasecRedirect().RefreshWithoutUpgrade(context.Background(), stale, client)
	if len(diags) != 0 {
		t.Fatalf("diagnostics = %v, want none", diags)
	}
	if want := redirectState(map[string]string{"expert_mode": "true"}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
		t.Errorf("state = %v, want %v", state, want.Attributes)
	}
}

// TestRedirectUpdate pins the update: it goes to the route of the redirect with the ID and
// the modified date of the state, which the API takes for the version the update is based
// on. The state takes the redirect of the answer.
func TestRedirectUpdate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// prior overwrites attributes of the state before the update
		prior  map[string]string
		config map[string]any
		// body overwrites values of the stored redirect in the body of the update and state
		// those of the state after it
		body  map[string]any
		state map[string]string
	}{
		{
			name: "sends every changed attribute",
			config: redirectConfig(map[string]any{
				"source": "/shop", "destination": "https://shop.example.com/", "type": "redirect", "matching_type": "exact",
				"comment": "shop moved", "sort": 9, "enabled": false, "expert_mode": true,
			}),
			body: map[string]any{
				"source": "/shop", "destination": "https://shop.example.com/", "type": "redirect", "matchingType": "exact",
				"comment": "shop moved", "sort": 9, "enabled": false, "expertMode": true,
			},
			state: map[string]string{
				"source": "/shop", "destination": "https://shop.example.com/", "type": "redirect", "matching_type": "exact",
				"comment": "shop moved", "sort": "9", "enabled": "false", "expert_mode": "true",
			},
		},
		{
			name:   "sends the defaults for the attributes the configuration leaves out",
			prior:  map[string]string{"enabled": "false", "expert_mode": "true"},
			config: map[string]any{"subdomain_name": redirectSubdomain, "source": "/old", "destination": "/new", "type": "permanent", "matching_type": "prefix"},
			body:   map[string]any{"comment": "", "sort": 0, "enabled": true, "expertMode": false},
			state:  map[string]string{"comment": "", "sort": "0", "enabled": "true", "expert_mode": "false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, redirectStored(map[string]any{"enabled": tc.prior["enabled"] != "false"}))

			state, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(tc.prior), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{redirectWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := redirectBody(t, api.last(redirectWrite).body), redirectBody(t, redirectJSON(tc.body)); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			want := redirectState(map[string]string{"modified": "2026-10-03T09:00:00+02:00"})
			maps.Copy(want.Attributes, tc.state)
			if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Fatalf("state = %v, want %v", state, want.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecRedirect(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	renamed := redirectConfig(map[string]any{"comment": "renamed"})

	// The redirect was changed after the last refresh, so the API holds a newer version than
	// the state and refuses the update.
	t.Run("the redirect was changed in the meantime", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, redirectStored(map[string]any{"modified": "2026-10-02T12:00:00+0200"}))

		state, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(nil), renamed)
		lifecycleWantError(t, diags, "Error updating redirect", staleMessage)
		if modified := api.last(redirectWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
			t.Errorf("update body: modified = %v, want the one of the state", modified)
		}
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v after a refused update, want the redirect 7", state)
		}
	})

	for _, tc := range []apiErrorCase{
		{name: "invalid", status: http.StatusBadRequest, message: "This value is not valid."},
		{name: "forbidden", status: http.StatusForbidden, message: "update denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the update/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{redirectWrite: lifecycleRefusal(tc.status, tc.message)})

			state, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(nil), renamed)
			lifecycleWantError(t, diags, "Error updating redirect", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused update, want the redirect 7", state)
			}
		})
	}

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(map[string]string{"modified": "yesterday"}), renamed)
		lifecycleWantError(t, diags, "Error building redirect", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(map[string]string{"id": "seven"}), renamed)
		lifecycleWantError(t, diags, "Error parsing redirect ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestRedirectDelete pins the destroy: the delete goes to the route of the redirect, which
// names the domain, the subdomain and the ID. A refused delete keeps the redirect in the
// state.
func TestRedirectDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// without is an attribute the state does not hold
		without string
	}{
		{name: "deletes the redirect by its route"},
		{name: "takes the ID of the resource for a state without redirect_id", without: "redirect_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{redirectDelete: lifecycleData()})

			prior := redirectState(nil)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{redirectDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range []apiErrorCase{
		{name: "forbidden", status: http.StatusForbidden, message: "delete denied"},
		{name: "forbidden without body", status: http.StatusForbidden},
		{name: "server error", status: http.StatusInternalServerError, message: "server error"},
	} {
		t.Run("the API refuses the delete/"+tc.name, func(t *testing.T) {
			t.Parallel()
			// The redirect still exists: a lookup after the refusal finds it.
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				redirectDelete: lifecycleRefusal(tc.status, tc.message),
				redirectSingle: lifecycleData(redirectJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting redirect", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the redirect 7", state)
			}
			if got := api.routes(); !slices.Contains(got, redirectDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, redirectState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing redirect ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestRedirectDomainLookupFails covers a state without the ID of the domain: the domain of
// the subdomain is looked up first. When that fails nothing is written and the state stays.
func TestRedirectDomainLookupFails(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
	}{
		{name: "update", config: redirectConfig(map[string]any{"comment": "renamed"})},
		{name: "delete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")})

			prior := redirectState(nil)
			delete(prior.Attributes, "domain_id")
			state, diags := lifecycleApply(t, resourceMyrasecRedirect(), client, prior, tc.config)
			lifecycleWantError(t, diags, "Error fetching domain for given subdomain name", "list denied")
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v, want the redirect 7", state)
			}
		})
	}
}

// TestRedirectImport pins the import. The ID names the subdomain and the ID of the redirect.
// The domain of the subdomain is looked up and the redirect is read from its route.
func TestRedirectImport(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecRedirect(), client, id)
		return api, states, err
	}
	// imported is the state of an import: the redirect without the expert mode, which only
	// a configuration sets.
	imported := func(overrides map[string]string) map[string]string {
		want := redirectState(overrides).Attributes
		delete(want, "expert_mode")
		return want
	}

	t.Run("takes the redirect of the subdomain with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, redirectSubdomain+":7", redirectDomainLookup(map[string]lifecycleAnswer{redirectSingle: lifecycleData(redirectJSON(nil))}))
		if err != nil {
			t.Fatal(err)
		}
		if want := imported(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want) {
			t.Errorf("imported = %v, want %v", states, want)
		}
	})

	// A general domain name stands for all subdomains of the domain whose ID it holds.
	t.Run("takes the redirect of a general domain name", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "ALL-1:7", map[string]lifecycleAnswer{
			"GET /domains/1":                  lifecycleData(map[string]any{"id": 1, "name": "example.com", "created": "2026-09-01T00:00:00+0200", "modified": "2026-09-01T00:00:00+0200"}),
			"GET /domain/1/redirects/ALL-1/7": lifecycleData(redirectJSON(map[string]any{"subDomainName": "ALL-1"})),
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := imported(map[string]string{"subdomain_name": "ALL-1"}); len(states) != 1 || !maps.Equal(states[0].Attributes, want) {
			t.Errorf("imported = %v, want %v", states, want)
		}
	})

	for _, id := range []string{"", "7", redirectSubdomain, ":7", redirectSubdomain + ":", redirectSubdomain + ":seven", redirectSubdomain + ":7:8"} {
		t.Run("malformed ID "+strconv.Quote(id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, id, nil)
			if err == nil || !strings.Contains(err.Error(), "error parsing redirect ID") {
				t.Errorf("error = %v, want the ID refused", err)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		answers map[string]lifecycleAnswer
		want    string
	}{
		{
			name:    "no subdomain with the name",
			answers: map[string]lifecycleAnswer{"GET /subdomains": lifecycleData()},
			want:    "Error fetching domain for given subdomain name",
		},
		{
			name:    "the lookup of the domain is refused",
			answers: map[string]lifecycleAnswer{"GET /subdomains": lifecycleRefusal(http.StatusForbidden, "list denied")},
			want:    "list denied",
		},
		{
			name:    "no redirect with the ID",
			answers: redirectDomainLookup(map[string]lifecycleAnswer{redirectSingle: lifecycleRefusal(http.StatusForbidden, "The entity does not exist.")}),
			want:    "unable to find redirect for subdomain [www.example.com] with ID = [7]",
		},
		{
			name:    "the read of the redirect is refused",
			answers: redirectDomainLookup(map[string]lifecycleAnswer{redirectSingle: lifecycleRefusal(http.StatusForbidden, "read denied")}),
			want:    "read denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, redirectSubdomain+":7", tc.answers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}
