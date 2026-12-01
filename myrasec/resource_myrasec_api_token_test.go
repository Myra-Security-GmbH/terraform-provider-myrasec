package myrasec

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// apiTokenOwner is the user all tokens of apiTokenAPI belong to.
const apiTokenOwner = 5

// apiTokenAPI is an in-memory stand-in for the user/tokens routes. Like the API it returns
// the token string only for a created token, replaces every writable attribute on an update,
// refuses an update that does not carry the current version and shows a user only their own
// tokens.
type apiTokenAPI struct {
	t         *testing.T
	rows      []map[string]any
	requests  []string
	bodies    []map[string]any
	searches  []string
	version   int
	reject    int
	omitToken bool
	// user is the authenticated user, 0 stands for the owner of the tokens.
	user int
	// bareForbidden answers a write to a missing token with a 403 without the not-found
	// violation. The API answers with the violation, the resource does not rely on it.
	bareForbidden bool
	// beforeUpdate runs when an update arrives, before its version is compared.
	beforeUpdate func(row map[string]any)
}

func (a *apiTokenAPI) currentUser() int {
	if a.user == 0 {
		return apiTokenOwner
	}
	return a.user
}

// use moves the version of every token, like an authentication with the token does.
func (a *apiTokenAPI) use() {
	for _, row := range a.rows {
		row["modified"] = a.nextVersion()
	}
}

func (a *apiTokenAPI) count(request string) int {
	count := 0
	for _, r := range a.requests {
		if r == request {
			count++
		}
	}
	return count
}

func (a *apiTokenAPI) nextVersion() string {
	a.version++
	return fmt.Sprintf("2026-10-01T00:00:%02d+0000", a.version)
}

func (a *apiTokenAPI) row(id int) (int, map[string]any) {
	for i, row := range a.rows {
		if row["id"] == id {
			return i, row
		}
	}
	return -1, nil
}

func (a *apiTokenAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)
	foreign := a.currentUser() != apiTokenOwner

	if r.URL.Path == "/user/me" && r.Method == http.MethodGet {
		accessResponse(w, []any{map[string]any{"id": a.currentUser()}})
		return
	}

	if r.URL.Path == "/user/tokens" && r.Method == http.MethodGet {
		query := r.URL.Query()
		a.searches = append(a.searches, query.Get("search"))
		page, _ := strconv.Atoi(query.Get("page"))
		size, _ := strconv.Atoi(query.Get("pageSize"))
		if page < 1 || size < 1 {
			a.t.Errorf("list without paging: %s", r.URL.RawQuery)
			page, size = 1, len(a.rows)+1
		}
		listed := make([]any, 0)
		for _, row := range a.rows {
			if !foreign && strings.Contains(row["name"].(string), query.Get("search")) {
				listed = append(listed, row)
			}
		}
		from := min((page-1)*size, len(listed))
		accessResponse(w, listed[from:min(from+size, len(listed))])
		return
	}

	if r.URL.Path == "/user/tokens" && r.Method == http.MethodPost {
		body := accessRequest(a.t, r)
		a.bodies = append(a.bodies, body)
		version := a.nextVersion()
		row := map[string]any{"id": len(a.rows) + 7, "name": body["name"], "enabled": body["enabled"], "created": version, "modified": version}
		if expiryDate, ok := body["expiryDate"]; ok {
			row["expiryDate"] = expiryDate
		}
		a.rows = append(a.rows, row)
		created := maps.Clone(row)
		if !a.omitToken {
			created["token"] = "created-once"
		}
		w.WriteHeader(http.StatusCreated)
		accessResponse(w, []any{created})
		return
	}

	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/user/tokens/"))
	index, row := a.row(id)
	if err != nil || (r.Method != http.MethodPut && r.Method != http.MethodDelete) {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body := accessRequest(a.t, r)
	a.bodies = append(a.bodies, body)
	if row == nil && !a.bareForbidden {
		accessError(w, http.StatusForbidden, "does-not-exist")
		return
	}
	if row == nil || foreign {
		// The token of another user is refused without a body.
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodDelete {
		a.rows = append(a.rows[:index], a.rows[index+1:]...)
		accessResponse(w, []any{})
		return
	}
	if a.reject != 0 {
		accessError(w, a.reject, "The name \"reserved-name\" is reserved.")
		return
	}
	if a.beforeUpdate != nil {
		a.beforeUpdate(row)
	}
	if !sameApiTokenVersion(body["modified"], row["modified"]) {
		accessError(w, http.StatusBadRequest, "The record has been edited in the meantime.")
		return
	}
	row["name"], row["enabled"], row["modified"] = body["name"], body["enabled"], a.nextVersion()
	delete(row, "expiryDate")
	if expiryDate, ok := body["expiryDate"]; ok {
		row["expiryDate"] = expiryDate
	}
	accessResponse(w, []any{row})
}

// sameApiTokenVersion compares two versions as instants, the client and the API write the
// UTC offset differently.
func sameApiTokenVersion(sent, stored any) bool {
	parse := func(value any) (time.Time, bool) {
		text, _ := value.(string)
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700"} {
			if parsed, err := time.Parse(layout, text); err == nil {
				return parsed, true
			}
		}
		return time.Time{}, false
	}
	a, okA := parse(sent)
	b, okB := parse(stored)
	return okA && okB && a.Equal(b)
}

func apiTokenConfig(values map[string]any) *terraform.ResourceConfig {
	return terraform.NewResourceConfigRaw(values)
}

// applyApiToken plans the config against the state and applies the plan, like one
// terraform apply without the refresh.
func applyApiToken(t *testing.T, client any, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceState, error) {
	t.Helper()
	r := resourceMyrasecApiToken()
	diff, err := r.Diff(context.Background(), state, apiTokenConfig(config), client)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil {
		t.Fatal("expected a change to apply")
	}
	next, diags := r.Apply(context.Background(), state, diff, client)
	if diags.HasError() {
		return next, diagnosticsError(diags)
	}
	return next, nil
}

func requireNoApiTokenDiff(t *testing.T, client any, state *terraform.InstanceState, config map[string]any) {
	t.Helper()
	diff, err := resourceMyrasecApiToken().Diff(context.Background(), state, apiTokenConfig(config), client)
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil && len(diff.Attributes) > 0 {
		t.Fatalf("plan is not empty: %v", diff.Attributes)
	}
}

// TestApiTokenLifecycle walks plan, apply, refresh and plan again for a created token, then
// an update in place and the destroy.
func TestApiTokenLifecycle(t *testing.T) {
	api := &apiTokenAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecApiToken()
	ctx := context.Background()

	config := map[string]any{"name": "deploy", "expiry_date": "2027-01-01T12:00:00+01:00"}
	state, err := applyApiToken(t, client, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	if body := api.bodies[0]; body["name"] != "deploy" || body["enabled"] != true || body["expiryDate"] != "2027-01-01T12:00:00+0100" || len(body) != 3 {
		t.Errorf("create body %v", body)
	}
	if state.ID != "7" || state.Attributes["token_id"] != "7" || state.Attributes["token"] != "created-once" || state.Attributes["enabled"] != "true" || state.Attributes["user_id"] != strconv.Itoa(apiTokenOwner) {
		t.Fatalf("created state %v", state.Attributes)
	}

	// The list never carries the token string, a refresh keeps the one from the create.
	state, diags := r.RefreshWithoutUpgrade(ctx, state, client)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if state.Attributes["token"] != "created-once" || state.Attributes["expiry_date"] != "2027-01-01T12:00:00+01:00" {
		t.Fatalf("refreshed state %v", state.Attributes)
	}
	requireNoApiTokenDiff(t, client, state, config)
	// The same instant written in another offset is not a change.
	requireNoApiTokenDiff(t, client, state, map[string]any{"name": "deploy", "expiry_date": "2027-01-01T11:00:00Z"})

	// The token is used after the refresh, which moves its version: the update has to send
	// the current one, not the one in the state.
	api.use()
	state, err = applyApiToken(t, client, state, map[string]any{"name": "paused", "enabled": false})
	if err != nil {
		t.Fatal(err)
	}
	update := api.bodies[1]
	if update["name"] != "paused" || update["enabled"] != false || update["id"] != float64(7) {
		t.Errorf("update body %v", update)
	}
	for _, key := range []string{"expiryDate", "token"} {
		if _, ok := update[key]; ok {
			t.Errorf("update sent %s: %v", key, update)
		}
	}
	if state.Attributes["name"] != "paused" || state.Attributes["enabled"] != "false" || state.Attributes["expiry_date"] != "" || state.Attributes["token"] != "created-once" {
		t.Fatalf("updated state %v", state.Attributes)
	}
	requireNoApiTokenDiff(t, client, state, map[string]any{"name": "paused", "enabled": false})

	if _, diags := r.Apply(ctx, state, &terraform.InstanceDiff{Destroy: true}, client); diags.HasError() {
		t.Fatal(diags)
	}
	if last := api.requests[len(api.requests)-1]; last != "DELETE /user/tokens/7" || len(api.rows) != 0 {
		t.Fatalf("last request %s, remaining tokens %v", last, api.rows)
	}
}

// TestApiTokenRejectedUpdateKeepsState covers an update the API refuses: the state must keep
// the values the API still holds, otherwise the next plan would be empty.
func TestApiTokenRejectedUpdateKeepsState(t *testing.T) {
	api := &apiTokenAPI{t: t}
	client := domainTestClient(t, api)

	state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy", "expiry_date": "2027-01-01T12:00:00+01:00"})
	if err != nil {
		t.Fatal(err)
	}

	api.reject = http.StatusBadRequest
	config := map[string]any{"name": "reserved-name", "enabled": false}
	next, err := applyApiToken(t, client, state, config)
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected the API error, got %v", err)
	}
	if updates := api.count("PUT /user/tokens/7"); updates != 1 {
		t.Fatalf("a refusal for another reason must not be repeated, got %d updates: %v", updates, api.requests)
	}
	if next == nil || next.Attributes["name"] != "deploy" || next.Attributes["enabled"] != "true" || next.Attributes["expiry_date"] != "2027-01-01T12:00:00+01:00" || next.Attributes["token"] != "created-once" {
		t.Fatalf("state after the rejected update %v", next)
	}

	diff, err := resourceMyrasecApiToken().Diff(context.Background(), next, apiTokenConfig(config), client)
	if err != nil || diff == nil || diff.Attributes["name"] == nil {
		t.Fatalf("the rejected change must be planned again: %v %v", diff, err)
	}
}

// TestApiTokenChangedOutsideTerraform covers a token that was edited between the refresh and
// the update, for example disabled after a leak. The update sends the current version, so the
// API would accept it: the provider has to refuse to overwrite the edit.
func TestApiTokenChangedOutsideTerraform(t *testing.T) {
	for attribute, edit := range map[string]func(row map[string]any){
		"name":        func(row map[string]any) { row["name"] = "renamed-elsewhere" },
		"enabled":     func(row map[string]any) { row["enabled"] = false },
		"expiry_date": func(row map[string]any) { row["expiryDate"] = "2026-12-24T00:00:00+0000" },
	} {
		t.Run(attribute, func(t *testing.T) {
			api := &apiTokenAPI{t: t}
			client := domainTestClient(t, api)

			state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy"})
			if err != nil {
				t.Fatal(err)
			}

			edit(api.rows[0])
			api.use()

			config := map[string]any{"name": "renamed"}
			next, err := applyApiToken(t, client, state, config)
			if err == nil || !strings.Contains(err.Error(), "changed outside of Terraform") || !strings.Contains(err.Error(), "("+attribute+")") {
				t.Fatalf("expected the update to be refused for %s, got %v", attribute, err)
			}
			if api.count("PUT /user/tokens/7") != 0 {
				t.Fatalf("the edit was overwritten: %v", api.requests)
			}
			if next == nil || next.Attributes["name"] != "deploy" {
				t.Fatalf("state after the refused update %v", next)
			}

			// The refresh shows the edit, the plan made from it may be applied.
			refreshed, diags := resourceMyrasecApiToken().RefreshWithoutUpgrade(context.Background(), next, client)
			if diags.HasError() {
				t.Fatal(diags)
			}
			applied, err := applyApiToken(t, client, refreshed, config)
			if err != nil || applied.Attributes["name"] != "renamed" || applied.Attributes["enabled"] != "true" || applied.Attributes["expiry_date"] != "" {
				t.Fatalf("apply after the refresh: %v %v", applied, err)
			}
		})
	}
}

// TestApiTokenUsedDuringUpdate covers a token that authenticates a request between the read
// of its version and the update. The API refuses such an update like one of an edited
// record, although nothing the configuration manages has changed.
func TestApiTokenUsedDuringUpdate(t *testing.T) {
	const update = "PUT /user/tokens/7"
	config := map[string]any{"name": "renamed"}

	created := func(t *testing.T) (*apiTokenAPI, *myrasec.API, *terraform.InstanceState) {
		api := &apiTokenAPI{t: t}
		client := domainTestClient(t, api)
		state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy"})
		if err != nil {
			t.Fatal(err)
		}
		return api, client, state
	}

	t.Run("repeated with the new version", func(t *testing.T) {
		api, client, state := created(t)
		api.beforeUpdate = func(map[string]any) {
			if api.count(update) < 3 {
				api.use()
			}
		}

		next, err := applyApiToken(t, client, state, config)
		if err != nil {
			t.Fatal(err)
		}
		if api.count(update) != 3 || next.Attributes["name"] != "renamed" || api.rows[0]["name"] != "renamed" {
			t.Fatalf("state %v, token %v, requests %v", next.Attributes, api.rows[0], api.requests)
		}
	})

	t.Run("gives up", func(t *testing.T) {
		api, client, state := created(t)
		api.beforeUpdate = func(map[string]any) { api.use() }

		next, err := applyApiToken(t, client, state, config)
		if err == nil || !strings.Contains(err.Error(), "changed during each of") || !strings.Contains(err.Error(), "edited in the meantime") {
			t.Fatalf("expected the update to give up, got %v", err)
		}
		if api.count(update) != apiTokenUpdateAttempts {
			t.Fatalf("%d updates: %v", api.count(update), api.requests)
		}
		if next == nil || next.Attributes["name"] != "deploy" || api.rows[0]["name"] != "deploy" {
			t.Fatalf("state %v, token %v", next, api.rows[0])
		}
	})

	// The repeated update must not carry the planned values over an edit that happened in
	// the same gap.
	t.Run("edited as well", func(t *testing.T) {
		api, client, state := created(t)
		api.beforeUpdate = func(row map[string]any) {
			row["enabled"] = false
			api.use()
		}

		next, err := applyApiToken(t, client, state, config)
		if err == nil || !strings.Contains(err.Error(), "changed outside of Terraform") || !strings.Contains(err.Error(), "(enabled)") {
			t.Fatalf("expected the update to be refused, got %v", err)
		}
		if api.count(update) != 1 || api.rows[0]["enabled"] != false || api.rows[0]["name"] != "deploy" {
			t.Fatalf("token %v, requests %v", api.rows[0], api.requests)
		}
		if next == nil || next.Attributes["name"] != "deploy" || next.Attributes["enabled"] != "true" {
			t.Fatalf("state after the refused update %v", next)
		}
	})
}

// TestApiTokenUpdateWithCachedList covers a provider with the response cache on. The list
// read earlier in the run holds the version of that moment: an update built on it is refused
// for every token in use and costs one of the attempts.
func TestApiTokenUpdateWithCachedList(t *testing.T) {
	api := &apiTokenAPI{t: t}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	client, err := (Config{APIToken: "token", Language: "en", APIBaseURL: server.URL + "/%s", APICacheTTL: 30}).Client()
	if err != nil {
		t.Fatal(err)
	}

	state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy"})
	if err != nil {
		t.Fatal(err)
	}
	// The refresh leaves the list in the cache, then the token is used.
	state, diags := resourceMyrasecApiToken().RefreshWithoutUpgrade(context.Background(), state, client)
	if diags.HasError() {
		t.Fatal(diags)
	}
	api.use()

	next, err := applyApiToken(t, client, state, map[string]any{"name": "renamed"})
	if err != nil {
		t.Fatal(err)
	}
	if updates := api.count("PUT /user/tokens/7"); updates != 1 || next.Attributes["name"] != "renamed" {
		t.Fatalf("%d updates, state %v, requests %v", updates, next.Attributes, api.requests)
	}
}

// TestApiTokenDeletedOutsideTerraform covers a token that no longer exists: the refresh
// drops it from the state, an update reports it and a destroy succeeds. The API answers a
// write to a missing token with the not-found violation. The second run answers without it
// and the destroy still has to succeed, because the list no longer holds the token.
func TestApiTokenDeletedOutsideTerraform(t *testing.T) {
	for _, bareForbidden := range []bool{false, true} {
		api := &apiTokenAPI{t: t, bareForbidden: bareForbidden}
		client := domainTestClient(t, api)
		r := resourceMyrasecApiToken()
		ctx := context.Background()

		state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy"})
		if err != nil {
			t.Fatal(err)
		}
		api.rows = nil

		if _, err := applyApiToken(t, client, state, map[string]any{"name": "renamed"}); err == nil || !strings.Contains(err.Error(), "no longer exists") {
			t.Fatalf("update of a missing token: %v", err)
		}
		if _, diags := r.Apply(ctx, state, &terraform.InstanceDiff{Destroy: true}, client); diags.HasError() {
			t.Fatalf("destroy of a missing token: %v", diags)
		}
		if api.count("DELETE /user/tokens/7") != 1 {
			t.Fatalf("destroy did not reach the API: %v", api.requests)
		}
		refreshed, diags := r.RefreshWithoutUpgrade(ctx, state, client)
		if diags.HasError() || (refreshed != nil && refreshed.ID != "") {
			t.Fatalf("refresh of a missing token: %v %v", refreshed, diags)
		}
	}
}

// TestApiTokenOfAnotherUser covers a provider that is switched to the credentials of another
// user. The API hides the token from that user, which must not be taken for a deleted token:
// the token would leave the state while it still works for its owner.
func TestApiTokenOfAnotherUser(t *testing.T) {
	api := &apiTokenAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecApiToken()
	ctx := context.Background()

	state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy"})
	if err != nil {
		t.Fatal(err)
	}

	api.user = apiTokenOwner + 1
	const refused = "belongs to user 5, the provider is authenticated as user 6"

	if _, diags := r.RefreshWithoutUpgrade(ctx, state, client); !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), refused) {
		t.Fatalf("refresh as another user: %v", diags)
	}
	if _, err := applyApiToken(t, client, state, map[string]any{"name": "renamed"}); err == nil || !strings.Contains(err.Error(), refused) {
		t.Fatalf("update as another user: %v", err)
	}
	if _, diags := r.Apply(ctx, state, &terraform.InstanceDiff{Destroy: true}, client); !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), refused) {
		t.Fatalf("destroy as another user: %v", diags)
	}
	if len(api.rows) != 1 || api.rows[0]["name"] != "deploy" || api.count("PUT /user/tokens/7") != 0 {
		t.Fatalf("the token of the other user was touched: %v %v", api.rows, api.requests)
	}

	// Back as the owner the token is managed as before.
	api.user = 0
	refreshed, diags := r.RefreshWithoutUpgrade(ctx, state, client)
	if diags.HasError() || refreshed == nil || refreshed.ID != "7" {
		t.Fatalf("refresh as the owner: %v %v", refreshed, diags)
	}
	requireNoApiTokenDiff(t, client, refreshed, map[string]any{"name": "deploy"})
}

// TestApiTokenCreateWithoutTokenString covers a create response without the token string:
// the token exists but cannot be used. The apply fails and keeps the ID, Terraform marks a
// resource whose create failed with an ID as tainted and replaces it on the next apply.
func TestApiTokenCreateWithoutTokenString(t *testing.T) {
	api := &apiTokenAPI{t: t, omitToken: true}
	client := domainTestClient(t, api)

	state, err := applyApiToken(t, client, nil, map[string]any{"name": "deploy"})
	if err == nil || !strings.Contains(err.Error(), "token string") {
		t.Fatalf("expected an error, got %v", err)
	}
	if state == nil || state.ID != "7" || state.Attributes["token"] != "" {
		t.Fatalf("the created token must stay in the state: %v", state)
	}
}

func TestApiTokenImport(t *testing.T) {
	api := &apiTokenAPI{t: t, rows: []map[string]any{
		{"id": 7, "name": "deploy", "enabled": false, "created": "2026-10-01T00:00:00+0000", "modified": "2026-10-01T00:00:00+0000", "expiryDate": "2027-01-01T12:00:00+0100"},
		{"id": 9, "name": "ci:deploy:7", "enabled": true, "created": "2026-10-01T00:00:00+0000", "modified": "2026-10-01T00:00:00+0000"},
	}}
	client := domainTestClient(t, api)
	r := resourceMyrasecApiToken()
	ctx := context.Background()

	for _, id := range []string{"", "7", ":", "deploy", "deploy:", "deploy:0", "deploy:-7", "deploy:seven", "deploy:7:", "deploy:7:seven", "deploy:7 ", ":7"} {
		d := r.TestResourceData()
		d.SetId(id)
		if _, err := r.Importer.StateContext(ctx, d, client); err == nil {
			t.Errorf("accepted %q", id)
		}
	}

	d := r.TestResourceData()
	d.SetId("deploy:8")
	if _, err := r.Importer.StateContext(ctx, d, client); err == nil {
		t.Error("imported a token that does not exist")
	}

	d = r.TestResourceData()
	d.SetId("deploy:7")
	imported, err := r.Importer.StateContext(ctx, d, client)
	if err != nil || len(imported) != 1 {
		t.Fatalf("import: %v %v", imported, err)
	}
	state := imported[0].State()
	if state.ID != "7" || state.Attributes["name"] != "deploy" || state.Attributes["enabled"] != "false" || state.Attributes["expiry_date"] != "2027-01-01T12:00:00+01:00" || state.Attributes["token"] != "" || state.Attributes["user_id"] != strconv.Itoa(apiTokenOwner) {
		t.Fatalf("imported state %v", state.Attributes)
	}
	requireNoApiTokenDiff(t, client, state, map[string]any{"name": "deploy", "enabled": false, "expiry_date": "2027-01-01T12:00:00+01:00"})

	// The name of a token may contain colons: the ID is the part after the last one, even when
	// the name ends in the ID of another token.
	d = r.TestResourceData()
	d.SetId("ci:deploy:7:9")
	imported, err = r.Importer.StateContext(ctx, d, client)
	if err != nil || len(imported) != 1 {
		t.Fatalf("import with colons in the name: %v %v", imported, err)
	}
	state = imported[0].State()
	if state.ID != "9" || state.Attributes["name"] != "ci:deploy:7" || state.Attributes["enabled"] != "true" {
		t.Fatalf("imported state %v", state.Attributes)
	}
	requireNoApiTokenDiff(t, client, state, map[string]any{"name": "ci:deploy:7"})
}

// TestParseApiTokenImportID checks the import ID on its own: the read refuses some of the
// IDs too, so the import test cannot tell which step refused them.
func TestParseApiTokenImportID(t *testing.T) {
	tests := []struct {
		importID string
		want     int // 0 for an ID that has to be refused
	}{
		{"deploy:7", 7},
		{"deploy:007", 7},
		{"ci:deploy:7", 7},
		{"ci:deploy:7:9", 9},
		{"", 0},
		{"7", 0},
		{":", 0},
		{":7", 0},
		{"deploy", 0},
		{"deploy:", 0},
		{"deploy:0", 0},
		{"deploy:-7", 0},
		{"deploy:seven", 0},
		{"deploy:7:", 0},
		{"deploy:7 ", 0},
	}

	for _, tt := range tests {
		got, err := parseApiTokenImportID(tt.importID)
		if tt.want == 0 {
			if err == nil {
				t.Errorf("accepted %q as %d", tt.importID, got)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("%q: expected %d, got %d (%v)", tt.importID, tt.want, got, err)
		}
	}
}

// TestApiTokenOnSecondPage covers a user with more tokens than one page holds.
func TestApiTokenOnSecondPage(t *testing.T) {
	api := &apiTokenAPI{t: t}
	for id := 1; id <= listPageSize+1; id++ {
		api.rows = append(api.rows, map[string]any{"id": id, "name": "token-" + strconv.Itoa(id), "enabled": true, "modified": "2026-10-01T00:00:00+0000"})
	}
	client := domainTestClient(t, api)

	state := &terraform.InstanceState{ID: strconv.Itoa(listPageSize + 1), Attributes: map[string]string{"name": "stale"}}
	state, diags := resourceMyrasecApiToken().RefreshWithoutUpgrade(context.Background(), state, client)
	if diags.HasError() || state == nil || state.Attributes["name"] != "token-"+strconv.Itoa(listPageSize+1) {
		t.Fatalf("state=%v diags=%v", state, diags)
	}
}

func TestApiTokenSchemaValidation(t *testing.T) {
	provider := Provider()
	for _, config := range []map[string]any{
		{},
		{"name": " "},
		{"name": "deploy", "expiry_date": "tomorrow"},
		{"name": "deploy", "token": "configured"},
	} {
		if diags := provider.ValidateResource("myrasec_api_token", terraform.NewResourceConfigRaw(config)); !diags.HasError() {
			t.Errorf("accepted invalid config %v", config)
		}
	}
	for _, config := range []map[string]any{
		{"name": "deploy"},
		{"name": "deploy", "enabled": false, "expiry_date": "2027-01-01T12:00:00+0100"},
	} {
		if diags := provider.ValidateResource("myrasec_api_token", terraform.NewResourceConfigRaw(config)); diags.HasError() {
			t.Errorf("rejected valid config %v: %v", config, diags)
		}
	}
	if !resourceMyrasecApiToken().Schema["token"].Sensitive {
		t.Error("the token string must be sensitive")
	}
}

func TestApiTokensDataSource(t *testing.T) {
	api := &apiTokenAPI{t: t, rows: []map[string]any{
		{"id": 7, "name": "deploy", "enabled": true, "created": "2026-10-01T00:00:00+0000", "modified": "2026-10-02T00:00:00+0000", "expiryDate": "2027-01-01T12:00:00+0100", "lastUsedDate": "2026-10-03T00:00:00+0000", "token": "must-not-leak"},
		{"id": 8, "name": "backup", "enabled": false, "created": "2026-10-01T00:00:00+0000", "modified": "2026-10-01T00:00:00+0000"},
	}}
	client := domainTestClient(t, api)
	ds := dataSourceMyrasecApiTokens()
	ctx := context.Background()

	all := ds.TestResourceData()
	if diags := ds.ReadContext(ctx, all, client); diags.HasError() {
		t.Fatal(diags)
	}
	if all.Get("tokens.#") != 2 || all.Get("tokens.0.id") != 7 || all.Get("tokens.0.last_used_date") != "2026-10-03T00:00:00Z" ||
		all.Get("tokens.0.expiry_date") != "2027-01-01T12:00:00+01:00" || all.Get("tokens.1.enabled") != false || all.Get("tokens.1.last_used_date") != "" {
		t.Fatalf("tokens %v", all.Get("tokens"))
	}
	if strings.Contains(fmt.Sprint(all.State().Attributes), "must-not-leak") {
		t.Fatal("the data source exposes a token string")
	}

	filtered := ds.TestResourceData()
	if err := filtered.Set("filter", []any{map[string]any{"name": "back"}}); err != nil {
		t.Fatal(err)
	}
	if diags := ds.ReadContext(ctx, filtered, client); diags.HasError() {
		t.Fatal(diags)
	}
	if filtered.Get("tokens.#") != 1 || filtered.Get("tokens.0.name") != "backup" || api.searches[len(api.searches)-1] != "back" {
		t.Fatalf("filtered tokens %v, searches %v", filtered.Get("tokens"), api.searches)
	}
	if all.Id() == "" || all.Id() == filtered.Id() {
		t.Errorf("data source IDs %q and %q", all.Id(), filtered.Id())
	}
}
