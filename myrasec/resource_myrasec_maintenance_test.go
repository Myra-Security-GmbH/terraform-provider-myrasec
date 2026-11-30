package myrasec

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const unknownConfigValue = "74D93920-ED26-11E3-AC10-0800200C9A66"

func diffMaintenance(t *testing.T, start, end any) error {
	t.Helper()

	res := resourceMyrasecMaintenance()
	cfg := terraform.NewResourceConfigRaw(map[string]any{
		"subdomain_name": "www.example.com",
		"content":        "<html><body>Maintenance</body></html>",
		"start":          start,
		"end":            end,
	})

	_, err := res.Diff(context.Background(), nil, cfg, nil)
	return err
}

func TestMaintenanceDiffUnknownEndDoesNotPanic(t *testing.T) {
	start := time.Now().UTC().Format(time.RFC3339)

	if err := diffMaintenance(t, start, unknownConfigValue); err != nil {
		t.Fatalf("unexpected diff error: %v", err)
	}
}

func TestMaintenanceDiffUnknownStartDoesNotPanic(t *testing.T) {
	end := time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339)

	if err := diffMaintenance(t, unknownConfigValue, end); err != nil {
		t.Fatalf("unexpected diff error: %v", err)
	}
}

func TestMaintenanceDiffPastEndOnCreate(t *testing.T) {
	start := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	end := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)

	err := diffMaintenance(t, start, end)
	if err == nil || !strings.Contains(err.Error(), "can not be created in the past") {
		t.Fatalf("expected past-date error, got: %v", err)
	}
}

func TestMaintenanceDiffEndBeforeStart(t *testing.T) {
	start := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	end := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)

	err := diffMaintenance(t, start, end)
	if err == nil || !strings.Contains(err.Error(), "end date should not be before start date") {
		t.Fatalf("expected end-before-start error, got: %v", err)
	}
}

func TestMaintenanceDiffUnknownStartPastEndStillRejected(t *testing.T) {
	end := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)

	err := diffMaintenance(t, unknownConfigValue, end)
	if err == nil || !strings.Contains(err.Error(), "can not be created in the past") {
		t.Fatalf("expected past-date error with unknown start, got: %v", err)
	}
}

const maintenanceRoute = "/domain/1/www.example.com/maintenances"

// maintenanceAPI is an in-memory stand-in for the maintenance routes of one subdomain. Like
// the API it lists every maintenance of the domain with its content. It refuses a write
// that names no source or two sources for the content and an update that does not carry
// the current version. The versions are compared as formatted dates like the API does, so
// the same instant with another UTC offset is a mismatch.
type maintenanceAPI struct {
	t        *testing.T
	rows     []map[string]any
	requests []string
	bodies   []map[string]any
	version  int
	created  int
}

// content mirrors the rule of the API for the page of a written maintenance: exactly one
// of content and contentFrom. The latter names a subdomain whose most recent maintenance
// is copied. The second return value is the refusal of the API.
func (a *maintenanceAPI) content(body map[string]any) (string, string) {
	content, _ := body["content"].(string)
	from, _ := body["contentFrom"].(string)
	switch {
	case content != "" && from != "":
		return "", "maintenance.object.ambiguous"
	case content == "" && from == "":
		return "", "maintenance.content.empty"
	case from == "":
		return content, ""
	}
	for i := len(a.rows) - 1; i >= 0; i-- {
		if copied, ok := a.rows[i]["content"].(string); ok && a.rows[i]["fqdn"] == strings.TrimSuffix(from, ".") {
			return copied, ""
		}
	}
	return "", "maintenance.content_from.invalid"
}

func (a *maintenanceAPI) nextVersion() string {
	a.version++
	return fmt.Sprintf("2026-10-01T00:00:%02d+0100", a.version)
}

// seed stores a maintenance.
func (a *maintenanceAPI) seed(id int, fqdn string, content, start, end any) {
	version := a.nextVersion()
	a.rows = append(a.rows, map[string]any{"id": id, "fqdn": fqdn, "active": false, "created": version, "modified": version,
		"start": start, "end": end, "content": content})
}

// row returns the stored maintenance with the passed ID, nil when there is none.
func (a *maintenanceAPI) row(id int) map[string]any {
	for _, row := range a.rows {
		if row["id"] == id {
			return row
		}
	}
	return nil
}

func (a *maintenanceAPI) count(request string) int {
	count := 0
	for _, r := range a.requests {
		if r == request {
			count++
		}
	}
	return count
}

func (a *maintenanceAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))

	if r.URL.Path == "/domains" && r.Method == http.MethodGet {
		domains := []any{}
		if page <= 1 {
			domains = append(domains, map[string]any{"id": 1, "name": "example.com"})
		}
		accessResponse(w, domains)
		return
	}

	if (r.URL.Path == "/subdomains" || r.URL.Path == "/domain/1/subdomains") && r.Method == http.MethodGet {
		subdomains := []any{}
		if page <= 1 {
			subdomains = append(subdomains, map[string]any{"id": 5, "label": "www.example.com.", "domainName": "example.com"})
		}
		accessResponse(w, subdomains)
		return
	}

	if r.URL.Path == maintenanceRoute && r.Method == http.MethodGet {
		listed := []any{}
		if page <= 1 {
			for _, row := range a.rows {
				listed = append(listed, row)
			}
		}
		accessResponse(w, listed)
		return
	}

	if r.URL.Path == maintenanceRoute && r.Method == http.MethodPost {
		body := accessRequest(a.t, r)
		a.bodies = append(a.bodies, body)
		content, refusal := a.content(body)
		if refusal != "" {
			accessError(w, http.StatusBadRequest, refusal)
			return
		}
		a.created++
		id := 100 + a.created
		a.seed(id, "www.example.com", content, body["start"], body["end"])
		accessResponse(w, []any{a.row(id)})
		return
	}

	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, maintenanceRoute+"/"))
	row := a.row(id)
	if err != nil || row == nil || r.Method != http.MethodPut {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body := accessRequest(a.t, r)
	a.bodies = append(a.bodies, body)
	content, refusal := a.content(body)
	if refusal != "" {
		accessError(w, http.StatusBadRequest, refusal)
		return
	}
	sent, sentOK := maintenanceTime(body["modified"])
	stored, storedOK := maintenanceTime(row["modified"])
	if !sentOK || !storedOK || sent.Format(time.RFC3339) != stored.Format(time.RFC3339) {
		accessError(w, http.StatusBadRequest, "The record has been edited in the meantime.")
		return
	}
	row["start"], row["end"], row["content"], row["modified"] = body["start"], body["end"], content, a.nextVersion()
	accessResponse(w, []any{row})
}

// maintenanceTime parses a date of a request or a stored maintenance, the client and the
// API write the UTC offset differently.
func maintenanceTime(value any) (time.Time, bool) {
	text, _ := value.(string)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700"} {
		if parsed, err := time.Parse(layout, text); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

// sameMaintenanceInstant reports whether two dates name the same point in time.
func sameMaintenanceInstant(a, b any) bool {
	first, firstOK := maintenanceTime(a)
	second, secondOK := maintenanceTime(b)
	return firstOK && secondOK && first.Equal(second)
}

// applyMaintenance plans the config against the state and applies the plan, like one
// terraform apply without the refresh.
func applyMaintenance(t *testing.T, client *myrasec.API, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceState, error) {
	t.Helper()
	r := resourceMyrasecMaintenance()
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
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

func maintenanceConfig(content string, end time.Time) map[string]any {
	start := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	return map[string]any{
		"subdomain_name": "www.example.com",
		"content":        content,
		"start":          start.Format(time.RFC3339),
		"end":            end.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
}

// otherMaintenancePage is the content of a maintenance the tests do not manage.
const otherMaintenancePage = "<html><body>Another subdomain</body></html>"

// existingMaintenance stores the maintenance 11 in the API and returns the refreshed state
// of it, the state a plan starts from. The state carries the domain ID like one written by
// an earlier apply, which spares the lookup of the domain. The list of the API covers the
// whole domain, so a maintenance of another subdomain comes first in it.
func existingMaintenance(t *testing.T, api *maintenanceAPI, client *myrasec.API, content string, end time.Time) *terraform.InstanceState {
	t.Helper()
	config := maintenanceConfig(content, end)
	api.seed(7, "shop.example.com", otherMaintenancePage, config["start"], config["end"])
	api.seed(11, "www.example.com", content, config["start"], config["end"])

	state := &terraform.InstanceState{ID: "11", Attributes: map[string]string{"id": "11", "subdomain_name": "www.example.com", "domain_id": "1"}}
	state, diags := resourceMyrasecMaintenance().RefreshWithoutUpgrade(context.Background(), state, client)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if state.ID != "11" || state.Attributes["content"] != "" || state.Attributes["content_hash"] != createContentHash(content) {
		t.Fatalf("refreshed state %v", state.Attributes)
	}
	return state
}

// TestMaintenanceUpdateWithoutContentChange moves the end of a maintenance and leaves its
// content alone. The state holds only the hash of the content and the API refuses a write
// without content, so the update has to send the content the API holds.
func TestMaintenanceUpdateWithoutContentChange(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecMaintenance()
	ctx := context.Background()

	end := time.Now().Add(2 * time.Hour)
	state := existingMaintenance(t, api, client, page, end)

	later := maintenanceConfig(page, end.Add(time.Hour))
	state, err := applyMaintenance(t, client, state, later)
	if err != nil {
		t.Fatalf("update without a content change: %v", err)
	}
	update := api.bodies[len(api.bodies)-1]
	if update["content"] != page || update["id"] != float64(11) {
		t.Errorf("update body %v", update)
	}
	if row := api.row(11); row["content"] != page || !sameMaintenanceInstant(row["end"], later["end"]) {
		t.Errorf("maintenance after the update %v", row)
	}
	if other := api.row(7); other["content"] != otherMaintenancePage || api.count("PUT "+maintenanceRoute+"/11") != 1 {
		t.Errorf("other maintenance %v, requests %v", other, api.requests)
	}
	if state.Attributes["content"] != "" || state.Attributes["content_hash"] != createContentHash(page) || state.Attributes["end"] != later["end"] {
		t.Fatalf("updated state %v", state.Attributes)
	}
	if diff, err := r.Diff(ctx, state, terraform.NewResourceConfigRaw(later), client); err != nil || (diff != nil && len(diff.Attributes) > 0) {
		t.Fatalf("plan after the update is not empty: %v %v", diff, err)
	}
}

// TestMaintenanceUpdateWithContentChange sends the configured content when it changed.
func TestMaintenanceUpdateWithContentChange(t *testing.T) {
	const page, changed = "<html><body>Maintenance</body></html>", "<html><body>Back soon</body></html>"
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)

	end := time.Now().Add(2 * time.Hour)
	state := existingMaintenance(t, api, client, page, end)

	state, err := applyMaintenance(t, client, state, maintenanceConfig(changed, end))
	if err != nil {
		t.Fatal(err)
	}
	if update := api.bodies[len(api.bodies)-1]; update["content"] != changed {
		t.Errorf("update body %v", update)
	}
	if row := api.row(11); row["content"] != changed || state.Attributes["content_hash"] != createContentHash(changed) || state.Attributes["content"] != "" {
		t.Fatalf("maintenance %v, state %v", row, state.Attributes)
	}
}

// TestMaintenanceUpdateAfterImport covers the state an import leaves behind: it never held
// the content, the first change of another argument still has to send one.
func TestMaintenanceUpdateAfterImport(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecMaintenance()

	end := time.Now().Add(2 * time.Hour)
	existingMaintenance(t, api, client, page, end)

	d := r.Data(nil)
	d.SetId("www.example.com:11")
	imported, err := r.Importer.StateContext(context.Background(), d, client)
	if err != nil || len(imported) != 1 {
		t.Fatalf("import: %v %v", imported, err)
	}
	state := imported[0].State()
	if state.ID != "11" || state.Attributes["content"] != "" || state.Attributes["content_hash"] != createContentHash(page) {
		t.Fatalf("imported state %v", state.Attributes)
	}

	later := maintenanceConfig(page, end.Add(time.Hour))
	if _, err := applyMaintenance(t, client, state, later); err != nil {
		t.Fatalf("update after the import: %v", err)
	}
	if row := api.row(11); row["content"] != page || !sameMaintenanceInstant(row["end"], later["end"]) {
		t.Errorf("maintenance after the update %v", row)
	}
}

// TestMaintenanceUpdateOfChangedMaintenance changes the maintenance behind the back of
// Terraform after the refresh. The update must not write over it: the API refuses the
// outdated version and neither content is lost.
func TestMaintenanceUpdateOfChangedMaintenance(t *testing.T) {
	const page, foreign = "<html><body>Maintenance</body></html>", "<html><body>Edited elsewhere</body></html>"
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)

	end := time.Now().Add(2 * time.Hour)
	state := existingMaintenance(t, api, client, page, end)
	api.row(11)["content"], api.row(11)["modified"] = foreign, api.nextVersion()

	_, err := applyMaintenance(t, client, state, maintenanceConfig(page, end.Add(time.Hour)))
	if err == nil || !strings.Contains(err.Error(), "edited in the meantime") {
		t.Fatalf("expected the update to be refused, got %v", err)
	}
	if row := api.row(11); row["content"] != foreign || !sameMaintenanceInstant(row["end"], end.UTC().Truncate(time.Second).Format(time.RFC3339)) {
		t.Errorf("maintenance was written: %v", row)
	}
}

// TestMaintenanceUpdateOfDeletedMaintenance removes the maintenance after the refresh, the
// one of the other subdomain stays.
func TestMaintenanceUpdateOfDeletedMaintenance(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)

	end := time.Now().Add(2 * time.Hour)
	state := existingMaintenance(t, api, client, page, end)
	api.rows = api.rows[:1]

	_, err := applyMaintenance(t, client, state, maintenanceConfig(page, end.Add(time.Hour)))
	if err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("expected an error for the missing maintenance, got %v", err)
	}
	if puts := api.count("PUT " + maintenanceRoute + "/11"); puts != 0 {
		t.Errorf("%d updates sent for a missing maintenance", puts)
	}
}

// copySource is the subdomain whose maintenance page the tests copy. Its page is the
// maintenance 7, which existingMaintenance and copiedMaintenance store first.
const copySource = "shop.example.com"

// maintenanceCopyConfig is a configuration that names a subdomain to copy the page from
// instead of the content.
func maintenanceCopyConfig(from string, end time.Time) map[string]any {
	config := maintenanceConfig("", end)
	delete(config, "content")
	config["content_from"] = from
	return config
}

// copiedMaintenance stores the maintenance 11 with a page copied from copySource and
// returns the refreshed state of it. The state names the source like one written by the
// apply that created the maintenance, the API itself never returns it.
func copiedMaintenance(t *testing.T, api *maintenanceAPI, client *myrasec.API, end time.Time) *terraform.InstanceState {
	t.Helper()
	config := maintenanceCopyConfig(copySource, end)
	api.seed(7, copySource, otherMaintenancePage, config["start"], config["end"])
	api.seed(11, "www.example.com", otherMaintenancePage, config["start"], config["end"])

	state := &terraform.InstanceState{ID: "11", Attributes: map[string]string{"id": "11", "subdomain_name": "www.example.com", "domain_id": "1", "content_from": copySource}}
	state, diags := resourceMyrasecMaintenance().RefreshWithoutUpgrade(context.Background(), state, client)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if state.ID != "11" || state.Attributes["content_from"] != copySource || state.Attributes["content_hash"] != createContentHash(otherMaintenancePage) {
		t.Fatalf("refreshed state %v", state.Attributes)
	}
	return state
}

// TestMaintenanceContentSources covers the check of the configuration: a maintenance names
// its content or a subdomain to copy it from, never both and never neither.
func TestMaintenanceContentSources(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	end := time.Now().Add(2 * time.Hour)

	for _, tc := range []struct {
		name    string
		content any
		from    any
		wantErr string
	}{
		{name: "content", content: page},
		{name: "content_from", from: copySource},
		{name: "both", content: page, from: copySource, wantErr: "only one of"},
		{name: "neither", wantErr: "one of"},
		{name: "empty content", content: "", wantErr: "content"},
		{name: "empty content_from", from: "", wantErr: "content_from"},
		{name: "unknown content", content: unknownConfigValue},
		{name: "unknown content_from", from: unknownConfigValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := maintenanceConfig("", end)
			delete(config, "content")
			if tc.content != nil {
				config["content"] = tc.content
			}
			if tc.from != nil {
				config["content_from"] = tc.from
			}
			diags := resourceMyrasecMaintenance().Validate(terraform.NewResourceConfigRaw(config))
			if tc.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("valid configuration was refused: %v", diagnosticsError(diags))
				}
				return
			}
			if !diags.HasError() || !strings.Contains(diagnosticsError(diags).Error(), tc.wantErr) {
				t.Fatalf("diagnostics %v, want an error containing %q", diags, tc.wantErr)
			}
		})
	}
}

// TestMaintenanceCreateWithContentFrom creates a maintenance whose page the API copies
// from another subdomain. The state keeps the configured source and the hash of the copy.
func TestMaintenanceCreateWithContentFrom(t *testing.T) {
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecMaintenance()

	config := maintenanceCopyConfig(copySource, time.Now().Add(2*time.Hour))
	api.seed(7, copySource, otherMaintenancePage, config["start"], config["end"])

	state, err := applyMaintenance(t, client, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	if len(api.bodies) != 1 || api.bodies[0]["contentFrom"] != copySource || api.bodies[0]["content"] != "" {
		t.Fatalf("create bodies %v", api.bodies)
	}
	if row := api.row(101); row == nil || row["content"] != otherMaintenancePage {
		t.Fatalf("created maintenance %v", row)
	}
	if state.ID != "101" || state.Attributes["content_from"] != copySource || state.Attributes["content"] != "" || state.Attributes["content_hash"] != createContentHash(otherMaintenancePage) {
		t.Fatalf("state after the create %v", state.Attributes)
	}
	if diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client); err != nil || (diff != nil && len(diff.Attributes) > 0) {
		t.Fatalf("plan after the create is not empty: %v %v", diff, err)
	}
}

// TestMaintenanceUpdateKeepsCopiedContent moves the end of a maintenance with a copied
// page. The source is not sent again: the API would copy the page of the source a second
// time, which has changed since.
func TestMaintenanceUpdateKeepsCopiedContent(t *testing.T) {
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecMaintenance()

	end := time.Now().Add(2 * time.Hour)
	state := copiedMaintenance(t, api, client, end)
	api.row(7)["content"] = "<html><body>Changed at the source</body></html>"

	later := maintenanceCopyConfig(copySource, end.Add(time.Hour))
	state, err := applyMaintenance(t, client, state, later)
	if err != nil {
		t.Fatal(err)
	}
	update := api.bodies[len(api.bodies)-1]
	if _, sent := update["contentFrom"]; sent || update["content"] != otherMaintenancePage {
		t.Errorf("update body %v", update)
	}
	if row := api.row(11); row["content"] != otherMaintenancePage || !sameMaintenanceInstant(row["end"], later["end"]) {
		t.Errorf("maintenance after the update %v", row)
	}
	if state.Attributes["content_from"] != copySource || state.Attributes["content_hash"] != createContentHash(otherMaintenancePage) {
		t.Fatalf("updated state %v", state.Attributes)
	}
	if diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(later), client); err != nil || (diff != nil && len(diff.Attributes) > 0) {
		t.Fatalf("plan after the update is not empty: %v %v", diff, err)
	}

	// The same name written with a trailing dot or other letter case is no new source.
	later["content_from"] = "Shop.Example.com."
	if diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(later), client); err != nil || (diff != nil && len(diff.Attributes) > 0) {
		t.Fatalf("plan for the same source in another spelling is not empty: %v %v", diff, err)
	}
}

// TestMaintenanceUpdateWithNewContentFrom names another source: the API copies its page
// and the plan announces the new hash as unknown.
func TestMaintenanceUpdateWithNewContentFrom(t *testing.T) {
	const blogPage = "<html><body>Blog</body></html>"
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecMaintenance()

	end := time.Now().Add(2 * time.Hour)
	state := copiedMaintenance(t, api, client, end)
	api.seed(8, "blog.example.com", blogPage, state.Attributes["start"], state.Attributes["end"])

	config := maintenanceCopyConfig("blog.example.com", end)
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
	if err != nil || diff == nil || diff.Attributes["content_hash"] == nil || !diff.Attributes["content_hash"].NewComputed {
		t.Fatalf("plan %v %v, want an unknown content_hash", diff, err)
	}

	state, err = applyMaintenance(t, client, state, config)
	if err != nil {
		t.Fatal(err)
	}
	update := api.bodies[len(api.bodies)-1]
	if update["contentFrom"] != "blog.example.com" || update["content"] != "" || update["id"] != float64(11) {
		t.Errorf("update body %v", update)
	}
	if row := api.row(11); row["content"] != blogPage {
		t.Errorf("maintenance after the update %v", row)
	}
	if state.Attributes["content_from"] != "blog.example.com" || state.Attributes["content_hash"] != createContentHash(blogPage) || state.Attributes["content"] != "" {
		t.Fatalf("updated state %v", state.Attributes)
	}
	if diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client); err != nil || (diff != nil && len(diff.Attributes) > 0) {
		t.Fatalf("plan after the update is not empty: %v %v", diff, err)
	}
}

// TestMaintenancePlanWithUnknownContentFrom plans an existing maintenance whose source is
// known only during the apply. It may turn out to be another source, so the hash is unknown
// already in the plan: Terraform refuses a run in which a planned value becomes unknown.
func TestMaintenancePlanWithUnknownContentFrom(t *testing.T) {
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)

	end := time.Now().Add(2 * time.Hour)
	state := copiedMaintenance(t, api, client, end)

	config := maintenanceCopyConfig(unknownConfigValue, end)
	diff, err := resourceMyrasecMaintenance().Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
	if err != nil || diff == nil || diff.Attributes["content_hash"] == nil || !diff.Attributes["content_hash"].NewComputed {
		t.Fatalf("plan %v %v, want an unknown content_hash", diff, err)
	}
}

// TestMaintenanceRefusedContentFromKeepsState names a source without a maintenance page,
// which the API refuses. The API never returns the source, so the state has to keep the
// previous one: otherwise the next plan would be empty and the copy would never happen.
func TestMaintenanceRefusedContentFromKeepsState(t *testing.T) {
	api := &maintenanceAPI{t: t}
	client := domainTestClient(t, api)
	r := resourceMyrasecMaintenance()

	end := time.Now().Add(2 * time.Hour)
	state := copiedMaintenance(t, api, client, end)

	config := maintenanceCopyConfig("missing.example.com", end)
	next, err := applyMaintenance(t, client, state, config)
	if err == nil || !strings.Contains(err.Error(), "maintenance.content_from.invalid") {
		t.Fatalf("expected the update to be refused, got %v", err)
	}
	if next == nil || next.Attributes["content_from"] != copySource || next.Attributes["content_hash"] != createContentHash(otherMaintenancePage) {
		t.Fatalf("state after the refused update %v", next)
	}
	if row := api.row(11); row["content"] != otherMaintenancePage {
		t.Errorf("maintenance was written: %v", row)
	}
	diff, err := r.Diff(context.Background(), next, terraform.NewResourceConfigRaw(config), client)
	if err != nil || diff == nil || diff.Attributes["content_from"] == nil || diff.Attributes["content_from"].New != "missing.example.com" {
		t.Fatalf("plan after the refused update %v %v, want the new source again", diff, err)
	}
}

// TestMaintenanceSwitchContentSource replaces a configured content by a source to copy
// from and the other way round. The state of the first case is also the one an import
// leaves behind, which never knows a source.
func TestMaintenanceSwitchContentSource(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	end := time.Now().Add(2 * time.Hour)

	t.Run("content to content_from", func(t *testing.T) {
		api := &maintenanceAPI{t: t}
		client := domainTestClient(t, api)
		state := existingMaintenance(t, api, client, page, end)

		state, err := applyMaintenance(t, client, state, maintenanceCopyConfig(copySource, end))
		if err != nil {
			t.Fatal(err)
		}
		update := api.bodies[len(api.bodies)-1]
		if update["contentFrom"] != copySource || update["content"] != "" {
			t.Errorf("update body %v", update)
		}
		if row := api.row(11); row["content"] != otherMaintenancePage || state.Attributes["content_from"] != copySource || state.Attributes["content_hash"] != createContentHash(otherMaintenancePage) {
			t.Fatalf("maintenance %v, state %v", row, state.Attributes)
		}
	})

	t.Run("content_from to content", func(t *testing.T) {
		api := &maintenanceAPI{t: t}
		client := domainTestClient(t, api)
		state := copiedMaintenance(t, api, client, end)

		state, err := applyMaintenance(t, client, state, maintenanceConfig(page, end))
		if err != nil {
			t.Fatal(err)
		}
		update := api.bodies[len(api.bodies)-1]
		if _, sent := update["contentFrom"]; sent || update["content"] != page {
			t.Errorf("update body %v", update)
		}
		if row := api.row(11); row["content"] != page || state.Attributes["content_from"] != "" || state.Attributes["content_hash"] != createContentHash(page) {
			t.Fatalf("maintenance %v, state %v", row, state.Attributes)
		}
	})

	// The configured content is the page that was copied: nothing to copy and nothing new
	// to send, the update only drops the source.
	t.Run("content_from to the same content", func(t *testing.T) {
		api := &maintenanceAPI{t: t}
		client := domainTestClient(t, api)
		state := copiedMaintenance(t, api, client, end)

		// Nothing is copied, the plan keeps the hash it knows.
		config := maintenanceConfig(otherMaintenancePage, end)
		diff, err := resourceMyrasecMaintenance().Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), client)
		if err != nil || diff == nil || diff.Attributes["content_from"] == nil || diff.Attributes["content_hash"] != nil {
			t.Fatalf("plan %v %v, want only the source to go", diff, err)
		}

		state, err = applyMaintenance(t, client, state, config)
		if err != nil {
			t.Fatal(err)
		}
		update := api.bodies[len(api.bodies)-1]
		if _, sent := update["contentFrom"]; sent || update["content"] != otherMaintenancePage {
			t.Errorf("update body %v", update)
		}
		if state.Attributes["content_from"] != "" || state.Attributes["content_hash"] != createContentHash(otherMaintenancePage) {
			t.Fatalf("state %v", state.Attributes)
		}
	})
}
