package myrasec

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const maintenanceTemplateRoute = "/domain/1/maintenance-templates"

// otherMaintenanceTemplate is the content of a template the tests do not manage.
const otherMaintenanceTemplate = "<html><body>Another template</body></html>"

// maintenanceTemplateAPI is an in-memory stand-in for the maintenance template routes of one
// domain. Like the API it returns the content with the list and refuses an update without
// content. It does not compare versions, the API does not either for templates.
type maintenanceTemplateAPI struct {
	t        *testing.T
	rows     []map[string]any
	requests []string
	bodies   []map[string]any
}

func (a *maintenanceTemplateAPI) seed(id int, name, content string) {
	a.rows = append(a.rows, map[string]any{"id": id, "name": name, "content": content,
		"created": "2026-10-01T00:00:00+0100", "modified": "2026-10-01T00:00:00+0100"})
}

// row returns the stored template with the passed ID, nil when there is none.
func (a *maintenanceTemplateAPI) row(id int) map[string]any {
	for _, row := range a.rows {
		if row["id"] == id {
			return row
		}
	}
	return nil
}

func (a *maintenanceTemplateAPI) count(request string) int {
	count := 0
	for _, r := range a.requests {
		if r == request {
			count++
		}
	}
	return count
}

func (a *maintenanceTemplateAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests = append(a.requests, r.Method+" "+r.URL.Path)

	if r.URL.Path == maintenanceTemplateRoute && r.Method == http.MethodGet {
		listed := []any{}
		if page, _ := strconv.Atoi(r.URL.Query().Get("page")); page <= 1 {
			for _, row := range a.rows {
				listed = append(listed, row)
			}
		}
		accessResponse(w, listed)
		return
	}

	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, maintenanceTemplateRoute+"/"))
	row := a.row(id)
	if err != nil || row == nil || r.Method != http.MethodPut {
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body := accessRequest(a.t, r)
	a.bodies = append(a.bodies, body)
	if body["content"] == "" || body["content"] == nil {
		accessError(w, http.StatusBadRequest, "This value should not be blank.")
		return
	}
	row["name"], row["content"], row["modified"] = body["name"], body["content"], "2026-10-01T00:00:"+strconv.Itoa(10+len(a.bodies))+"+0100"
	accessResponse(w, []any{row})
}

func maintenanceTemplateConfig(name, content string) map[string]any {
	return map[string]any{"domain_name": "example.com", "name": name, "content": content}
}

// applyMaintenanceTemplate plans the config against the state and applies the plan, like
// one terraform apply without the refresh.
func applyMaintenanceTemplate(t *testing.T, client *myrasec.API, state *terraform.InstanceState, config map[string]any) (*terraform.InstanceState, error) {
	t.Helper()
	r := resourceMyrasecMaintenanceTemplate()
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

// existingMaintenanceTemplate stores the template 9 in the API behind one the tests do not
// manage. It returns the refreshed state of template 9, the state a plan starts from. The
// state carries the domain ID like one written by an earlier apply, which spares the lookup
// of the domain.
func existingMaintenanceTemplate(t *testing.T, api *maintenanceTemplateAPI, client *myrasec.API, name, content string) *terraform.InstanceState {
	t.Helper()
	api.seed(3, "other", otherMaintenanceTemplate)
	api.seed(9, name, content)

	state := &terraform.InstanceState{ID: "9", Attributes: map[string]string{"id": "9", "domain_name": "example.com", "domain_id": "1"}}
	state, diags := resourceMyrasecMaintenanceTemplate().RefreshWithoutUpgrade(context.Background(), state, client)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if state.ID != "9" || state.Attributes["name"] != name || state.Attributes["content"] != "" || state.Attributes["content_hash"] != createContentHash(content) {
		t.Fatalf("refreshed state %v", state.Attributes)
	}
	return state
}

// TestMaintenanceTemplateUpdateWithoutContentChange renames a template and leaves its
// content alone. The state holds only the hash of the content and the API refuses a write
// without content, so the update has to send the content the API holds.
func TestMaintenanceTemplateUpdateWithoutContentChange(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	api := &maintenanceTemplateAPI{t: t}
	client := domainTestClient(t, api)

	state := existingMaintenanceTemplate(t, api, client, "default", page)

	renamed := maintenanceTemplateConfig("renamed", page)
	state, err := applyMaintenanceTemplate(t, client, state, renamed)
	if err != nil {
		t.Fatalf("update without a content change: %v", err)
	}
	if update := api.bodies[len(api.bodies)-1]; update["content"] != page || update["name"] != "renamed" || update["id"] != float64(9) {
		t.Errorf("update body %v", update)
	}
	if row := api.row(9); row["content"] != page || row["name"] != "renamed" {
		t.Errorf("template after the update %v", row)
	}
	if other := api.row(3); other["content"] != otherMaintenanceTemplate || other["name"] != "other" || api.count("PUT "+maintenanceTemplateRoute+"/9") != 1 {
		t.Errorf("other template %v, requests %v", other, api.requests)
	}
	if state.Attributes["name"] != "renamed" || state.Attributes["content"] != "" || state.Attributes["content_hash"] != createContentHash(page) {
		t.Fatalf("updated state %v", state.Attributes)
	}
	diff, err := resourceMyrasecMaintenanceTemplate().Diff(context.Background(), state, terraform.NewResourceConfigRaw(renamed), client)
	if err != nil || (diff != nil && len(diff.Attributes) > 0) {
		t.Fatalf("plan after the update is not empty: %v %v", diff, err)
	}
}

// TestMaintenanceTemplateUpdateWithContentChange sends the configured content when it
// changed, without reading the stored one first.
func TestMaintenanceTemplateUpdateWithContentChange(t *testing.T) {
	const page, changed = "<html><body>Maintenance</body></html>", "<html><body>Back soon</body></html>"
	api := &maintenanceTemplateAPI{t: t}
	client := domainTestClient(t, api)

	state := existingMaintenanceTemplate(t, api, client, "default", page)
	lists := api.count("GET " + maintenanceTemplateRoute)

	state, err := applyMaintenanceTemplate(t, client, state, maintenanceTemplateConfig("default", changed))
	if err != nil {
		t.Fatal(err)
	}
	if update := api.bodies[len(api.bodies)-1]; update["content"] != changed {
		t.Errorf("update body %v", update)
	}
	if row := api.row(9); row["content"] != changed || state.Attributes["content_hash"] != createContentHash(changed) || state.Attributes["content"] != "" {
		t.Fatalf("template %v, state %v", row, state.Attributes)
	}
	if again := api.count("GET " + maintenanceTemplateRoute); again != lists {
		t.Errorf("%d extra list requests for an update that carries its content: %v", again-lists, api.requests)
	}
}

// TestMaintenanceTemplateUpdateKeepsForeignContent changes the content behind the back of
// Terraform after the refresh and then renames the template. The API has no version check
// for templates, so the rename must carry the content of that moment and not undo the
// edit. The next plan shows the difference to the configuration.
func TestMaintenanceTemplateUpdateKeepsForeignContent(t *testing.T) {
	const page, foreign = "<html><body>Maintenance</body></html>", "<html><body>Edited elsewhere</body></html>"
	api := &maintenanceTemplateAPI{t: t}
	client := domainTestClient(t, api)

	state := existingMaintenanceTemplate(t, api, client, "default", page)
	api.row(9)["content"] = foreign

	renamed := maintenanceTemplateConfig("renamed", page)
	state, err := applyMaintenanceTemplate(t, client, state, renamed)
	if err != nil {
		t.Fatal(err)
	}
	if row := api.row(9); row["content"] != foreign || row["name"] != "renamed" {
		t.Errorf("template after the update %v", row)
	}
	if state.Attributes["content_hash"] != createContentHash(foreign) {
		t.Fatalf("updated state %v", state.Attributes)
	}
	diff, err := resourceMyrasecMaintenanceTemplate().Diff(context.Background(), state, terraform.NewResourceConfigRaw(renamed), client)
	if err != nil || diff == nil || diff.Attributes["content"] == nil {
		t.Fatalf("the plan after the update must show the content: %v %v", diff, err)
	}
}

// TestMaintenanceTemplateUpdateOfDeletedTemplate removes the template after the refresh,
// the other one stays.
func TestMaintenanceTemplateUpdateOfDeletedTemplate(t *testing.T) {
	const page = "<html><body>Maintenance</body></html>"
	api := &maintenanceTemplateAPI{t: t}
	client := domainTestClient(t, api)

	state := existingMaintenanceTemplate(t, api, client, "default", page)
	api.rows = api.rows[:1]

	_, err := applyMaintenanceTemplate(t, client, state, maintenanceTemplateConfig("renamed", page))
	if err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("expected an error for the missing template, got %v", err)
	}
	if puts := api.count("PUT " + maintenanceTemplateRoute + "/9"); puts != 0 {
		t.Errorf("%d updates sent for a missing template", puts)
	}
}
