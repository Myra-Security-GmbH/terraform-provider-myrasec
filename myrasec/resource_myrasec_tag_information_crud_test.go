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
	tagInformationList   = "GET /tags/3/information"
	tagInformationWrite  = "PUT /tags/3/information/7"
	tagInformationDelete = "DELETE /tags/3/information/7"
)

// tagInformationJSON is the information 7 of the tag 3 the way the API answers it. The API
// writes the offset of a date without the colon. The answer does not name the tag.
func tagInformationJSON(overrides map[string]any) map[string]any {
	information := map[string]any{
		"id": 7, "key": "environment", "value": "production", "comment": "set by the team",
		"created": "2026-10-01T10:00:00+0200", "modified": "2026-10-02T11:30:00+0200",
	}
	maps.Copy(information, overrides)
	return information
}

// tagInformationState is the state a read of tagInformationJSON writes: the dates in RFC3339
// and the ID of the tag.
func tagInformationState(overrides map[string]string) *terraform.InstanceState {
	attributes := map[string]string{
		"id": "7", "information_id": "7", "tag_id": "3",
		"key": "environment", "value": "production", "comment": "set by the team",
		"created": "2026-10-01T10:00:00+02:00", "modified": "2026-10-02T11:30:00+02:00",
	}
	maps.Copy(attributes, overrides)

	return &terraform.InstanceState{ID: attributes["id"], Attributes: attributes}
}

// tagInformationStored are the answers of an API that holds the information 7. Like the API
// it takes the modified date of an update for the version the update is based on and refuses
// another one than its own. An update it accepts replaces the values of the information: a
// body without a comment removes the comment.
func tagInformationStored(overrides map[string]any) map[string]lifecycleAnswer {
	information := tagInformationJSON(overrides)
	return map[string]lifecycleAnswer{
		tagInformationWrite: func(w http.ResponseWriter, r lifecycleRequest) {
			if r.body["modified"] != information["modified"] {
				accessError(w, http.StatusBadRequest, staleMessage)
				return
			}
			information["key"], information["value"] = r.body["key"], r.body["value"]
			delete(information, "comment")
			if comment, ok := r.body["comment"]; ok {
				information["comment"] = comment
			}
			information["modified"] = "2026-10-03T09:00:00+0200"
			lifecycleData(information)(w, r)
		},
	}
}

// tagInformationBody renders what the API reads from the body of an update. It keeps the
// date of the creation. A body without a comment is one with an empty comment.
func tagInformationBody(t *testing.T, body map[string]any) string {
	t.Helper()
	read := map[string]any{"comment": ""}
	maps.Copy(read, body)
	delete(read, "created")
	return lifecycleText(t, read)
}

// TestTagInformationCreateWithoutID pins that a create fails on an answer without the ID of
// the new information: nothing could be read or kept for it.
func TestTagInformationCreateWithoutID(t *testing.T) {
	t.Parallel()

	const create = "POST /tags/3/information"

	for name, id := range map[string]int{"no ID": 0, "a negative ID": -1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{create: lifecycleData(tagInformationJSON(map[string]any{"id": id}))})

			state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, nil, map[string]any{"tag_id": 3, "key": "environment", "value": "production"})
			lifecycleWantError(t, diags, "API returned a tag information without a positive ID", "")
			if state != nil {
				t.Errorf("state = %v, want none", state)
			}
			if got, want := api.routes(), []string{create}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}

// TestTagInformationRead pins that a refresh takes the dates of the information from the
// list of the tag, also when the API lists the information without them.
func TestTagInformationRead(t *testing.T) {
	t.Parallel()

	information := tagInformationJSON(nil)
	delete(information, "created")
	delete(information, "modified")
	_, client := lifecycleClient(t, map[string]lifecycleAnswer{tagInformationList: lifecycleData(information)})

	state, diags := resourceMyrasecTagInformation().RefreshWithoutUpgrade(context.Background(), tagInformationState(nil), client)
	if len(diags) != 0 {
		t.Fatalf("diagnostics = %v, want none", diags)
	}
	if want := tagInformationState(map[string]string{"created": "", "modified": ""}); state == nil || !maps.Equal(state.Attributes, want.Attributes) {
		t.Errorf("state = %v, want %v", state, want.Attributes)
	}
}

// TestTagInformationUpdate pins the update: it goes to the route of the information with the
// ID and the modified date of the state, which the API takes for the version the update is
// based on. The state takes the information of the answer.
func TestTagInformationUpdate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config map[string]any
		// body overwrites values of the stored information in the body of the update and
		// state those of the state after it
		body  map[string]any
		state map[string]string
	}{
		{
			name:   "sends every changed attribute",
			config: map[string]any{"tag_id": 3, "key": "stage", "value": "testing", "comment": "moved"},
			body:   map[string]any{"key": "stage", "value": "testing", "comment": "moved"},
			state:  map[string]string{"key": "stage", "value": "testing", "comment": "moved"},
		},
		{
			name:   "removes the comment the configuration leaves out",
			config: map[string]any{"tag_id": 3, "key": "environment", "value": "production"},
			body:   map[string]any{"comment": ""},
			state:  map[string]string{"comment": ""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, tagInformationStored(nil))

			state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(nil), tc.config)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if got, want := api.routes(), []string{tagInformationWrite}; !slices.Equal(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if got, want := tagInformationBody(t, api.last(tagInformationWrite).body), tagInformationBody(t, tagInformationJSON(tc.body)); got != want {
				t.Errorf("update body = %s, want %s", got, want)
			}

			want := tagInformationState(map[string]string{"modified": "2026-10-03T09:00:00+02:00"})
			maps.Copy(want.Attributes, tc.state)
			if state == nil || !maps.Equal(state.Attributes, want.Attributes) {
				t.Fatalf("state = %v, want %v", state, want.Attributes)
			}
			if replanned, _ := lifecyclePlan(t, resourceMyrasecTagInformation(), state, tc.config); len(replanned) != 0 {
				t.Errorf("plan after the update changes %v, want nothing", replanned)
			}
		})
	}

	changed := map[string]any{"tag_id": 3, "key": "stage", "value": "testing"}

	// The information was changed after the last refresh, so the API holds a newer version
	// than the state and refuses the update.
	t.Run("the information was changed in the meantime", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, tagInformationStored(map[string]any{"modified": "2026-10-02T12:00:00+0200"}))

		state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(nil), changed)
		lifecycleWantError(t, diags, "Error updating tag information", staleMessage)
		if modified := api.last(tagInformationWrite).body["modified"]; modified != "2026-10-02T11:30:00+0200" {
			t.Errorf("update body: modified = %v, want the one of the state", modified)
		}
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v after a refused update, want the information 7", state)
		}
	})

	t.Run("the version of the state is not readable", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(map[string]string{"modified": "yesterday"}), changed)
		lifecycleWantError(t, diags, "Error building tag information", "yesterday")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(map[string]string{"id": "seven"}), changed)
		lifecycleWantError(t, diags, "Error parsing tag information ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagInformationDelete pins the destroy: the delete goes to the route of the
// information, which names the tag and the ID, so the destroy needs no other value of the
// state. An information that is gone already is deleted, every other refusal keeps the
// information in the state.
func TestTagInformationDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// state overwrites attributes of the state and without is one it does not hold
		state   map[string]string
		without string
	}{
		{name: "deletes the information by its route"},
		{name: "takes the ID of the resource for a state without information_id", without: "information_id"},
		{name: "does not need the dates of the state", state: map[string]string{"created": "yesterday", "modified": "yesterday"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{tagInformationDelete: lifecycleData()})

			prior := tagInformationState(tc.state)
			delete(prior.Attributes, tc.without)
			state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, prior, nil)
			if len(diags) != 0 {
				t.Fatalf("diagnostics = %v, want none", diags)
			}
			if state != nil {
				t.Errorf("state = %v after the destroy, want none", state)
			}
			if got, want := api.routes(), []string{tagInformationDelete}; !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}

	for _, tc := range readErrorCases {
		if !tc.removed {
			continue
		}
		t.Run("the information is gone already/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, client := lifecycleClient(t, map[string]lifecycleAnswer{
				tagInformationDelete: lifecycleRefusal(tc.status, tc.message),
				tagInformationList:   lifecycleData(),
			})

			state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(nil), nil)
			if len(diags) != 0 || state != nil {
				t.Fatalf("the destroy of a missing information failed: state=%v diags=%v", state, diags)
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
			// The information still exists: a lookup after the refusal finds it.
			api, client := lifecycleClient(t, map[string]lifecycleAnswer{
				tagInformationDelete: lifecycleRefusal(tc.status, tc.message),
				tagInformationList:   lifecycleData(tagInformationJSON(nil)),
			})

			state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(nil), nil)
			lifecycleWantError(t, diags, "Error deleting tag information", wantErrorDetail(tc.status, tc.message))
			if state == nil || state.ID != "7" {
				t.Errorf("state = %v after a refused delete, want the information 7", state)
			}
			if got := api.routes(); !slices.Contains(got, tagInformationDelete) {
				t.Errorf("requests = %v, want the delete among them", got)
			}
		})
	}

	// The route of the delete names the tag, so a state without it cannot be destroyed.
	t.Run("the state holds no tag", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		prior := tagInformationState(nil)
		delete(prior.Attributes, "tag_id")
		state, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, prior, nil)
		lifecycleWantError(t, diags, "Error parsing resource information", "[tag_id] is not set")
		if state == nil || state.ID != "7" {
			t.Errorf("state = %v, want the information 7", state)
		}
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("ID is not a number", func(t *testing.T) {
		t.Parallel()
		api, client := lifecycleClient(t, nil)

		_, diags := lifecycleApply(t, resourceMyrasecTagInformation(), client, tagInformationState(map[string]string{"id": "seven"}), nil)
		lifecycleWantError(t, diags, "Error parsing tag information ID", "seven")
		if got := api.routes(); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})
}

// TestTagInformationReplace pins that an information does not move to another tag: the plan
// replaces it.
func TestTagInformationReplace(t *testing.T) {
	t.Parallel()

	config := map[string]any{"tag_id": 4, "key": "environment", "value": "production", "comment": "set by the team"}
	changed, replacing := lifecyclePlan(t, resourceMyrasecTagInformation(), tagInformationState(nil), config)
	if !slices.Contains(changed, "tag_id") || !slices.Equal(replacing, []string{"tag_id"}) {
		t.Errorf("plan changes %v and replaces because of %v, want a new information because of the tag", changed, replacing)
	}
}

// TestTagInformationImport pins the import. The ID names the tag and the information, which
// is taken from the list of the information of the tag.
func TestTagInformationImport(t *testing.T) {
	t.Parallel()

	other := tagInformationJSON(map[string]any{"id": 6, "key": "owner", "value": "team"})

	run := func(t *testing.T, id string, answers map[string]lifecycleAnswer) (*lifecycleAPI, []*terraform.InstanceState, error) {
		t.Helper()
		api, client := lifecycleClient(t, answers)
		states, err := lifecycleImport(t, resourceMyrasecTagInformation(), client, id)
		return api, states, err
	}

	t.Run("takes the listed information with the ID", func(t *testing.T) {
		t.Parallel()
		_, states, err := run(t, "3:7", map[string]lifecycleAnswer{tagInformationList: lifecycleData(other, tagInformationJSON(nil))})
		if err != nil {
			t.Fatal(err)
		}
		if want := tagInformationState(nil); len(states) != 1 || !maps.Equal(states[0].Attributes, want.Attributes) {
			t.Errorf("imported = %v, want %v", states, want.Attributes)
		}
	})

	t.Run("finds the information on the second page of the list", func(t *testing.T) {
		t.Parallel()
		rows := make([]map[string]any, listPageSize, listPageSize+1)
		for i := range rows {
			rows[i] = tagInformationJSON(map[string]any{"id": 100 + i, "key": "other"})
		}
		_, states, err := run(t, "3:7", map[string]lifecycleAnswer{tagInformationList: lifecyclePages(append(rows, tagInformationJSON(nil)))})
		if err != nil {
			t.Fatal(err)
		}
		if len(states) != 1 || states[0].Attributes["key"] != "environment" {
			t.Errorf("imported = %v, want the information 7", states)
		}
	})

	for _, tc := range []struct {
		id, want string
	}{
		{id: "", want: "error parsing tag information ID"},
		{id: "7", want: "error parsing tag information ID"},
		{id: ":7", want: "error parsing tag information ID"},
		{id: "3:", want: "error parsing tag information ID"},
		{id: "3:seven", want: "error parsing tag information ID"},
		{id: "3:7:8", want: "error parsing tag information ID"},
		{id: "three:7", want: "unable to convert tagID to int"},
	} {
		t.Run("malformed ID "+strconv.Quote(tc.id), func(t *testing.T) {
			t.Parallel()
			api, states, err := run(t, tc.id, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 || len(api.routes()) != 0 {
				t.Errorf("imported = %v, requests = %v, want neither", states, api.routes())
			}
		})
	}

	for _, tc := range []struct {
		name   string
		answer lifecycleAnswer
		want   string
	}{
		{name: "no information with the ID", answer: lifecycleData(other), want: "the imported resource does not exist"},
		{name: "the tag does not exist", answer: lifecycleRefusal(http.StatusForbidden, "The entity does not exist."), want: "the imported resource does not exist"},
		{name: "the list of the information is refused", answer: lifecycleRefusal(http.StatusForbidden, "read denied"), want: "read denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, states, err := run(t, "3:7", map[string]lifecycleAnswer{tagInformationList: tc.answer})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
			if len(states) != 0 {
				t.Errorf("imported = %v with the error, want nothing", states)
			}
		})
	}
}
