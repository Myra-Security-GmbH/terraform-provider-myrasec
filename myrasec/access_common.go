package myrasec

import (
	"context"
	"fmt"
	"strings"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// fetchAccessPage returns the function that fetches a page of a permission endpoint. Access
// records always carry an ID, a record without one is an error.
func fetchAccessPage[T any](ctx context.Context, fetch func(context.Context, map[string]string) ([]T, error), id func(T) int) func(map[string]string) ([]T, error) {
	return func(params map[string]string) ([]T, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rows, err := fetch(ctx, params)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if id(row) <= 0 {
				return nil, fmt.Errorf("API returned an access record without a positive ID")
			}
		}
		return rows, nil
	}
}

// findAccessRow returns the first record of a permission endpoint that match accepts, nil
// when there is none. It stops at the match: a resource that looks for its one record must
// not read a long list to its end, see findInPages.
func findAccessRow[T any](ctx context.Context, params map[string]string, fetch func(context.Context, map[string]string) ([]T, error), id func(T) int, match func(T) bool) (*T, error) {
	return findInPages(params, id, fetchAccessPage(ctx, fetch, id), match)
}

// listAccessPages collects every page of a permission endpoint, see listPages
func listAccessPages[T any](ctx context.Context, params map[string]string, fetch func(context.Context, map[string]string) ([]T, error), id func(T) int) ([]T, error) {
	rows, err := listPages(params, id, fetchAccessPage(ctx, fetch, id))
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = make([]T, 0)
	}
	return rows, nil
}

func accessIDSchema(description string, forceNew bool) *schema.Schema {
	return &schema.Schema{
		Description:  description,
		Type:         schema.TypeInt,
		Required:     true,
		ForceNew:     forceNew,
		ValidateFunc: validation.IntAtLeast(1),
	}
}

func accessRoleSchema(required bool) *schema.Schema {
	return &schema.Schema{
		Description:  "Membership role: USER or ADMINISTRATOR.",
		Type:         schema.TypeString,
		Required:     required,
		Optional:     !required,
		StateFunc:    func(v any) string { return strings.ToUpper(v.(string)) },
		ValidateFunc: validation.StringInSlice([]string{myrasec.GroupRoleUser, myrasec.GroupRoleAdministrator}, true),
	}
}

func setAccessData(d *schema.ResourceData, values map[string]any) error {
	for k, v := range values {
		if err := d.Set(k, v); err != nil {
			return fmt.Errorf("setting %s: %w", k, err)
		}
	}
	return nil
}

func accessFilterSchema(fields map[string]*schema.Schema) *schema.Schema {
	return &schema.Schema{
		Description: "Optional filters for the returned collection.",
		Type:        schema.TypeList,
		Optional:    true,
		MaxItems:    1,
		Elem: &schema.Resource{
			Schema: fields,
		},
	}
}

func accessFilter(d *schema.ResourceData) map[string]any {
	filters := d.Get("filter").([]any)
	if len(filters) == 0 || filters[0] == nil {
		return map[string]any{}
	}
	return filters[0].(map[string]any)
}

// groupMemberPages returns the parameters and the functions that read the members of a group
// with their roles page by page
func groupMemberPages(client *myrasec.API, groupID int) (map[string]string, func(context.Context, map[string]string) ([]myrasec.User, error), func(myrasec.User) int) {
	fetch := func(ctx context.Context, params map[string]string) ([]myrasec.User, error) {
		return client.ListUsersFromGroupContext(ctx, groupID, params)
	}

	return map[string]string{"includeRoles": "true"}, fetch, func(u myrasec.User) int { return u.ID }
}

func listGroupMembers(ctx context.Context, client *myrasec.API, groupID int) ([]myrasec.User, error) {
	params, fetch, id := groupMemberPages(client, groupID)

	return listAccessPages(ctx, params, fetch, id)
}

func memberRole(user myrasec.User, groupID int) (*myrasec.UserRole, error) {
	var found *myrasec.UserRole
	for _, role := range user.Roles {
		if role.GroupID != groupID {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("user %d has multiple role assignments in group %d; resolve them before managing this membership", user.ID, groupID)
		}
		found = &role
	}
	if found == nil {
		return nil, fmt.Errorf("API returned user %d without a role for group %d", user.ID, groupID)
	}
	return found, nil
}
