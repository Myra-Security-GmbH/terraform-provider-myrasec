package myrasec

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceMyrasecCurrentUser returns the user the provider is authenticated as.
func dataSourceMyrasecCurrentUser() *schema.Resource {
	return &schema.Resource{
		Timeouts: &schema.ResourceTimeout{
			Read: schema.DefaultTimeout(30 * time.Second),
		},
		Schema:      currentUserSchema(),
		ReadContext: dataSourceMyrasecCurrentUserRead,
	}
}

// currentUserSchema returns the fields of a listed user and the ones the API reports only for
// the own account. The numeric ID is user_id because id is the ID of the data source itself.
func currentUserSchema() map[string]*schema.Schema {
	fields := userDataSchema()
	delete(fields, "id")

	fields["user_id"] = &schema.Schema{
		Description: "ID of the user.",
		Type:        schema.TypeInt,
		Computed:    true,
	}
	fields["organization_id"] = &schema.Schema{
		Description: "ID of the organization the user belongs to.",
		Type:        schema.TypeInt,
		Computed:    true,
	}
	fields["organization_name"] = &schema.Schema{
		Description: "Name of the organization the user belongs to.",
		Type:        schema.TypeString,
		Computed:    true,
	}
	fields["is_indirect_customer"] = &schema.Schema{
		Description: "Whether the organization of the user belongs to another organization.",
		Type:        schema.TypeBool,
		Computed:    true,
	}
	fields["agent"] = &schema.Schema{
		Description: "Whether the user is an agent.",
		Type:        schema.TypeBool,
		Computed:    true,
	}
	fields["root_group_roles"] = &schema.Schema{
		Description: "Roles of the user in the root groups.",
		Type:        schema.TypeList,
		Computed:    true,
		Elem: &schema.Resource{
			Schema: map[string]*schema.Schema{
				"group_id": {
					Description: "ID of the root group.",
					Type:        schema.TypeInt,
					Computed:    true,
				},
				"group_name": {
					Description: "Name of the root group.",
					Type:        schema.TypeString,
					Computed:    true,
				},
				"role": {
					Description: "Role of the user in the group: USER or ADMINISTRATOR.",
					Type:        schema.TypeString,
					Computed:    true,
				},
			},
		},
	}

	return fields
}

// currentUserData maps the user to the fields of currentUserSchema.
func currentUserData(u myrasec.User) map[string]any {
	values := userData(u)
	delete(values, "id")

	values["user_id"] = u.ID
	values["organization_id"] = u.OrganizationID
	values["organization_name"] = u.OrganizationName
	values["is_indirect_customer"] = u.IsIndirectCustomer
	values["agent"] = bool(u.Agent)

	// The API returns the roles in no defined order.
	roles := append([]myrasec.UserRole(nil), u.RootGroupRoles...)
	sort.SliceStable(roles, func(i, j int) bool {
		if roles[i].GroupID != roles[j].GroupID {
			return roles[i].GroupID < roles[j].GroupID
		}
		return roles[i].Role < roles[j].Role
	})

	rootGroupRoles := make([]any, 0, len(roles))
	for _, role := range roles {
		rootGroupRoles = append(rootGroupRoles, map[string]any{
			"group_id":   role.GroupID,
			"group_name": role.GroupName,
			"role":       role.Role,
		})
	}
	values["root_group_roles"] = rootGroupRoles

	return values
}

func dataSourceMyrasecCurrentUserRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	user, err := meta.(*myrasec.API).MeContext(ctx)
	if err == nil && user.ID <= 0 {
		err = fmt.Errorf("the API returned the current user without an ID")
	}
	if err != nil {
		return diag.Diagnostics{{
			Severity: diag.Error,
			Summary:  "Error fetching the current user",
			Detail:   formatError(err),
		}}
	}

	for name, value := range currentUserData(*user) {
		if err := d.Set(name, value); err != nil {
			return diag.FromErr(err)
		}
	}

	d.SetId(strconv.Itoa(user.ID))

	return nil
}
