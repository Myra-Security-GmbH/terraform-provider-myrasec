package myrasec

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// dataSourceMyrasecCurrentUserPermissions lists the permissions of the user the provider is
// authenticated as: the ones granted to the user and the ones granted to the groups of the
// user and to their subgroups.
func dataSourceMyrasecCurrentUserPermissions() *schema.Resource {
	// The API does not return the parents in this list.
	fields := permissionListSchema()
	delete(fields, "parents")

	return &schema.Resource{
		Timeouts: &schema.ResourceTimeout{
			Read: schema.DefaultTimeout(30 * time.Second),
		},
		Schema: map[string]*schema.Schema{
			"filter": accessFilterSchema(map[string]*schema.Schema{
				"actions": {
					Description: "Actions to include.",
					Type:        schema.TypeSet,
					Optional:    true,
					Elem: &schema.Schema{
						Type:         schema.TypeString,
						ValidateFunc: validation.StringInSlice(permissionActions, false),
					},
				},
				"object_types": {
					Description: "Types of objects to include.",
					Type:        schema.TypeSet,
					Optional:    true,
					Elem: &schema.Schema{
						Type:         schema.TypeString,
						ValidateFunc: validation.All(validation.StringIsNotWhiteSpace, validation.StringDoesNotContainAny(",")),
					},
				},
			}),
			"permissions": {
				Description: "Permissions of the current user matching the filter.",
				Type:        schema.TypeList,
				Computed:    true,
				Elem: &schema.Resource{
					Schema: fields,
				},
			},
		},
		ReadContext: dataSourceMyrasecCurrentUserPermissionsRead,
	}
}

func dataSourceMyrasecCurrentUserPermissionsRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	filter := accessFilter(d)
	actions := sortedStrings(filter["actions"])
	objectTypes := sortedStrings(filter["object_types"])

	// The object types are not sent. A request that names some of them loses permissions
	// the user has through a group, for every type of the answer. The list is not paged, so
	// they are selected here.
	params := map[string]string{}
	if len(actions) > 0 {
		params["actions"] = strings.Join(actions, ",")
	}

	rows, err := meta.(*myrasec.API).ListMyPermissionsContext(ctx, params)
	if err != nil {
		return diag.Diagnostics{{
			Severity: diag.Error,
			Summary:  "Error fetching the permissions of the current user",
			Detail:   formatError(err),
		}}
	}

	// The actions only shorten the answer. The API adds the plain action to a single load
	// balancing action, so the rows are matched here as well.
	wanted := func(list []string, value string) bool {
		return len(list) == 0 || slices.Contains(list, value)
	}
	selected := make([]myrasec.ObjectPermission, 0, len(rows))
	for _, row := range rows {
		if row.ID <= 0 {
			return diag.Diagnostics{{
				Severity: diag.Error,
				Summary:  "Error fetching the permissions of the current user",
				Detail:   "API returned an access record without a positive ID",
			}}
		}
		if wanted(actions, row.Action) && wanted(objectTypes, row.ObjectType) {
			selected = append(selected, row)
		}
	}
	sort.SliceStable(selected, func(i, j int) bool {
		return selected[i].ID < selected[j].ID
	})

	values := make([]any, 0, len(selected))
	for _, row := range selected {
		value := permissionData(row)
		delete(value, "parents")
		value["object_permission_type"] = row.ObjectPermissionType
		values = append(values, value)
	}
	if err := d.Set("permissions", values); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(createContentHash(strings.Join(actions, ",") + "\n" + strings.Join(objectTypes, ",")))

	return nil
}

// sortedStrings returns the values of a set of strings in a fixed order.
func sortedStrings(set any) []string {
	values, ok := set.(*schema.Set)
	if !ok {
		return nil
	}

	result := make([]string, 0, values.Len())
	for _, value := range values.List() {
		result = append(result, value.(string))
	}
	sort.Strings(result)

	return result
}
