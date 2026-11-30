package myrasec

import (
	"context"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func dataSourceMyrasecApiTokens() *schema.Resource {
	return &schema.Resource{
		Timeouts: &schema.ResourceTimeout{
			Read: schema.DefaultTimeout(30 * time.Second),
		},
		ReadContext: dataSourceMyrasecApiTokensRead,
		Schema: map[string]*schema.Schema{
			"filter": accessFilterSchema(map[string]*schema.Schema{
				"name": {
					Description: "Search term for the name of the API token.",
					Type:        schema.TypeString,
					Optional:    true,
				},
			}),
			"tokens": {
				Description: "API tokens of the authenticated user. The token strings are not part of the list.",
				Type:        schema.TypeList,
				Computed:    true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Description: "ID of the API token.",
							Type:        schema.TypeInt,
							Computed:    true,
						},
						"name": {
							Description: "Name of the API token.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"enabled": {
							Description: "Whether the API token can be used for authentication.",
							Type:        schema.TypeBool,
							Computed:    true,
						},
						"expiry_date": {
							Description: "Point in time after which the API token is rejected, empty for a token that does not expire.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"last_used_date": {
							Description: "Date of the last authentication with the API token, empty for a token that was never used.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"created": {
							Description: "Date of creation.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"modified": {
							Description: "Date of last modification.",
							Type:        schema.TypeString,
							Computed:    true,
						},
					},
				},
			},
		},
	}
}

func dataSourceMyrasecApiTokensRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	name, _ := accessFilter(d)["name"].(string)
	params := map[string]string{}
	if name != "" {
		params["search"] = name
	}

	tokens, err := listApiTokens(ctx, meta.(*myrasec.API), params)
	if err != nil {
		return diag.FromErr(err)
	}

	values := make([]any, 0, len(tokens))
	for _, token := range tokens {
		values = append(values, map[string]any{
			"id":             token.ID,
			"name":           token.Name,
			"enabled":        token.Enabled,
			"expiry_date":    formatDateTime(token.ExpiryDate),
			"last_used_date": formatDateTime(token.LastUsedDate),
			"created":        formatDateTime(token.Created),
			"modified":       formatDateTime(token.Modified),
		})
	}
	if err := d.Set("tokens", values); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(createContentHash(name))
	return nil
}
