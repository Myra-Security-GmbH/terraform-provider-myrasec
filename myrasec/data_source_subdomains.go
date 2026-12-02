package myrasec

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// dataSourceMyrasecSubdomains lists the subdomains of one domain or of every domain of the
// organization the credentials belong to.
func dataSourceMyrasecSubdomains() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceMyrasecSubdomainsRead,
		Schema: map[string]*schema.Schema{
			"filter": accessFilterSchema(map[string]*schema.Schema{
				"domain_name": {
					Description:  "Name of the domain whose subdomains are listed. Without it the subdomains of every domain of the own organization are listed.",
					Type:         schema.TypeString,
					Optional:     true,
					ValidateFunc: validation.NoZeroValues,
				},
				"name": {
					Description:  "Part of the subdomain name. Subdomains whose name contains it are listed, the letter case does not matter.",
					Type:         schema.TypeString,
					Optional:     true,
					ValidateFunc: validation.NoZeroValues,
				},
				"match": {
					Description:  "Regular expression (RE2 syntax) the subdomain name has to match.",
					Type:         schema.TypeString,
					Optional:     true,
					ValidateFunc: validation.All(validation.NoZeroValues, validation.StringIsValidRegExp),
				},
			}),
			"subdomains": {
				Description: "Matching subdomains, ordered by name.",
				Type:        schema.TypeList,
				Computed:    true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Description: "ID of the subdomain.",
							Type:        schema.TypeInt,
							Computed:    true,
						},
						"name": {
							Description: "Name of the subdomain without the trailing dot.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"domain_name": {
							Description: "Name of the domain the subdomain belongs to.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"paused": {
							Description: "Whether the subdomain is paused.",
							Type:        schema.TypeBool,
							Computed:    true,
						},
					},
				},
			},
		},
	}
}

// dataSourceMyrasecSubdomainsRead ...
func dataSourceMyrasecSubdomainsRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	filter := accessFilter(d)
	domainName, _ := filter["domain_name"].(string)
	name, _ := filter["name"].(string)
	match, _ := filter["match"].(string)

	var pattern *regexp.Regexp
	if match != "" {
		var err error
		if pattern, err = regexp.Compile(match); err != nil {
			return diag.Diagnostics{{
				Severity: diag.Error,
				Summary:  "Error parsing the subdomain filter",
				Detail:   formatError(err),
			}}
		}
	}

	params := map[string]string{}
	if name != "" {
		params["search"] = name
	}

	subdomains, err := listSubdomains(ctx, client, domainName, params)
	if err != nil {
		return diag.Diagnostics{{
			Severity: diag.Error,
			Summary:  "Error fetching subdomains",
			Detail:   formatError(err),
		}}
	}

	// The search of the API only shortens the answer. It ignores some values ("0" is one of
	// them) and then returns every subdomain, so the name is matched here as well. The API
	// stores the names with a trailing dot, a part that ends with one matches the end.
	part := strings.ToLower(name)

	rows := make([]map[string]any, 0, len(subdomains))
	for _, s := range subdomains {
		// The API builds the label from the name by removing the trailing dot
		row := map[string]any{
			"id":          s.ID,
			"name":        myrasec.RemoveTrailingDot(s.Label),
			"domain_name": s.DomainName,
			"paused":      s.Paused,
		}
		if !strings.Contains(strings.ToLower(row["name"].(string))+".", part) {
			continue
		}
		if pattern != nil && !pattern.MatchString(row["name"].(string)) {
			continue
		}
		rows = append(rows, row)
	}
	// The API states no order, a list that moves between two reads would move every
	// reference by index with it.
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i]["name"] != rows[j]["name"] {
			return rows[i]["name"].(string) < rows[j]["name"].(string)
		}
		return rows[i]["id"].(int) < rows[j]["id"].(int)
	})

	values := make([]any, 0, len(rows))
	for _, row := range rows {
		values = append(values, row)
	}
	if err := d.Set("subdomains", values); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(createContentHash(strings.Join([]string{domainName, name, match}, "\n")))

	return nil
}

// listSubdomains reads the subdomains of the domain with the passed name. When no domain is
// named it reads those of every domain of the own organization. The list of one domain is
// read page by page. The list over all domains comes in one response, the API pages it only
// on request.
func listSubdomains(ctx context.Context, client *myrasec.API, domainName string, params map[string]string) ([]myrasec.VHost, error) {
	if domainName == "" {
		return client.ListAllSubdomainsContext(ctx, params)
	}

	// Domain names are stored in lower case, the search of the API is not relied on to
	// ignore the case.
	wanted := strings.ToLower(myrasec.RemoveTrailingDot(domainName))
	domain, err := findInPages(map[string]string{"search": wanted}, func(row myrasec.Domain) int { return row.ID }, func(params map[string]string) ([]myrasec.Domain, error) {
		return client.ListDomainsContext(ctx, params)
	}, func(row myrasec.Domain) bool {
		return strings.EqualFold(myrasec.RemoveTrailingDot(row.Name), wanted)
	})
	if err != nil {
		return nil, err
	}
	if domain == nil {
		return nil, fmt.Errorf("no domain with the name [%s] found", domainName)
	}

	return listPages(params, func(row myrasec.VHost) int { return row.ID }, func(params map[string]string) ([]myrasec.VHost, error) {
		return client.ListAllSubdomainsForDomainContext(ctx, domain.ID, params)
	})
}
