package myrasec

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceMyrasecMaintenances ...
func dataSourceMyrasecMaintenances() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceMyrasecMaintenancesRead,
		Schema: map[string]*schema.Schema{
			"filter": {
				Type:     schema.TypeList,
				Required: true,
				MaxItems: 1,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"subdomain_name": {
							Type:     schema.TypeString,
							Required: true,
						},
					},
				},
			},
			"maintenances": {
				Type:     schema.TypeList,
				Computed: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"modified": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"created": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"start": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"end": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"active": {
							Type:     schema.TypeBool,
							Computed: true,
						},
						"content_hash": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"subdomain_name": {
							Type:     schema.TypeString,
							Computed: true,
						},
					},
				},
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(30 * time.Second),
		},
	}
}

// dataSourceMyrasecMaintenancesRead
func dataSourceMyrasecMaintenancesRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	f := prepareMaintenanceFilter(d.Get("filter"))

	if f == nil {
		f = &maintenanceFilter{}
	}
	params := map[string]string{}

	maintenances, diags := listMaintenances(ctx, meta, f.subDomainName, params)
	if diags.HasError() {
		return diags
	}

	maintenanceData := make([]any, 0)

	for _, mp := range maintenances {
		created := formatDateTime(mp.Created)

		modified := formatDateTime(mp.Modified)

		data := map[string]any{
			"id":             mp.ID,
			"created":        created,
			"modified":       modified,
			"start":          formatDateTime(mp.Start),
			"end":            formatDateTime(mp.End),
			"active":         mp.Active,
			"content_hash":   createContentHash(mp.Content),
			"subdomain_name": mp.FQDN,
		}
		maintenanceData = append(maintenanceData, data)
	}

	if err := d.Set("maintenances", maintenanceData); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return nil
}

// prepareMaintenanceFilter
func prepareMaintenanceFilter(d any) *maintenanceFilter {
	defer func() {
		if r := recover(); r != nil {
			log.Println("[DEBUG] recovered in prepareMaintenanceFilter", r)
		}
	}()

	return parseMaintenanceFilter(d)
}

// parseMaintenanceFilter
func parseMaintenanceFilter(d any) *maintenanceFilter {
	cfg := d.([]any)
	f := &maintenanceFilter{}

	m := cfg[0].(map[string]any)

	subDomainName, ok := m["subdomain_name"]
	if ok {
		f.subDomainName = subDomainName.(string)
	}

	return f
}

// listMaintenances ...
func listMaintenances(ctx context.Context, meta any, subdomainName string, params map[string]string) ([]myrasec.Maintenance, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	// The name can be the one of the domain itself. That is looked up in the domain list:
	// the lookup by a subdomain name needs the name in a subdomain list, where the domain
	// itself is not always found.
	domain, err := findDomainByExactName(ctx, client, subdomainName)
	if err == nil && domain == nil {
		domain, err = client.FetchDomainForSubdomainNameContext(ctx, subdomainName)
	}
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching domain for given subdomain name",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	maintenances, err := listPages(params, func(row myrasec.Maintenance) int { return row.ID }, func(params map[string]string) ([]myrasec.Maintenance, error) {
		return client.ListMaintenances(domain.ID, subdomainName, params)
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching maintenances",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return maintenances, diags
}

// maintenanceFilter
type maintenanceFilter struct {
	subDomainName string
}
