package myrasec

import (
	"context"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

func dataSourceMyrasecReplicationDNSZones() *schema.Resource {
	return &schema.Resource{
		Timeouts: &schema.ResourceTimeout{
			Read: schema.DefaultTimeout(30 * time.Second),
		},
		ReadContext: dataSourceMyrasecReplicationDNSZonesRead,
		Schema: map[string]*schema.Schema{
			"filter": accessFilterSchema(map[string]*schema.Schema{
				"search": {
					Description: "Restrict the result to zones whose name contains the search string. Upper and lower case make no difference, the API reads % and _ as wildcards.",
					Type:        schema.TypeString,
					Optional:    true,
				},
				"replication_method": {
					Description:  "Restrict the result to zones with one transfer method: AXFR, IXFR or IXFR_UDP.",
					Type:         schema.TypeString,
					Optional:     true,
					ValidateFunc: validation.StringInSlice(replicationMethods, false),
				},
			}),
			"zones": {
				Description: "Replication DNS zones of the organization. The TSIG secrets are not part of the list.",
				Type:        schema.TypeList,
				Computed:    true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Description: "ID of the replication DNS zone.",
							Type:        schema.TypeInt,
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
						"zone_name": {
							Description: "Fully qualified name of the zone.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"replication_method": {
							Description: "How the zone is transferred from the masters: AXFR, IXFR or IXFR_UDP.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"masters": {
							Description: "IPv4 or IPv6 addresses of the primary name servers the zone is transferred from.",
							Type:        schema.TypeSet,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeString},
						},
						"tsig_key_name": {
							Description: "Name of the TSIG key that signs the zone transfers, empty for transfers without TSIG.",
							Type:        schema.TypeString,
							Computed:    true,
						},
						"tsig_key_algorithm": {
							Description: "Algorithm of the TSIG key, empty for transfers without TSIG.",
							Type:        schema.TypeString,
							Computed:    true,
						},
					},
				},
			},
		},
	}
}

func dataSourceMyrasecReplicationDNSZonesRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	filter := accessFilter(d)
	search, _ := filter["search"].(string)
	method, _ := filter["replication_method"].(string)

	params := map[string]string{}
	if search != "" {
		params["search"] = search
	}
	if method != "" {
		params["replicationMethod"] = method
	}

	zones, err := listReplicationDNSZones(ctx, meta.(*myrasec.API), params)
	if err != nil {
		return diag.FromErr(err)
	}

	values := make([]any, 0, len(zones))
	for _, zone := range zones {
		values = append(values, map[string]any{
			"id":                 zone.ID,
			"created":            formatDateTime(zone.Created),
			"modified":           formatDateTime(zone.Modified),
			"zone_name":          zone.ZoneName,
			"replication_method": zone.ReplicationMethod,
			"masters":            zone.Masters,
			"tsig_key_name":      zone.TSIGKeyName,
			"tsig_key_algorithm": zone.TSIGKeyAlgorithm,
		})
	}
	if err := d.Set("zones", values); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(createContentHash(search + "\x00" + method))
	return nil
}
