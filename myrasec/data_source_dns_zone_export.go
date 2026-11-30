package myrasec

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const (
	zoneExportTargetMyra   = "myra"
	zoneExportTargetOrigin = "origin"
	zoneExportFormatBind   = "bind"
	zoneExportFormatJSON   = "json"
)

// dataSourceMyrasecDNSZoneExport returns the DNS zone of a domain the way the API exports it
func dataSourceMyrasecDNSZoneExport() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceMyrasecDNSZoneExportRead,
		Schema: map[string]*schema.Schema{
			"domain_name": {
				Description: "Name of the domain whose zone is exported.",
				Type:        schema.TypeString,
				Required:    true,
				// A name of dots only is empty once the trailing dot is removed. The API
				// answers an empty search with every domain.
				ValidateFunc: validation.StringMatch(regexp.MustCompile(`[^.\s]`), "must be the name of a domain"),
			},
			"ip_target": {
				Description: "Decides how the protected subdomains are exported: myra with the addresses of Myra, origin with their stored records.",
				Type:        schema.TypeString,
				Optional:    true,
				Default:     zoneExportTargetMyra,
				// The value becomes a segment of the request path. The API takes every
				// value other than origin for myra, also a differently cased origin.
				ValidateFunc: validation.StringInSlice([]string{zoneExportTargetMyra, zoneExportTargetOrigin}, false),
			},
			"format": {
				Description:  "Format of the export: bind for a zone file, json for the JSON answer of the API.",
				Type:         schema.TypeString,
				Optional:     true,
				Default:      zoneExportFormatBind,
				ValidateFunc: validation.StringInSlice([]string{zoneExportFormatBind, zoneExportFormatJSON}, false),
			},
			"content": {
				Description: "The exported zone as the API returned it. Its serial number is taken from the time of the request.",
				Type:        schema.TypeString,
				Computed:    true,
			},
		},
	}
}

// dataSourceMyrasecDNSZoneExportRead ...
func dataSourceMyrasecDNSZoneExportRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	domainName := d.Get("domain_name").(string)
	ipTarget := d.Get("ip_target").(string)
	format := d.Get("format").(string)

	content, err := exportDNSZone(ctx, client, domainName, ipTarget, format)
	if err != nil {
		return diag.Diagnostics{{
			Severity: diag.Error,
			Summary:  "Error exporting the DNS zone",
			Detail:   formatError(err),
		}}
	}

	if err := d.Set("content", content); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(createContentHash(strings.Join([]string{domainName, ipTarget, format}, "\n")))

	return nil
}

// exportDNSZone looks up the domain with exactly the passed name and returns its zone
func exportDNSZone(ctx context.Context, client *myrasec.API, domainName string, ipTarget string, format string) (string, error) {
	// The search of the API ignores the letter case. It also finds the parent domains of
	// the searched name and the domains below it, so the name is compared here.
	wanted := myrasec.RemoveTrailingDot(domainName)
	domain, err := findInPages(map[string]string{"search": wanted}, func(row myrasec.Domain) int { return row.ID }, func(params map[string]string) ([]myrasec.Domain, error) {
		return client.ListDomainsContext(ctx, params)
	}, func(row myrasec.Domain) bool {
		return strings.EqualFold(row.Name, wanted)
	})
	if err != nil {
		return "", err
	}
	if domain == nil {
		return "", fmt.Errorf("no domain with the name [%s] found", domainName)
	}

	export := client.GetZoneConfigRawContext
	if format == zoneExportFormatJSON {
		export = client.GetZoneConfigJsonContext
	}
	content, err := export(ctx, domain.ID, map[string]string{"ipTarget": ipTarget})
	if err != nil {
		return "", err
	}
	if content == nil || strings.TrimSpace(*content) == "" {
		return "", fmt.Errorf("the API returned an empty zone for the domain [%s]", domainName)
	}

	return *content, nil
}
