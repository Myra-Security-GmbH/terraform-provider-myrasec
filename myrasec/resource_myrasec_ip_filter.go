package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecIPFilter ...
func resourceMyrasecIPFilter() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecIPFilterCreate,
		ReadContext:   resourceMyrasecIPFilterRead,
		UpdateContext: resourceMyrasecIPFilterUpdate,
		DeleteContext: resourceMyrasecIPFilterDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecIPFilterImport,
		},
		Schema: map[string]*schema.Schema{
			"subdomain_name": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				StateFunc: func(i any) string {
					name := i.(string)
					if myrasec.IsGeneralDomainName(name) {
						return name
					}
					return strings.ToLower(name)
				},
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return myrasec.RemoveTrailingDot(old) == myrasec.RemoveTrailingDot(new)
				},
				Description: "The Subdomain for the ip filter.",
			},
			"filter_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the IP filter.",
			},
			"modified": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Date of last modification.",
			},
			"created": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Date of creation.",
			},
			"type": {
				Type:     schema.TypeString,
				Required: true,
				StateFunc: func(i any) string {
					return strings.ToUpper(i.(string))
				},
				ValidateFunc: validation.StringInSlice([]string{"BLACKLIST", "WHITELIST", "WHITELIST_REQUEST_LIMITER"}, false),
				Description:  "Type of the IP filter.",
			},
			"value": {
				Type:     schema.TypeString,
				Required: true,
				StateFunc: func(i any) string {
					return strings.ToLower(i.(string))
				},
				Description: "The IP you want to whitelist or blacklist. By using CIDR notation on IPv4 IPs, you are able to define whole subnets.",
			},
			"expire_date": {
				Type:             schema.TypeString,
				Optional:         true,
				ValidateFunc:     validateDateTime,
				DiffSuppressFunc: suppressEquivalentDateTime,
				Description:      "Expire date schedules the deactivation of the filter. If none is set, the filter will be active until manual deactivation.",
			},
			"enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Enable or disable a filter.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "A comment to describe this IP filter.",
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain Id for subdomain.",
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecIPFilterCreate ...
func resourceMyrasecIPFilterCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	filter, err := buildIPFilter(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building IP filter",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The lists of the IP filters show the subdomain without the new filter
	defer forgetRefreshLists(meta)

	resp, err := client.CreateIPFilterContext(untiedWrite(ctx), filter, domainID, subDomainName)
	if err == nil {
		setIPFilterData(d, resp, domainID)
		return diags
	}

	// A create that was not sent ends here. It looks for no equal object: an operation
	// that has ended takes nothing over and sends nothing more.
	if requestNotSent(err) {
		return diag.Diagnostics{{Severity: diag.Error, Summary: "Error creating IP filter", Detail: formatError(err)}}
	}

	filter, errImport := importExistingIPFilter(filter, domainID, subDomainName, meta)
	if errImport != nil {
		log.Printf("[DEBUG] auto-import failed: %s", errImport)
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating IP filter",
			Detail:   formatError(fmt.Errorf("%w\nAutomatic import also failed: %v", err, errImport)),
		})
		return diags
	}

	setIPFilterData(d, filter, domainID)
	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Existing IP filter taken over",
		Detail: fmt.Sprintf("The create of the IP filter failed: %v\nThe subdomain already has a filter with this type and value (ID %d). This resource manages it from now on. "+
			"Its comment and its expire date are the ones stored on the server. If they differ from the configuration, the next plan shows it.", err, filter.ID),
	})
	return diags
}

// resourceMyrasecIPFilterRead is the read of a refresh. It takes the filter from the list of
// the IP filters of its subdomain where that saves the request for the filter, see
// listedIPFilter.
func resourceMyrasecIPFilterRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return readIPFilter(ctx, d, meta, true)
}

// resourceMyrasecIPFilterReadByID reads the filter by its ID. It is the read of an import,
// which looked the filter up by its ID a moment before.
func resourceMyrasecIPFilterReadByID(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return readIPFilter(ctx, d, meta, false)
}

// readIPFilter reads the filter into the state. With listed it asks the list of the IP
// filters of the subdomain first. A filter the list does not show is read by ID, as without
// listed: only that read says that a filter is gone.
func readIPFilter(ctx context.Context, d *schema.ResourceData, meta any, listed bool) diag.Diagnostics {
	var diags diag.Diagnostics

	filterID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing IP filter ID",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	var filter *myrasec.IPFilter
	if listed {
		filter = listedIPFilter(ctx, meta, domainID, subDomainName, filterID)
	}
	if filter == nil {
		filter, diags = findIPFilter(filterID, meta, subDomainName, domainID)
		if diags.HasError() {
			return diags
		}
	}

	if filter == nil {
		d.SetId("")
		return nil
	}

	setIPFilterData(d, filter, domainID)

	return diags
}

// resourceMyrasecIPFilterUpdate ...
func resourceMyrasecIPFilterUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	filterID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing IP filter ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating IP filter: %v", filterID)

	filter, err := buildIPFilter(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building IP filter",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The lists of the IP filters show the filter from before the update
	defer forgetRefreshLists(meta)

	filter, err = client.UpdateIPFilterContext(untiedWrite(ctx), filter, domainID, subDomainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating IP filter",
			Detail:   formatError(err),
		})
		return diags
	}

	setIPFilterData(d, filter, domainID)

	return diags
}

// resourceMyrasecIPFilterDelete ...
func resourceMyrasecIPFilterDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	filterID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing IP filter ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting IP filter: %v", filterID)

	domainID, subDomainName, diags := findStoredSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The lists of the IP filters still show the filter
	defer forgetRefreshLists(meta)

	// The API takes the filter from the route and reads nothing of the request body.
	_, err = client.DeleteIPFilterContext(untiedWrite(ctx), &myrasec.IPFilter{ID: filterID}, domainID, subDomainName)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting IP filter",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecIPFilterImport ...
func resourceMyrasecIPFilterImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	subDomainName, filterID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing IP filter ID: [%s]", err.Error())
	}

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if domain == nil {
		return nil, fmt.Errorf("unable to find domain for subdomain: [%s]", subDomainName)
	}

	filter, diags := findIPFilter(filterID, meta, subDomainName, domain.ID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if filter == nil {
		return nil, fmt.Errorf("unable to find IP filter for subdomain [%s] with ID = [%d]", subDomainName, filterID)
	}

	d.SetId(strconv.Itoa(filterID))
	d.Set("filter_id", filter.ID)
	d.Set("subdomain_name", subDomainName)

	return finishImport(ctx, d, meta, resourceMyrasecIPFilterReadByID)
}

// buildIPFilter ...
func buildIPFilter(d *schema.ResourceData) (*myrasec.IPFilter, error) {
	filter := &myrasec.IPFilter{
		Type:    d.Get("type").(string),
		Value:   d.Get("value").(string),
		Enabled: d.Get("enabled").(bool),
		Comment: d.Get("comment").(string),
	}

	if d.Get("filter_id").(int) > 0 {
		filter.ID = d.Get("filter_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			filter.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	filter.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	filter.Modified = modified

	expireDate, err := parseDateTime(d.Get("expire_date").(string))
	if err != nil {
		return nil, err
	}
	filter.ExpireDate = expireDate

	return filter, nil
}

// listedIPFilter returns the filter from the list of the IP filters of its subdomain, see
// listedRow. nil says nothing about the filter, the caller then reads it by ID.
func listedIPFilter(ctx context.Context, meta any, domainID int, subDomainName string, filterID int) *myrasec.IPFilter {
	client, _ := meta.(*myrasec.API)

	return listedRow(ctx, meta, fmt.Sprintf("ip-filters/%d/%s", domainID, subDomainName), filterID, true, func(row myrasec.IPFilter) int { return row.ID },
		func(ctx context.Context, params map[string]string) ([]myrasec.IPFilter, error) {
			return client.ListIPFiltersContext(ctx, domainID, subDomainName, params)
		})
}

// findIPFilter ...
func findIPFilter(filterID int, meta any, subDomainName string, domainId int) (*myrasec.IPFilter, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	f, err := client.GetIPFilter(domainId, subDomainName, filterID)
	if err != nil {
		return nil, lookupDiagnostics("IP filter", filterID, err)
	}

	if f != nil {
		return f, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find IP filter",
		Detail:   fmt.Sprintf("Unable to find IP filter with ID = [%d]", filterID),
	})
	return nil, diags
}

// setIPFilterData ...
func setIPFilterData(d *schema.ResourceData, filter *myrasec.IPFilter, domainId int) {
	d.SetId(strconv.Itoa(filter.ID))
	d.Set("filter_id", filter.ID)
	d.Set("created", formatDateTime(filter.Created))
	d.Set("modified", formatDateTime(filter.Modified))
	d.Set("type", filter.Type)
	d.Set("value", filter.Value)
	d.Set("enabled", filter.Enabled)
	d.Set("comment", filter.Comment)
	d.Set("subdomain_name", filter.SubDomainName)
	d.Set("domain_id", domainId)

	d.Set("expire_date", formatDateTime(filter.ExpireDate))
}

// importExistingIPFilter returns the filter of the subdomain that has the type, the value and
// the enabled flag of the passed one. The create calls it after every failed create. It finds
// the filter the API refused the create for only when all three are equal: an existing filter
// of another type or with another enabled flag is not taken over.
//
// The value is compared without regard to case, the API answers addresses in lower case. The
// subdomain is passed on its own: the filter built from the configuration does not carry it,
// the requests take it from their path.
//
// The search of the API matches every address that holds the searched one, so the lookup
// reads all pages. A value without a prefix length is not looked up: the API answers every
// filter with one. The API stores the network address of a filter and an IPv6 address in its
// short form, a value written in another way finds nothing.
func importExistingIPFilter(filter *myrasec.IPFilter, domainId int, subDomainName string, meta any) (*myrasec.IPFilter, error) {
	client := meta.(*myrasec.API)

	s := strings.Split(filter.Value, "/")
	if len(s) != 2 {
		return nil, fmt.Errorf("invalid IP Filter value [%s] passed for automatic import", filter.Value)
	}

	params := map[string]string{
		"type":   filter.Type,
		"search": strings.ToLower(s[0]),
	}

	found, err := findInPages(params, func(row myrasec.IPFilter) int { return row.ID }, func(params map[string]string) ([]myrasec.IPFilter, error) {
		return client.ListIPFilters(domainId, subDomainName, params)
	}, func(row myrasec.IPFilter) bool {
		return strings.EqualFold(row.Value, filter.Value) &&
			row.Type == filter.Type &&
			row.Enabled == filter.Enabled
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("unable to find existing IP filter for automatic import")
	}

	return found, nil
}
