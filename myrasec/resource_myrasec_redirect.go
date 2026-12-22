package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecRedirect ...
func resourceMyrasecRedirect() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecRedirectCreate,
		ReadContext:   resourceMyrasecRedirectRead,
		UpdateContext: resourceMyrasecRedirectUpdate,
		DeleteContext: resourceMyrasecRedirectDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecRedirectImport,
		},
		Schema: map[string]*schema.Schema{
			"redirect_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the redirect.",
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
			"matching_type": {
				Type:         schema.TypeString,
				Required:     true,
				ValidateFunc: validation.StringInSlice([]string{"exact", "prefix", "suffix"}, false),
				Description:  "Type to match the redirect.",
			},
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
					return sameRedirectSubdomain(old, new)
				},
				Description: "The Subdomain for the redirect. Changing it forces a new redirect.",
			},
			"source": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Location to match against.",
			},
			"destination": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Target where redirect should point to.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "A comment to describe this redirect.",
			},
			"type": {
				Type:         schema.TypeString,
				Required:     true,
				ValidateFunc: validation.StringInSlice([]string{"permanent", "redirect"}, false),
				Description:  "Type of redirection.",
			},
			"enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Define wether this redirect is enabled or not.",
			},
			"sort": {
				Type:        schema.TypeInt,
				Optional:    true,
				Computed:    true,
				Description: "The ascending order for the redirect rules. Without it a new redirect is placed behind the existing ones of the subdomain.",
			},
			"expert_mode": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Disable redirect loop detection.",
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain Id for subdomain.",
			},
		},
		// A create and an update wait for the other writes to their sort context, see
		// lockSortContext. The timeout covers that wait and the reads the write needs. A
		// write that is sent is finished.
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(5 * time.Minute),
			Update: schema.DefaultTimeout(5 * time.Minute),
		},
	}
}

// sameRedirectSubdomain reports whether two notations name the same subdomain, so that the
// name the API answers does not replace the redirect. The API answers a general domain name
// with the plain ID of the domain (ALL-0042 as ALL-42) and keeps the case of another name
// as it was sent. A trailing dot makes no difference.
func sameRedirectSubdomain(a, b string) bool {
	a, b = myrasec.RemoveTrailingDot(a), myrasec.RemoveTrailingDot(b)

	idA, errA := myrasec.ExtractDomainIdFromGeneralDomainName(a)
	idB, errB := myrasec.ExtractDomainIdFromGeneralDomainName(b)
	if errA == nil && errB == nil {
		return idA == idB
	}

	return strings.EqualFold(a, b)
}

func idOfRedirect(redirect myrasec.Redirect) int   { return redirect.ID }
func sortOfRedirect(redirect myrasec.Redirect) int { return redirect.Sort }

// resourceMyrasecRedirectCreate ...
func resourceMyrasecRedirectCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	redirect, err := buildRedirect(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building redirect",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The lock is held from the read of the siblings to the answer to the create, see
	// lockSortContext. The create itself is not tied to the context once it is sent, see
	// untiedWrite: a request the client gives up can still be stored by the API, which would
	// leave an object that is in no state. The time limit of a request bounds it. The timeout
	// of the create covers the wait for the lock and the wait for the turn in the write order.
	unlock, waited := lockSortContext(ctx, subdomainSortContext("redirect", domainID, subDomainName), "redirect")
	if waited != nil {
		return waited
	}
	defer unlock()

	// The lists of the redirects show the subdomain without the new redirect
	defer forgetRefreshLists(meta)

	if !sortConfigured(d) {
		sort, err := sortBehindSiblings(map[string]string{}, idOfRedirect, sortOfRedirect, 0, func(params map[string]string) ([]myrasec.Redirect, error) {
			return client.ListRedirectsContext(ctx, domainID, subDomainName, params)
		})
		if err != nil {
			return sortPlacementError(ctx, "redirect", err)
		}
		redirect.Sort = sort
	}
	resp, err := client.CreateRedirectContext(untiedWrite(ctx), redirect, domainID, subDomainName)
	unlock()

	if err == nil {
		if resp.ID <= 0 {
			return diag.Errorf("API returned a redirect without a positive ID")
		}

		d.SetId(fmt.Sprintf("%d", resp.ID))
		diags = readRedirect(ctx, d, meta, false)
		if !diags.HasError() && d.Id() == "" {
			// The request created the redirect although the read does not find it. With its ID
			// Terraform keeps the resource as tainted and the next apply replaces it. Without
			// the ID it would be in no state and the next apply would create a second one.
			d.SetId(fmt.Sprintf("%d", resp.ID))
			return diag.Errorf("created redirect %d could not be found during read-back", resp.ID)
		}

		return diags
	}

	// A create that was not sent ends here. It looks for no equal object: an operation
	// that has ended takes nothing over and sends nothing more.
	if requestNotSent(err) {
		return diag.Diagnostics{{Severity: diag.Error, Summary: "Error creating redirect", Detail: formatError(err)}}
	}

	redirect, errImport := importExistingRedirect(redirect, domainID, subDomainName, meta)
	if errImport != nil {
		log.Printf("[DEBUG] auto-import failed: %s", errImport)
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating redirect",
			Detail:   formatError(fmt.Errorf("%w\nAutomatic import also failed: %v", err, errImport)),
		})
		return diags
	}

	d.SetId(fmt.Sprintf("%d", redirect.ID))
	diags = readRedirect(ctx, d, meta, false)

	// This run did not create the redirect. A create that ends with an error keeps no ID of
	// it: kept as tainted, the next apply would delete an object that is not its own.
	if diags.HasError() {
		d.SetId("")
		return diags
	}
	if d.Id() == "" {
		return diag.Errorf("existing redirect %d could not be found during read-back", redirect.ID)
	}

	return diags
}

// resourceMyrasecRedirectRead is the read of a refresh. It takes the redirect from the list
// of the redirects of its subdomain where that saves the request for the redirect, see
// listedRedirect.
func resourceMyrasecRedirectRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return readRedirect(ctx, d, meta, true)
}

// resourceMyrasecRedirectReadByID reads the redirect by its ID. It is the read of an import,
// which looked the redirect up by its ID a moment before.
func resourceMyrasecRedirectReadByID(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return readRedirect(ctx, d, meta, false)
}

// readRedirect reads the redirect into the state. With listed it asks the list of the
// redirects of the subdomain first. A redirect the list does not show is read by ID, as
// without listed: only that read says that a redirect is gone.
func readRedirect(ctx context.Context, d *schema.ResourceData, meta any, listed bool) diag.Diagnostics {
	var diags diag.Diagnostics

	redirectID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing redirect ID",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	var redirect *myrasec.Redirect
	if listed {
		redirect = listedRedirect(ctx, meta, domainID, subDomainName, redirectID)
	}
	if redirect == nil {
		redirect, diags = findRedirect(redirectID, meta, subDomainName, domainID)
		if diags.HasError() {
			return diags
		}
	}

	if redirect == nil {
		d.SetId("")
		return nil
	}

	setRedirectData(d, redirect, domainID)

	return diags
}

// resourceMyrasecRedirectUpdate ...
func resourceMyrasecRedirectUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	redirectID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing redirect ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating redirect: %v", redirectID)

	redirect, err := buildRedirect(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building redirect",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	unlock, waited := lockSortContext(ctx, subdomainSortContext("redirect", domainID, subDomainName), "redirect")
	if waited != nil {
		return waited
	}
	defer unlock()

	// The lists of the redirects show the redirect from before the update. They also show the
	// old sort of a redirect the API moves out of the way of this one.
	defer forgetRefreshLists(meta)

	// Without a configured sort the update sends the value the API holds now. The one of the
	// state can be older: the API moves a redirect when another one asks for its value.
	if !sortConfigured(d) {
		current, err := client.GetRedirectContext(ctx, domainID, subDomainName, redirectID)
		if isNotFoundError(err) {
			return diag.Errorf("redirect %d no longer exists, run terraform plan again", redirectID)
		}
		if err != nil {
			return sortReadError(ctx, "redirect", redirectID, err)
		}
		redirect.Sort = current.Sort
	}

	// Like the create the update is not tied to the context, see there.
	redirect, err = client.UpdateRedirectContext(untiedWrite(ctx), redirect, domainID, subDomainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating redirect",
			Detail:   formatError(err),
		})
		return diags
	}

	setRedirectData(d, redirect, domainID)

	return diags
}

// resourceMyrasecRedirectDelete ...
func resourceMyrasecRedirectDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	redirectID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing redirect ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting redirect: %v", redirectID)

	domainID, subDomainName, diags := findStoredSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The lists of the redirects still show the redirect
	defer forgetRefreshLists(meta)

	// The API takes the redirect from the route. The other stored values are not needed, so
	// one of them that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteRedirectContext(untiedWrite(ctx), &myrasec.Redirect{ID: redirectID}, domainID, subDomainName)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting redirect",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecRedirectImport ...
func resourceMyrasecRedirectImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	subDomainName, redirectID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing redirect ID: [%s]", err.Error())
	}

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if domain == nil {
		return nil, fmt.Errorf("unable to find domain for subdomain: [%s]", subDomainName)
	}

	redirect, diags := findRedirect(redirectID, meta, subDomainName, domain.ID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if redirect == nil {
		return nil, fmt.Errorf("unable to find redirect for subdomain [%s] with ID = [%d]", subDomainName, redirectID)
	}

	d.SetId(strconv.Itoa(redirectID))
	d.Set("redirect_id", redirect.ID)
	d.Set("subdomain_name", redirect.SubDomainName)

	return finishImport(ctx, d, meta, resourceMyrasecRedirectReadByID)
}

// buildRedirect ...
func buildRedirect(d *schema.ResourceData) (*myrasec.Redirect, error) {
	redirect := &myrasec.Redirect{
		Type:          d.Get("type").(string),
		MatchingType:  d.Get("matching_type").(string),
		SubDomainName: d.Get("subdomain_name").(string),
		Source:        d.Get("source").(string),
		Destination:   d.Get("destination").(string),
		Comment:       d.Get("comment").(string),
		Sort:          d.Get("sort").(int),
		Enabled:       d.Get("enabled").(bool),
		ExpertMode:    d.Get("expert_mode").(bool),
	}

	if d.Get("redirect_id").(int) > 0 {
		redirect.ID = d.Get("redirect_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			redirect.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	redirect.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	redirect.Modified = modified

	return redirect, nil
}

// listedRedirect returns the redirect from the list of the redirects of its subdomain, see
// listedRow. nil says nothing about the redirect, the caller then reads it by ID.
func listedRedirect(ctx context.Context, meta any, domainID int, subDomainName string, redirectID int) *myrasec.Redirect {
	client, _ := meta.(*myrasec.API)

	return listedRow(ctx, meta, fmt.Sprintf("redirects/%d/%s", domainID, subDomainName), redirectID, true, idOfRedirect,
		func(ctx context.Context, params map[string]string) ([]myrasec.Redirect, error) {
			return client.ListRedirectsContext(ctx, domainID, subDomainName, params)
		})
}

// findRedirect ...
func findRedirect(redirectID int, meta any, subDomainName string, domainID int) (*myrasec.Redirect, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	r, err := client.GetRedirect(domainID, subDomainName, redirectID)
	if err != nil {
		return nil, lookupDiagnostics("redirect", redirectID, err)
	}

	if r != nil {
		return r, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find redirect",
		Detail:   fmt.Sprintf("Unable to find redirect with ID = [%d]", redirectID),
	})
	return nil, diags
}

// setRedirectData ...
func setRedirectData(d *schema.ResourceData, redirect *myrasec.Redirect, domainID int) {
	d.SetId(strconv.Itoa(redirect.ID))
	d.Set("redirect_id", redirect.ID)
	d.Set("created", formatDateTime(redirect.Created))
	d.Set("modified", formatDateTime(redirect.Modified))
	d.Set("type", redirect.Type)
	d.Set("subdomain_name", redirect.SubDomainName)
	d.Set("source", redirect.Source)
	d.Set("destination", redirect.Destination)
	d.Set("comment", redirect.Comment)
	d.Set("sort", redirect.Sort)
	d.Set("matching_type", redirect.MatchingType)
	d.Set("enabled", redirect.Enabled)
	d.Set("domain_id", domainID)
}

// importExistingRedirect returns the redirect of the subdomain that has the source and the
// destination of the passed one. The search of the API matches more than the equal redirect,
// so the lookup reads all pages.
func importExistingRedirect(redirect *myrasec.Redirect, domainId int, subDomainName string, meta any) (*myrasec.Redirect, error) {
	client := meta.(*myrasec.API)

	params := map[string]string{
		"search": redirect.Source,
	}

	found, err := findInPages(params, func(row myrasec.Redirect) int { return row.ID }, func(params map[string]string) ([]myrasec.Redirect, error) {
		return client.ListRedirects(domainId, subDomainName, params)
	}, func(row myrasec.Redirect) bool {
		return row.Source == redirect.Source && row.Destination == redirect.Destination
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("unable to find existing redirect for automatic import")
	}

	return found, nil
}
