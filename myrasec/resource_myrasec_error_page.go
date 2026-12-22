package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecErrorPage ...
func resourceMyrasecErrorPage() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecErrorPageCreate,
		ReadContext:   resourceMyrasecErrorPageRead,
		UpdateContext: resourceMyrasecErrorPageUpdate,
		DeleteContext: resourceMyrasecErrorPageDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecErrorPageImport,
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
					return myrasec.RemoveTrailingDot(strings.ToLower(name))
				},
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return myrasec.RemoveTrailingDot(old) == myrasec.RemoveTrailingDot(new)
				},
				Description: "The Subdomain for the error page.",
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
			"error_code": {
				Type:         schema.TypeInt,
				Required:     true,
				Description:  "Error code of the error page. Valid codes are: 400, 404, 405, 413, 429, 500, 502, 503, 504 and 9999 for blocked.",
				ValidateFunc: validation.IntInSlice([]int{400, 404, 405, 413, 429, 500, 502, 503, 504, 9999}),
				ForceNew:     true,
			},
			"content": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "HTML content of the error page.",
				DiffSuppressFunc: func(k, oldValue, newValue string, d *schema.ResourceData) bool {
					oldHash := d.Get("content_hash")
					newHash := createContentHash(newValue)
					return oldHash == newHash
				},
			},
			"content_hash": {
				Type:     schema.TypeString,
				Computed: true,
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain ID of the subdomain.",
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecErrorPageCreate ...
func resourceMyrasecErrorPageCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	errorPage, err := buildErrorPage(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building error page",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, diags := findDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	_, err = client.CreateErrorPageContext(untiedWrite(ctx), errorPage, domainID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating error page",
			Detail:   formatError(err),
		})
		return diags
	}
	client.PruneCache()

	diags = resourceMyrasecErrorPageRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		return diag.Errorf("created error page [%d] of subdomain [%s] could not be found during read-back", errorPage.ErrorCode, errorPage.SubDomainName)
	}

	return diags
}

// resourceMyrasecErrorPageRead ...
func resourceMyrasecErrorPageRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	errorCode := d.Get("error_code").(int)

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	errorPage, diags := findErrorPageByErrorCode(subDomainName, errorCode, meta, domainID)
	if diags.HasError() {
		return diags
	}

	if errorPage == nil {
		d.SetId("")
		return diags
	}

	setErrorPageData(d, errorPage, domainID)

	return diags
}

// resourceMyrasecErrorPageUpdate ...
func resourceMyrasecErrorPageUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	errorPage, err := buildErrorPage(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building error page",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, diags := findDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	errorPage, err = client.UpdateErrorPageContext(untiedWrite(ctx), errorPage, domainID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating error page",
			Detail:   formatError(err),
		})
		return diags
	}

	updated, diags := findErrorPageByErrorCode(errorPage.SubDomainName, errorPage.ErrorCode, meta, domainID)
	if diags.HasError() {
		return diags
	}
	if updated == nil {
		return diag.Errorf("updated error page [%d] of subdomain [%s] could not be found during read-back", errorPage.ErrorCode, errorPage.SubDomainName)
	}

	setErrorPageData(d, updated, domainID)

	return diags
}

// resourceMyrasecErrorPageDelete ...
func resourceMyrasecErrorPageDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	pageId, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing error page ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting error page: %v", pageId)

	// The delete names the page by its subdomain and error code. The dates of the state are
	// not sent, so one that cannot be read does not stand in the way of the destroy.
	errorPage := &myrasec.ErrorPage{
		ID:            pageId,
		ErrorCode:     d.Get("error_code").(int),
		SubDomainName: storedString(d, "subdomain_name"),
	}

	if errorPage.ID == 0 {
		return diags
	}

	domainID, diags := findStoredDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	_, err = client.DeleteErrorPageContext(untiedWrite(ctx), errorPage, domainID)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		if isServerError(err) && errorPageGone(errorPage, meta, domainID) {
			return append(diags, deletedDespiteServerError("error page", fmt.Sprintf("error page [%d] of subdomain [%s]", errorPage.ErrorCode, errorPage.SubDomainName), err))
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting error page",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// errorPageGone reports whether the lookup of the read no longer finds a page for the error
// code on the subdomain. The API answers the delete of a page that is gone with a server
// error instead of the answer for an object that is gone, so after a server error the destroy
// asks here before it fails. A lookup that fails proves nothing and leaves the error of the
// delete standing.
func errorPageGone(errorPage *myrasec.ErrorPage, meta any, domainID int) bool {
	found, diags := findErrorPageByErrorCode(errorPage.SubDomainName, errorPage.ErrorCode, meta, domainID)

	return found == nil && !diags.HasError()
}

// resourceMyrasecErrorPageImport ...
func resourceMyrasecErrorPageImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	subDomainName, id, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing ID or error code: [%s]", err.Error())
	}

	var errorPage *myrasec.ErrorPage

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if domain == nil {
		return nil, fmt.Errorf("unable to find domain for subdomain [%s]", subDomainName)
	}

	if IntInSlice(id, []int{400, 404, 405, 413, 429, 500, 502, 503, 504, 9999}) {
		errorPage, diags = findErrorPageByErrorCode(subDomainName, id, meta, domain.ID)
	} else {
		errorPage, diags = findErrorPageByID(subDomainName, id, meta, domain.ID)
	}

	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if errorPage == nil {
		return nil, fmt.Errorf("unable to find error page [%d] for subdomain [%s]", id, subDomainName)
	}

	// The read finds the page by its subdomain and error code and sets everything else.
	d.Set("error_code", errorPage.ErrorCode)
	d.Set("subdomain_name", errorPage.SubDomainName)

	return finishImport(ctx, d, meta, resourceMyrasecErrorPageRead)
}

// buildErrorPage ...
func buildErrorPage(d *schema.ResourceData) (*myrasec.ErrorPage, error) {

	errorPage := &myrasec.ErrorPage{
		Content:       d.Get("content").(string),
		ErrorCode:     d.Get("error_code").(int),
		SubDomainName: d.Get("subdomain_name").(string),
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	errorPage.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	errorPage.Modified = modified

	return errorPage, nil
}

// findErrorPageByErrorCode ...
func findErrorPageByErrorCode(subDomainName string, code int, meta any, domainID int) (*myrasec.ErrorPage, diag.Diagnostics) {
	return findErrorPage(subDomainName, code, true, meta, domainID)
}

// findErrorPageByID ...
func findErrorPageByID(subDomainName string, id int, meta any, domainID int) (*myrasec.ErrorPage, diag.Diagnostics) {
	return findErrorPage(subDomainName, id, false, meta, domainID)
}

// findErrorPage ...
func findErrorPage(subDomainName string, id int, idIsCode bool, meta any, domainID int) (*myrasec.ErrorPage, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{
		"search": myrasec.RemoveTrailingDot(subDomainName),
	}

	found, err := findInPages(params, func(row myrasec.ErrorPage) int { return row.ID }, func(params map[string]string) ([]myrasec.ErrorPage, error) {
		return client.ListErrorPages(domainID, params)
	}, func(ep myrasec.ErrorPage) bool {
		return myrasec.EnsureTrailingDot(ep.SubDomainName) == myrasec.EnsureTrailingDot(subDomainName) &&
			((idIsCode && ep.ErrorCode == id) || (!idIsCode && ep.ID == id))
	})
	if err != nil {
		// A domain that no longer exists answers its list with "does not exist". The page is
		// gone with it and is reported like one the list does not hold.
		if isNotFoundError(err) {
			return nil, missingErrorPage(subDomainName, id)
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading error pages",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found == nil {
		return nil, missingErrorPage(subDomainName, id)
	}

	errorPage, err := client.GetErrorPage(domainID, found.ID)
	if err != nil {
		// The list held the page under an ID the API no longer knows. The page was deleted
		// after the list was read. Or it was saved again, through the API or the dashboard:
		// a save gives the page a new ID.
		if isNotFoundError(err) {
			return nil, missingErrorPage(subDomainName, id)
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading error page content",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return errorPage, diags
}

// missingErrorPage is the warning for an error page the API does not hold. The page is
// named by its subdomain and by the error code or the ID it was searched with.
func missingErrorPage(subDomainName string, id int) diag.Diagnostics {
	return diag.Diagnostics{{
		Severity: diag.Warning,
		Summary:  "Unable to find error page",
		Detail:   fmt.Sprintf("Unable to find error page [%d] of subdomain [%s]", id, subDomainName),
	}}
}

// setErrorPageData ...
func setErrorPageData(d *schema.ResourceData, errorPage *myrasec.ErrorPage, domainID int) {
	d.SetId(strconv.Itoa(errorPage.ID))
	d.Set("error_code", errorPage.ErrorCode)
	d.Set("content", "")
	d.Set("content_hash", createContentHash(errorPage.Content))
	d.Set("subdomain_name", errorPage.SubDomainName)
	d.Set("created", formatDateTime(errorPage.Created))
	d.Set("modified", formatDateTime(errorPage.Modified))
	d.Set("domain_id", domainID)
}
