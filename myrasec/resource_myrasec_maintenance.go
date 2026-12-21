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

// resourceMyrasecMaintenance ...
func resourceMyrasecMaintenance() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecMaintenanceCreate,
		ReadContext:   resourceMyrasecMaintenanceRead,
		UpdateContext: resourceMyrasecMaintenanceUpdate,
		DeleteContext: resourceMyrasecMaintenanceDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecMaintenanceImport,
		},
		Schema: map[string]*schema.Schema{
			"subdomain_name": {
				Type:     schema.TypeString,
				Optional: true,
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
				Description: "The subdomain name for this maintenance.",
			},
			"maintenance_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the maintenance",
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
			"start": {
				Type:             schema.TypeString,
				Required:         true,
				Description:      "Start Date for the maintenance.",
				ValidateFunc:     validation.IsRFC3339Time,
				DiffSuppressFunc: suppressEquivalentDateTime,
			},
			"end": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "End Date for the maintenance.",
				ValidateFunc: func(i any, s string) (warn []string, errors []error) {
					warn, errors = validation.IsRFC3339Time(i, s)
					if errors != nil {
						return nil, errors
					}

					end, _ := types.ParseDate(i.(string))
					now := time.Now()
					if end.Before(now) {
						warn = append(warn, "This maintenance page is expired you can remove this from your configuration")
					}

					return warn, errors
				},
				DiffSuppressFunc: suppressEquivalentDateTime,
			},
			"content": {
				Type:         schema.TypeString,
				Optional:     true,
				Description:  "HTML content of the maintenance. Exactly one of content and content_from is required.",
				ValidateFunc: validation.NoZeroValues,
				ExactlyOneOf: []string{"content", "content_from"},
				DiffSuppressFunc: func(k, oldValue, newValue string, d *schema.ResourceData) bool {
					oldHash := d.Get("content_hash")
					newHash := createContentHash(newValue)
					return oldHash == newHash
				},
			},
			"content_from": {
				Type:         schema.TypeString,
				Optional:     true,
				Description:  "Subdomain name whose maintenance page is copied, taken from its maintenance with the latest start. The API copies the content when the maintenance is created and when this value changes. A later change of that page is not taken over.",
				ValidateFunc: validation.NoZeroValues,
				ExactlyOneOf: []string{"content", "content_from"},
				DiffSuppressFunc: func(k, oldValue, newValue string, d *schema.ResourceData) bool {
					return sameContentSource(oldValue, newValue)
				},
			},
			"content_hash": {
				Type:     schema.TypeString,
				Computed: true,
			},
			"active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Status if the maintenance page is active or not.",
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
		CustomizeDiff: func(ctx context.Context, rd *schema.ResourceDiff, i any) error {
			// A new content_from makes the API copy the content again, its hash is known only
			// after the apply.
			oldFrom, newFrom := rd.GetChange("content_from")
			copyAgain := newFrom.(string) != "" && !sameContentSource(oldFrom.(string), newFrom.(string))
			if rd.Id() != "" && (copyAgain || !rd.NewValueKnown("content_from")) {
				if err := rd.SetNewComputed("content_hash"); err != nil {
					return err
				}
			}

			startString := rd.Get("start")
			endStringOld, endStringNew := rd.GetChange("end")

			startDate, err := types.ParseDate(startString.(string))
			if err != nil {
				return fmt.Errorf("invalid start date %q: %w", startString, err)
			}

			endDate, err := types.ParseDate(endStringNew.(string))
			if err != nil {
				return fmt.Errorf("invalid end date %q: %w", endStringNew, err)
			}

			now := time.Now()

			if endDate != nil && endStringOld.(string) == "" && endDate.Before(now) {
				return fmt.Errorf("this maintenance page can not be created in the past")
			}

			if startDate != nil && endDate != nil && endDate.Before(startDate.Time) {
				return fmt.Errorf("end date should not be before start date")
			}

			return nil
		},
	}
}

// resourceMyrasecMaintenanceCreate
func resourceMyrasecMaintenanceCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	maintenance, err := buildMaintenance(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building maintenance",
			Detail:   formatError(err),
		})
		return diags
	}

	maintenance.ContentFrom = d.Get("content_from").(string)

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	resp, err := client.CreateMaintenanceContext(untiedWrite(ctx), maintenance, domainID, subDomainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating maintenance",
			Detail:   formatError(err),
		})
		return diags
	}
	d.SetId(fmt.Sprintf("%d", resp.ID))

	diags = resourceMyrasecMaintenanceRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		// The request created the maintenance although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created maintenance %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecMaintenanceRead
func resourceMyrasecMaintenanceRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	maintenanceID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing maintenance id",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	maintenance, diags := findMaintenance(maintenanceID, meta, subDomainName, domainID)
	if diags.HasError() {
		return diags
	}

	if maintenance == nil {
		d.SetId("")
		return diags
	}

	setMaintenanceData(d, maintenance, domainID)

	return diags
}

// resourceMyrasecMaintenanceUpdate ...
func resourceMyrasecMaintenanceUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	maintenanceID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing maintenance ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating maintenance: %v", maintenanceID)

	// Without d.Partial a failed update would store the planned values as the new state. The
	// API never returns content_from, so no refresh would bring the previous value back and
	// the copy that failed would not be planned again.
	d.Partial(true)

	maintenance, err := buildMaintenance(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building maintenance",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The API copies the content of content_from while it writes. Only a changed content_from
	// is sent, an unchanged one would copy that page again with every update.
	if oldFrom, newFrom := d.GetChange("content_from"); !sameContentSource(oldFrom.(string), newFrom.(string)) {
		maintenance.ContentFrom = newFrom.(string)
	}

	// The state holds only the hash of the content, so a change that leaves the content alone
	// has none to send. The API refuses a write without content: send the content it holds.
	if maintenance.Content == "" && maintenance.ContentFrom == "" {
		current, findDiags := findMaintenance(maintenanceID, meta, subDomainName, domainID)
		if findDiags.HasError() {
			return findDiags
		}
		if current == nil {
			return diag.Errorf("maintenance %d no longer exists, run terraform plan again", maintenanceID)
		}
		maintenance.Content = current.Content
	}

	maintenance, err = client.UpdateMaintenanceContext(untiedWrite(ctx), maintenance, domainID, subDomainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating maintenance",
			Detail:   formatError(err),
		})
		return diags
	}

	d.Partial(false)
	setMaintenanceData(d, maintenance, domainID)

	return diags
}

// resourceMyrasecMaintenanceDelete
func resourceMyrasecMaintenanceDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	maintenanceID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing maintenance ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting maintenance: %v", maintenanceID)

	domainID, subDomainName, diags := findStoredSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The API takes the maintenance from the route and reads nothing of the request body.
	_, err = client.DeleteMaintenanceContext(untiedWrite(ctx), &myrasec.Maintenance{ID: maintenanceID}, domainID, subDomainName)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting maintenance",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecMaintenanceImport
func resourceMyrasecMaintenanceImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	subDomainName, maintenanceID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing maintenance ID: [%s]", err.Error())
	}

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if domain == nil {
		return nil, fmt.Errorf("unable to find domain for subdomain [%s]", subDomainName)
	}

	maintenance, diags := findMaintenance(maintenanceID, meta, subDomainName, domain.ID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if maintenance == nil {
		return nil, fmt.Errorf("unable to find maintenance for subdomain [%s] with ID = [%d]", subDomainName, maintenanceID)
	}

	d.SetId(strconv.Itoa(maintenanceID))
	d.Set("maintenance_id", maintenance.ID)
	d.Set("start", maintenance.Start)
	d.Set("end", maintenance.End)
	d.Set("content", "")
	d.Set("content_hash", createContentHash(maintenance.Content))
	d.Set("subdomain_name", maintenance.FQDN)

	return finishImport(ctx, d, meta, resourceMyrasecMaintenanceRead)
}

// sameContentSource reports whether two values of content_from name the same subdomain. The
// letter case and a trailing dot make no difference.
func sameContentSource(a, b string) bool {
	return strings.EqualFold(myrasec.RemoveTrailingDot(a), myrasec.RemoveTrailingDot(b))
}

// buildMaintenance
func buildMaintenance(d *schema.ResourceData) (*myrasec.Maintenance, error) {
	maintenance := &myrasec.Maintenance{
		Content: d.Get("content").(string),
		FQDN:    d.Get("subdomain_name").(string),
	}

	if d.Get("maintenance_id").(int) > 0 {
		maintenance.ID = d.Get("maintenance_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			maintenance.ID = id
		}
	}

	start, err := types.ParseDate(d.Get("start").(string))
	if err != nil {
		return nil, err
	}
	maintenance.Start = start

	end, err := types.ParseDate(d.Get("end").(string))
	if err != nil {
		return nil, err
	}
	maintenance.End = end

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	maintenance.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	maintenance.Modified = modified

	return maintenance, nil
}

// findMaintenance
func findMaintenance(maintenanceID int, meta any, subDomainName string, domainID int) (*myrasec.Maintenance, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.Maintenance) int { return row.ID }, func(params map[string]string) ([]myrasec.Maintenance, error) {
		return client.ListMaintenances(domainID, subDomainName, params)
	}, func(row myrasec.Maintenance) bool { return row.ID == maintenanceID })
	if err != nil {
		// A subdomain or a domain that no longer exists answers its list with "does not
		// exist". The maintenance is gone with it and is reported like one the list does not
		// hold. Every other error stays an error.
		return nil, lookupDiagnostics("maintenance", maintenanceID, err)
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find maintenance",
		Detail:   fmt.Sprintf("Unable to find maintenance with ID = [%d]", maintenanceID),
	})
	return nil, diags
}

// setMaintenanceData ...
func setMaintenanceData(d *schema.ResourceData, maintenance *myrasec.Maintenance, domainId int) {
	d.SetId(strconv.Itoa(maintenance.ID))
	d.Set("maintenance_id", maintenance.ID)
	d.Set("created", formatDateTime(maintenance.Created))
	d.Set("modified", formatDateTime(maintenance.Modified))
	d.Set("start", formatDateTime(maintenance.Start))
	d.Set("end", formatDateTime(maintenance.End))
	d.Set("content", "")
	d.Set("content_hash", createContentHash(maintenance.Content))
	d.Set("subdomain_name", maintenance.FQDN)
	d.Set("active", maintenance.Active)
	d.Set("domain_id", domainId)
}
