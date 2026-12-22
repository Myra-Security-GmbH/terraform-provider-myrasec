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
)

// resourceMyrasecMaintenanceTemplate ...
func resourceMyrasecMaintenanceTemplate() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecMaintenanceTemplateCreate,
		ReadContext:   resourceMyrasecMaintenanceTemplateRead,
		UpdateContext: resourceMyrasecMaintenanceTemplateUpdate,
		DeleteContext: resourceMyrasecMaintenanceTemplateDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecMaintenanceTemplateImport,
		},
		Schema: map[string]*schema.Schema{
			"domain_name": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				StateFunc: func(i any) string {
					return strings.ToLower(i.(string))
				},
				Description: "The Domain for the maintenance template.",
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain Id for subdomain.",
			},
			"maintenance_template_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the maintenance template",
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
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Name of the maintenance template.",
			},
			"content": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "HTML content of the maintenance template.",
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
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecMaintenanceTemplateCreate ...
func resourceMyrasecMaintenanceTemplateCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	template, err := buildMaintenanceTemplate(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building maintenance template",
			Detail:   formatError(err),
		})
		return diags
	}

	domainName := d.Get("domain_name").(string)

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	resp, err := client.CreateMaintenanceTemplateContext(untiedWrite(ctx), template, domainID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating maintenance template",
			Detail:   formatError(err),
		})
		return diags
	}

	if resp.ID <= 0 {
		return diag.Errorf("API returned a maintenance template without a positive ID")
	}
	d.SetId(fmt.Sprintf("%d", resp.ID))

	diags = resourceMyrasecMaintenanceTemplateRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		// The request created the template although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created maintenance template %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecMaintenanceTemplateRead ...
func resourceMyrasecMaintenanceTemplateRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	name, ok := d.GetOk("domain_name")
	if !ok {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[domain_name] is not set")),
		})
		return diags
	}

	domainName := name.(string)
	maintenanceTemplateID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing maintenance template id",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	template, diags := findMaintenanceTemplate(maintenanceTemplateID, meta, domainID)
	if diags.HasError() {
		return diags
	}

	if template == nil {
		d.SetId("")
		return diags
	}

	setMaintenanceTemplateData(d, template, domainID)

	return diags
}

// resourceMyrasecMaintenanceTemplateUpdate ...
func resourceMyrasecMaintenanceTemplateUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	maintenanceTemplateID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing maintenance template ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating maintenance template: %v", maintenanceTemplateID)

	template, err := buildMaintenanceTemplate(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building maintenance template",
			Detail:   formatError(err),
		})
		return diags
	}

	domainName := d.Get("domain_name").(string)

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	// The state holds only the hash of the content, so a change that leaves the content alone
	// has none to send. The API refuses a write without content: send the content it holds.
	if template.Content == "" {
		current, findDiags := findMaintenanceTemplate(maintenanceTemplateID, meta, domainID)
		if findDiags.HasError() {
			return findDiags
		}
		if current == nil {
			return diag.Errorf("maintenance template %d no longer exists, run terraform plan again", maintenanceTemplateID)
		}
		template.Content = current.Content
	}

	template, err = client.UpdateMaintenanceTemplateContext(untiedWrite(ctx), template, domainID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating maintenance template",
			Detail:   formatError(err),
		})
		return diags
	}

	setMaintenanceTemplateData(d, template, domainID)

	return diags
}

// resourceMyrasecMaintenanceTemplateDelete ...
func resourceMyrasecMaintenanceTemplateDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	maintenanceTemplateID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing maintenance template ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting maintenance template: %v", maintenanceTemplateID)

	domainName := storedString(d, "domain_name")

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	// The API takes the template from the route and reads nothing of the request body.
	_, err = client.DeleteMaintenanceTemplateContext(untiedWrite(ctx), &myrasec.MaintenanceTemplate{ID: maintenanceTemplateID}, domainID)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting maintenance template",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecMaintenanceTemplateImport ...
func resourceMyrasecMaintenanceTemplateImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	domainName, maintenanceTemplateID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing maintenance template ID: [%s]", err.Error())
	}

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return nil, diagnosticsError(domainDiag)
	}

	template, diags := findMaintenanceTemplate(maintenanceTemplateID, meta, domainID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if template == nil {
		return nil, fmt.Errorf("unable to find maintenance template for domain [%s] with ID = [%d]", domainName, maintenanceTemplateID)
	}

	d.SetId(strconv.Itoa(maintenanceTemplateID))
	d.Set("domain_name", domainName)
	d.Set("name", template.Name)
	d.Set("content", "")
	d.Set("content_hash", createContentHash(template.Content))

	return finishImport(ctx, d, meta, resourceMyrasecMaintenanceTemplateRead)
}

// buildMaintenanceTemplate ...
func buildMaintenanceTemplate(d *schema.ResourceData) (*myrasec.MaintenanceTemplate, error) {
	template := &myrasec.MaintenanceTemplate{
		Content: d.Get("content").(string),
		Name:    d.Get("name").(string),
	}

	if d.Get("maintenance_template_id").(int) > 0 {
		template.ID = d.Get("maintenance_template_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			template.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	template.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	template.Modified = modified

	return template, nil
}

// findMaintenanceTemplate ...
func findMaintenanceTemplate(maintenanceTemplateID int, meta any, domainID int) (*myrasec.MaintenanceTemplate, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.MaintenanceTemplate) int { return row.ID }, func(params map[string]string) ([]myrasec.MaintenanceTemplate, error) {
		return client.ListMaintenanceTemplates(domainID, params)
	}, func(row myrasec.MaintenanceTemplate) bool { return row.ID == maintenanceTemplateID })
	if err != nil {
		// A domain that no longer exists answers its list with "does not exist". The
		// template is gone with it and is reported like one the list does not hold. Every
		// other error stays an error.
		return nil, lookupDiagnostics("maintenance template", maintenanceTemplateID, err)
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find maintenance template",
		Detail:   fmt.Sprintf("Unable to find maintenance template with ID = [%d]", maintenanceTemplateID),
	})
	return nil, diags
}

// setMaintenanceTemplateData ...
func setMaintenanceTemplateData(d *schema.ResourceData, template *myrasec.MaintenanceTemplate, domainID int) {
	d.SetId(strconv.Itoa(template.ID))
	d.Set("maintenance_template_id", template.ID)
	d.Set("created", formatDateTime(template.Created))
	d.Set("modified", formatDateTime(template.Modified))
	d.Set("name", template.Name)
	d.Set("content", "")
	d.Set("content_hash", createContentHash(template.Content))
	d.Set("domain_id", domainID)
}
