package myrasec

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/customdiff"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecDomain ...
func resourceMyrasecDomain() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecDomainCreate,
		ReadContext:   resourceMyrasecDomainRead,
		UpdateContext: resourceMyrasecDomainUpdate,
		DeleteContext: resourceMyrasecDomainDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecDomainImport,
		},
		Schema: map[string]*schema.Schema{
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the domain.",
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
				Type:     schema.TypeString,
				Required: true,
				StateFunc: func(i any) string {
					return strings.ToLower(i.(string))
				},
				Description: "Domain name.",
			},
			"auto_update": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Auto update flag for the domain.",
			},
			"auto_dns": {
				Type:     schema.TypeBool,
				Optional: true,
				Default:  false,
				DiffSuppressFunc: func(_, _, _ string, d *schema.ResourceData) bool {
					return d.Id() != ""
				},
				Description: "Scan and import the existing DNS records of the domain when it is created. The result may be incomplete depending on the DNS provider. Only used on create, a later change has no effect.",
			},
			"reversed": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the domain is reversed.",
			},
			"verified": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether domain ownership is verified. Unverified domains are not published. Defaults to true if the API does not return verification status.",
			},
			"environment": {
				Type:         schema.TypeString,
				Optional:     true,
				Computed:     true,
				ValidateFunc: validation.StringInSlice([]string{myrasec.DomainEnvironmentLive, myrasec.DomainEnvironmentTest}, false),
				Description:  "Environment of the domain, `live` or `test`. Without the attribute the domain keeps the environment it has.",
			},
			"template": {
				Type:         schema.TypeString,
				Optional:     true,
				Computed:     true,
				ValidateFunc: stringMaxCharacters(128),
				Description:  "A text the API stores with the domain. Without the attribute the domain keeps the value it has, an empty string removes it.",
			},
			"paused": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Shows if Myra is paused for this domain.",
				Deprecated:  "Attribute `paused` is deprecated and has no effect anymore",
			},
			"paused_until": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Date until Myra will be automatically reactivated.",
				Deprecated:  "Attribute `paused_until` is deprecated and has no effect anymore",
			},
		},
		CustomizeDiff: customdiff.All(
			func(ctx context.Context, d *schema.ResourceDiff, i any) error {
				currentDomainName, newDomainName := d.GetChange("name")
				if currentDomainName != "" && currentDomainName != newDomainName {
					return fmt.Errorf("it's not allowed to change domain name")
				}

				return nil
			},
			planEmptyStrings("template"),
		),
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecDomainCreate ...
func resourceMyrasecDomainCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	// The write can change what the lookups of domains answer, see forgetDomainLookups.
	defer forgetDomainLookups(meta)
	defer forgetRefreshLists(meta)

	var diags diag.Diagnostics

	domain, err := buildDomain(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building domain",
			Detail:   formatError(err),
		})
		return diags
	}

	domain.AutoDNS = d.Get("auto_dns").(bool)

	// REMOVEME
	// NOTE: This is a temporary "fix"
	time.Sleep(200 * time.Millisecond)

	resp, err := client.CreateDomainContext(untiedWrite(ctx), domain)
	if err != nil {
		// A create that was not sent ends here. It looks for no equal domain: an operation
		// that has ended takes nothing over and sends nothing more.
		if requestNotSent(err) {
			return diag.Diagnostics{{Severity: diag.Error, Summary: "Error creating domain", Detail: formatError(err)}}
		}

		var errImport error
		resp, errImport = importExistingDomain(domain, meta)
		if errImport != nil {
			log.Printf("[DEBUG] auto-import failed: %s", errImport)
			diags = append(diags, diag.Diagnostic{
				Severity: diag.Error,
				Summary:  "Error creating domain",
				Detail:   formatError(fmt.Errorf("%w\nAutomatic import also failed: %v", err, errImport)),
			})

			return diags
		}
	}

	d.SetId(fmt.Sprintf("%d", resp.ID))
	diags = resourceMyrasecDomainRead(ctx, d, meta)
	if diags.HasError() {
		d.Set("verified", !resp.IsPendingVerification())
		diags = append(diags, domainVerificationDiagnostics(resp)...)
		return diags
	}
	if d.Id() == "" {
		return diags
	}

	return append(diags, applyDomainEnvironment(ctx, d, client, domain.Environment)...)

}

// applyDomainEnvironment sets the configured environment of a domain that was just created.
// The API reads the environment on update only, a new domain always starts as "live".
// A failure is a warning: the domain exists. An error would mark it as tainted, so the
// next apply would destroy it. The state keeps the environment the domain has and the next
// plan shows the change that is still open.
func applyDomainEnvironment(ctx context.Context, d *schema.ResourceData, client *myrasec.API, environment string) diag.Diagnostics {
	if environment == "" || environment == d.Get("environment").(string) {
		return nil
	}

	domain, err := buildDomain(d)
	if err == nil {
		domain.Environment = environment
		domain, err = client.UpdateDomainContext(ctx, domain)
	}
	if err != nil {
		return diag.Diagnostics{{
			Severity: diag.Warning,
			Summary:  "Domain created, but its environment is not set",
			Detail:   fmt.Sprintf("The domain was created with the environment %q. Setting it to %q failed, apply again to set it.\n%s", d.Get("environment").(string), environment, formatError(err)),
		}}
	}

	setDomainData(d, domain)

	return nil
}

// resourceMyrasecDomainRead ...
func resourceMyrasecDomainRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	domainID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing domain ID",
			Detail:   formatError(err),
		})
		return diags
	}

	domain, diags := findDomain(ctx, domainID, d.Get("name").(string), meta)
	if diags.HasError() {
		return diags
	}

	if domain == nil {
		d.SetId("")
		return nil
	}

	setDomainData(d, domain)

	return append(diags, domainVerificationDiagnostics(domain)...)
}

// resourceMyrasecDomainUpdate ...
func resourceMyrasecDomainUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	// The write can change what the lookups of domains answer, see forgetDomainLookups.
	defer forgetDomainLookups(meta)
	defer forgetRefreshLists(meta)

	var diags diag.Diagnostics

	domain, err := buildDomain(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building domain",
			Detail:   formatError(err),
		})
		return diags
	}

	// REMOVEME
	// NOTE: This is a temporary "fix"
	time.Sleep(200 * time.Millisecond)

	resp, err := client.UpdateDomainContext(untiedWrite(ctx), domain)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating domain",
			Detail:   formatError(err),
		})
		return diags
	}

	setDomainData(d, resp)

	return append(diags, domainVerificationDiagnostics(resp)...)
}

// resourceMyrasecDomainDelete ...
func resourceMyrasecDomainDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	// The write can change what the lookups of domains answer, see forgetDomainLookups.
	defer forgetDomainLookups(meta)
	defer forgetRefreshLists(meta)

	var diags diag.Diagnostics

	domainID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing domain ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting Domain: %v", domainID)

	// The API takes the domain from the route and reads nothing of the request body.
	_, err = client.DeleteDomainContext(untiedWrite(ctx), &myrasec.Domain{ID: domainID})
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting domain",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecDomainImport ...
func resourceMyrasecDomainImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	var domain *myrasec.Domain
	var diags diag.Diagnostics
	var err error

	domainID, err := strconv.Atoi(d.Id())
	if err == nil {
		domain, diags = findDomain(ctx, domainID, d.Get("name").(string), meta)
		if diags.HasError() {
			return nil, diagnosticsError(diags)
		}
		if domain == nil {
			return nil, fmt.Errorf("unable to find domain with ID = [%d]", domainID)
		}
	} else {
		client := meta.(*myrasec.API)
		domain, err = client.FetchDomain(d.Id())
		if err != nil {
			return nil, err
		}
	}

	// Terraform refreshes the imported state through ReadContext, which emits diagnostics.
	d.SetId(strconv.Itoa(domain.ID))
	d.Set("domain_id", domain.ID)

	return []*schema.ResourceData{d}, nil
}

// buildDomain ...
func buildDomain(d *schema.ResourceData) (*myrasec.Domain, error) {
	domain := &myrasec.Domain{
		Name:        d.Get("name").(string),
		AutoUpdate:  d.Get("auto_update").(bool),
		AutoDNS:     false,
		Environment: d.Get("environment").(string),
		Template:    keptString(d, "template"),
	}

	if d.Get("domain_id").(int) > 0 {
		domain.ID = d.Get("domain_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			domain.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	domain.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	domain.Modified = modified

	return domain, nil
}

// findDomain ...
func findDomain(ctx context.Context, domainID int, domainName string, meta any) (*myrasec.Domain, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	d, err := client.GetDomainContext(ctx, domainID)
	if err != nil {
		var apiErr *myrasec.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
			// Missing domains also return 403 with a translated message. Confirm
			// absence through the listing instead of matching localized text.
			if domainName != "" {
				listed, listErr := domainIsListed(ctx, client, domainID, domainName)
				if listErr != nil {
					err = fmt.Errorf("%w\nChecking domain existence also failed: %v", err, listErr)
				} else if !listed {
					return nil, nil
				}
			}
		} else if isNotFoundError(err) {
			return nil, nil
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading domain",
			Detail:   formatError(err),
		})
		return nil, diags
	}
	if d != nil {
		return d, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find domain",
		Detail:   fmt.Sprintf("Unable to find domain with ID = [%d]", domainID),
	})
	return nil, diags
}

// Search can return multiple domains, so check every page for the stored ID.
func domainIsListed(ctx context.Context, client *myrasec.API, domainID int, domainName string) (bool, error) {
	found, err := findInPages(map[string]string{"search": domainName}, func(row myrasec.Domain) int { return row.ID }, func(params map[string]string) ([]myrasec.Domain, error) {
		return client.ListDomainsContext(ctx, params)
	}, func(row myrasec.Domain) bool { return row.ID == domainID })

	return found != nil, err
}

func domainVerificationDiagnostics(domain *myrasec.Domain) diag.Diagnostics {
	if !domain.IsPendingVerification() {
		return nil
	}
	return diag.Diagnostics{{
		Severity: diag.Warning,
		Summary:  "Domain ownership verification pending or revoked",
		Detail:   fmt.Sprintf("Domain %q is stored but is not published because its ownership verification is pending or has been revoked. The myrasec_domain_verification data source and the Myra dashboard show the reason and the TXT record to publish. Terraform does not verify the domain.", domain.Name),
	}}
}

// setDomainData ...
func setDomainData(d *schema.ResourceData, domain *myrasec.Domain) {
	d.SetId(fmt.Sprintf("%d", domain.ID))
	d.Set("domain_id", domain.ID)
	d.Set("name", domain.Name)
	d.Set("auto_update", domain.AutoUpdate)
	d.Set("environment", domain.Environment)
	d.Set("template", domain.Template)
	d.Set("reversed", domain.Reversed)
	d.Set("verified", !domain.IsPendingVerification())
	d.Set("created", formatDateTime(domain.Created))
	d.Set("modified", formatDateTime(domain.Modified))
}

// importExistingDomain ...
func importExistingDomain(domain *myrasec.Domain, meta any) (*myrasec.Domain, error) {
	client := meta.(*myrasec.API)

	params := map[string]string{
		"search": domain.Name,
	}

	domains, err := client.ListDomains(params)
	if err != nil {
		return nil, err
	}

	if len(domains) <= 0 {
		return nil, fmt.Errorf("unable to find existing domain for automatic import")
	}

	for _, d := range domains {
		if d.Name != domain.Name {
			continue
		}

		return &d, nil
	}

	return nil, fmt.Errorf("unable to find existing domain for automatic import")
}
