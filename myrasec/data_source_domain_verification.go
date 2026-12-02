package myrasec

import (
	"context"
	"fmt"
	"regexp"
	"strconv"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// dataSourceMyrasecDomainVerification returns the state of the ownership verification of a
// domain. It only reads: the check for the TXT record is run by the API on its own.
func dataSourceMyrasecDomainVerification() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceMyrasecDomainVerificationRead,
		Schema: map[string]*schema.Schema{
			"domain_name": {
				Description: "Name of the domain whose verification is read.",
				Type:        schema.TypeString,
				Required:    true,
				// A name of dots only is empty once the trailing dot is removed. The API
				// answers an empty search with every domain.
				ValidateFunc: validation.StringMatch(regexp.MustCompile(`[^.\s]`), "must be the name of a domain"),
			},
			"domain_id": {
				Description: "ID of the domain.",
				Type:        schema.TypeInt,
				Computed:    true,
			},
			"verified": {
				Description: "Whether the domain is verified. Only verified domains are published and get certificates.",
				Type:        schema.TypeBool,
				Computed:    true,
			},
			"blocker": {
				Description: "Why the domain is not verified: foreign_parent, foreign_child, name_conflict, record_conflict, manual_revoked or needs_review. Empty for a verified domain.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"record_names": {
				Description: "Names at which the TXT record may be published, in the order they are checked. One of them is enough. Empty for a domain that was verified when it was created.",
				Type:        schema.TypeList,
				Computed:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"record_value": {
				Description: "Value of the TXT record to publish at one of the record_names. Empty when the domain has none.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"conflicting_names": {
				Description: "For the blockers name_conflict and record_conflict: the names another organization already uses in a verified domain, as the name of the domain, of a DNS record or of a subdomain. The domain name itself for name_conflict, the names of the colliding DNS records of the domain for record_conflict. They have to be resolved before a check can verify the domain.",
				Type:        schema.TypeList,
				Computed:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"parent_ns_at_myra": {
				Description: "Whether the parent zone is delegated to the Myra name servers. False as long as no check has determined the name servers of the parent zone.",
				Type:        schema.TypeBool,
				Computed:    true,
			},
			"last_checked_at": {
				Description: "Time of the last check for the TXT record, empty until the first check.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"last_check_result": {
				Description: "Result of the last check: not_checked, not_found, wrong_value, dns_error or found. Empty for a domain that was verified when it was created.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"verified_at": {
				Description: "Time the domain was verified. Empty for a domain that is not verified and for one that was verified when it was created.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"verified_by": {
				Description: "How the domain was verified: txt (the TXT record was found) or agent (by the Myra support). Empty for a domain that is not verified and for one that was verified when it was created.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"foreign_descendants_exist": {
				Description: "Whether verified domains or DNS zones of other organizations exist below the domain. Only evaluated for a verified domain: false for a domain that is not verified does not say that there are none.",
				Type:        schema.TypeBool,
				Computed:    true,
			},
		},
	}
}

// dataSourceMyrasecDomainVerificationRead ...
func dataSourceMyrasecDomainVerificationRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)
	domainName := d.Get("domain_name").(string)

	domain, err := findDomainByExactName(ctx, client, domainName)
	if err != nil {
		return diag.FromErr(fmt.Errorf("error looking up the domain [%s]: %w", domainName, err))
	}
	if domain == nil {
		return diag.FromErr(fmt.Errorf("no domain with the name [%s] found", domainName))
	}

	// The SDK returns an error for an answer without a verification, never nil without one.
	verification, err := client.GetDomainVerificationContext(ctx, domain.ID)
	if err != nil {
		return diag.FromErr(fmt.Errorf("error loading the verification of the domain [%s]: %w", domainName, err))
	}

	// The API leaves out what has no value. Such an attribute reads as empty.
	if err := setAccessData(d, map[string]any{
		"domain_id":                 domain.ID,
		"verified":                  verification.Verified,
		"blocker":                   verification.Blocker,
		"record_names":              verification.RecordNames,
		"record_value":              verification.RecordValue,
		"conflicting_names":         verification.ConflictingNames,
		"parent_ns_at_myra":         verification.ParentNSAtMyra != nil && *verification.ParentNSAtMyra,
		"last_checked_at":           formatDateTime(verification.LastCheckedAt),
		"last_check_result":         verification.LastCheckResult,
		"verified_at":               formatDateTime(verification.VerifiedAt),
		"verified_by":               verification.VerifiedBy,
		"foreign_descendants_exist": verification.ForeignDescendantsExist,
	}); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(strconv.Itoa(domain.ID))

	return nil
}
