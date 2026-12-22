package myrasec

import (
	"context"
	"fmt"
	"log"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/customdiff"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecDNSRecord ...
func resourceMyrasecDNSRecord() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecDNSRecordCreate,
		ReadContext:   resourceMyrasecDNSRecordRead,
		UpdateContext: resourceMyrasecDNSRecordUpdate,
		DeleteContext: resourceMyrasecDNSRecordDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecDNSRecordImport,
		},
		Schema: map[string]*schema.Schema{
			"domain_name": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				StateFunc: func(i any) string {
					return strings.ToLower(i.(string))
				},
				Description: "The Domain for the DNS record.",
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain Id for subdomain.",
			},
			"record_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the DNS record.",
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
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return dnsRecordNamesEqual(old, new, d.Get("domain_name").(string))
				},
				Description: "Subdomain name of a DNS record. A name relative to the domain is accepted, the attribute holds the full name once the record exists.",
			},
			"ttl": {
				Type:     schema.TypeInt,
				Required: true,
				ValidateFunc: func(i any, s string) (warnings []string, errors []error) {

					values := []int{300, 600, 900, 1800, 3600, 7200, 18000, 43200, 86400}

					valid := IntInSlice(i.(int), values)
					if !valid {
						warnings = append(warnings, fmt.Sprintf("value is not a valid ttl, must be one of %s", strings.Join(strings.Fields(fmt.Sprint(values)), ",")))
					}

					return warnings, errors
				},
				Description: "Time to live.",
			},
			"record_type": {
				Type:         schema.TypeString,
				Required:     true,
				ValidateFunc: validation.StringInSlice([]string{"A", "AAAA", "MX", "CNAME", "TXT", "NS", "SRV", "CAA", "PTR", "DS"}, false),
				Description:  "A record type to identify the type of a record. Valid types are: A, AAAA, MX, CNAME, TXT, NS, SRV, CAA , PTR and DS.",
			},
			"alternative_cname": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The alternative CNAME that points to the record.",
			},
			"alternative_cname_dnssec": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The alternative CNAME in the DNSSEC-signed zone that points to the record. Empty when no signed alias exists.",
			},
			"active": {
				Type:             schema.TypeBool,
				Optional:         true,
				Default:          true,
				DiffSuppressFunc: suppressUnlessProxiedRecordType,
				Description:      "Define wether this subdomain should be protected by Myra or not.",
			},
			"paused": {
				Type:             schema.TypeBool,
				Optional:         true,
				Computed:         true,
				DiffSuppressFunc: suppressUnlessProxiedRecordType,
				Description:      "Define whether the subdomain of this DNS record is paused. Only used for `A`, `AAAA` and `CNAME` records, every other record type reports `false`. Without the attribute the record keeps the value it has.",
			},
			"enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Define wether this DNS record is enabled or not.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "A comment to describe this DNS record.",
			},
			"value": {
				Type:     schema.TypeString,
				Required: true,
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return dnsRecordValuesEqual(d.Get("record_type").(string), old, new)
				},
				Description: "Depends on the record type. Typically an IPv4/6 address or a domain entry. The trailing dot of a host name is optional for `CNAME`, `MX`, `NS`, `SRV` and `PTR` records.",
			},
			"priority": {
				Type:         schema.TypeInt,
				Optional:     true,
				Description:  "Priority of MX records.",
				ValidateFunc: validation.IntBetween(0, math.MaxUint16),
			},
			"port": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "Port for SRV records.",
			},
			"weight": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "Weight for SRV records.",
			},
			"caa_tag": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Tag value for `CAA` records. Available values are `issue`, `issuewild`, `issuemail`, `issuevmc`, `iodef`, `contactemail` and `contactphone`.",
			},
			"caa_flags": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "Flags value for `CAA` records.",
			},
			"encryption": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "Encryption for `DS` records. Available values are `3` (DSA/SHA1), `5` (RSA/SHA1), `6` (DSA-NSEC3-SHA1), `7` (RSASHA1-NSEC3-SHA1), `8` (RSA/SHA-256), `10` (RSA/SHA-512), `12` (GOST R 35.10-2001), `13` (ECDSA-P256/SHA256), `14` (ECDSA-P384/SHA384), `15` (ED25519) and `16` (ED448).",
			},
			"hash_type": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "Hash type for `DS` records. Available values are `1` (SHA-1), `2` (SHA-256), `3` (GOST R 34.11-94) and `4` (SHA-384).",
			},
			"identificationnumber": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "ID (key tag) for `DS` records.",
			},
			"upstream_options": {
				Type:     schema.TypeList,
				MaxItems: 1,
				Optional: true,
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					oldUpstream, newUpstream := d.GetChange("upstream_options.0")

					uoOld, _ := oldUpstream.(map[string]any)
					uoNew, _ := newUpstream.(map[string]any)

					maxFailsOld, maxFailsOk := uoOld["max_fails"].(int)
					weighOld, weightOk := uoOld["weight"].(int)

					return maxFailsOk && maxFailsOld == uoNew["max_fails"].(int) &&
						weightOk && weighOld == uoNew["weight"].(int) &&
						uoOld["backup"].(bool) == uoNew["backup"].(bool) &&
						uoOld["down"].(bool) == uoNew["down"].(bool) &&
						uoOld["fail_timeout"].(string) == uoNew["fail_timeout"].(string)
				},
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"upstream_id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the upstream configuration.",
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
						"backup": {
							Type:        schema.TypeBool,
							Optional:    true,
							Default:     false,
							Description: "Marks the server as a backup server. It will be used when the primary servers are unavailable. Cannot be used in combination with \"Preserve client IP on the same upstream\".",
						},
						"down": {
							Type:        schema.TypeBool,
							Optional:    true,
							Default:     false,
							Description: "Marks the server as unavailable.",
						},
						"fail_timeout": {
							Type:             schema.TypeString,
							Optional:         true,
							Default:          "1",
							DiffSuppressFunc: suppressEqualFailTimeout,
							Description:      "Double usage: 1. Time period in which the max_fails must occur until the upstream is deactivated. 2. Time period the upstream is deactivated until it is reactivated. The time during which the specified number of unsuccessful attempts \"Max fails\" to communicate with the server should happen to consider the server unavailable. Also the period of time the server will be considered unavailable. A number of seconds or a number with the unit `s` (seconds), `m` (minutes), `h` (hours) or `d` (days), for example `30`, `30s` or `5m`. The API stores the value in seconds. Default is `1` (one second).",
						},
						"max_fails": {
							Type:        schema.TypeInt,
							Optional:    true,
							Default:     100,
							Description: "The number of unsuccessful attempts to communicate with the server that should happen in the duration set by \"Fail timeout\" to consider the server unavailable. Also the server is considered unavailable for the duration set by \"Fail timeout\". Default is `100`. Setting the value to zero disables the accounting of attempts. What is considered an unsuccessful attempt is defined by the \"Next upstream error handling\".",
						},
						"weight": {
							Type:        schema.TypeInt,
							Optional:    true,
							Default:     1,
							Description: "Weight defines the count of requests a upstream handles before the next upstream is selected.",
						},
					},
				},
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
		CustomizeDiff: customdiff.All(
			checkRecordTypeAndReversedDomain,
			customdiff.ComputedIf("alternative_cname", nameChanged),
			customdiff.ComputedIf("alternative_cname_dnssec", nameChanged),
		),
	}
}

// failTimeoutPattern is the form the API accepts for the fail timeout of the upstream options
var failTimeoutPattern = regexp.MustCompile(`^(\d+)([smhd])?$`)

// failTimeoutSeconds returns the seconds the API stores for a fail timeout: the number,
// multiplied by its unit. A number without a unit counts seconds. ok is false for a value
// that does not have this form or is too large for the API to store.
func failTimeoutSeconds(value string) (seconds int, ok bool) {
	match := failTimeoutPattern.FindStringSubmatch(value)
	if match == nil {
		return 0, false
	}

	number, err := strconv.Atoi(match[1])
	if err != nil {
		return 0, false
	}

	factor := 1
	switch match[2] {
	case "m":
		factor = 60
	case "h":
		factor = 3600
	case "d":
		factor = 86400
	}

	// The API stores the seconds as a 32 bit integer. A larger duration is refused there and
	// must not wrap around into one that equals a stored value.
	if number > math.MaxInt32/factor {
		return 0, false
	}
	return number * factor, true
}

// suppressEqualFailTimeout drops the planned change between two fail timeouts of the same
// duration. The API answers with the seconds, whatever unit the value was sent with.
func suppressEqualFailTimeout(k string, old string, new string, d *schema.ResourceData) bool {
	oldSeconds, oldOK := failTimeoutSeconds(old)
	newSeconds, newOK := failTimeoutSeconds(new)

	return oldOK && newOK && oldSeconds == newSeconds
}

// proxiedRecordTypes are the record types the active and the paused flag have an effect for.
// The API treats the two flags differently for every other record type:
//   - active: the API takes the submitted value over for the types listed here only.
//   - paused: the API stores the submitted value for every record type. Its answers hold the
//     stored value for the types listed here only, for every other type they hold false.
//
// The provider plans no change of either flag for another type (suppressUnlessProxiedRecordType)
// and does not send paused for it (buildDNSRecord). The resource and the DNS records data
// source report what the API answers, so paused is false for every other type.
var proxiedRecordTypes = []string{"A", "AAAA", "CNAME"}

// suppressUnlessProxiedRecordType drops the planned change of the active or the paused flag
// of a record whose type is not listed in proxiedRecordTypes
func suppressUnlessProxiedRecordType(k string, old string, new string, d *schema.ResourceData) bool {
	rt, ok := d.GetOk("record_type")
	if !ok {
		return false
	}

	return !StringInSlice(rt.(string), proxiedRecordTypes)
}

// trailingDotRecordTypes are the record types whose value is a host name. The API decides on
// the trailing dot of such a value itself, whether it was sent with the dot or without.
var trailingDotRecordTypes = []string{"CNAME", "MX", "NS", "SRV", "PTR"}

// dnsRecordValuesEqual reports whether two values of a record of the passed type are the
// same value for the API. For the types listed in trailingDotRecordTypes the trailing dot
// makes no difference. An empty value is equal to itself only: "." is a value of its own.
func dnsRecordValuesEqual(recordType, oldValue, newValue string) bool {
	if oldValue == newValue {
		return true
	}

	if oldValue == "" || newValue == "" || !StringInSlice(recordType, trailingDotRecordTypes) {
		return false
	}

	return myrasec.RemoveTrailingDot(oldValue) == myrasec.RemoveTrailingDot(newValue)
}

// dnsRecordNamesEqual reports whether two record names address the same record, ignoring case,
// trailing dots and a name given relative to its domain
func dnsRecordNamesEqual(oldName, newName, domainName string) bool {
	oldName = strings.ToLower(myrasec.RemoveTrailingDot(oldName))
	newName = strings.ToLower(myrasec.RemoveTrailingDot(newName))
	domainName = strings.ToLower(myrasec.RemoveTrailingDot(domainName))

	return oldName == newName || oldName == fmt.Sprintf("%s.%s", newName, domainName)
}

// nameChanged reports whether the record name really changes, which also changes its server-generated aliases
func nameChanged(ctx context.Context, d *schema.ResourceDiff, meta any) bool {
	oldName, newName := d.GetChange("name")

	return !dnsRecordNamesEqual(oldName.(string), newName.(string), d.Get("domain_name").(string))
}

// checkRecordTypeAndReversedDomain checks the value and the type of a record in the plan. A
// value that comes from a resource of the same run is not known in the plan and the plugin SDK
// reads it as an empty string: a check that needs such a value waits for the apply, which
// plans the record again once the value is known and runs the checks then.
func checkRecordTypeAndReversedDomain(ctx context.Context, d *schema.ResourceDiff, meta any) error {
	if !d.NewValueKnown("record_type") {
		return nil
	}
	recordType := d.Get("record_type").(string)

	if d.NewValueKnown("value") {
		value := d.Get("value").(string)
		if err := validateIpAddress(recordType, value); err != nil {
			return err
		}
		if err := validateNonIpAddress(recordType, value); err != nil {
			return err
		}
		if err := validateMxValue(recordType, value); err != nil {
			return err
		}
	}

	if !d.NewValueKnown("domain_name") {
		return nil
	}
	domain, _ := findDomainByDomainName(meta, d.Get("domain_name").(string))
	if domain == nil {
		return nil
	}

	if (!domain.Reversed && recordType == "PTR") || (domain.Reversed && recordType != "PTR") {
		return fmt.Errorf("PTR records are possible only for reversed domains. Reversed domains can only have PTR records")
	}

	return nil
}

func validateIpAddress(recordType string, ip string) error {
	if recordType != "A" && recordType != "AAAA" {
		return nil
	}

	ipAddress := net.ParseIP(ip)
	if ipAddress == nil {
		return fmt.Errorf("%s is not a valid ip address", ip)
	}

	if recordType == "A" && ipAddress.To4() == nil {
		return fmt.Errorf("%s is not a valid IPv4 address", ip)
	}

	if recordType == "AAAA" && ipAddress.To4() != nil {
		return fmt.Errorf("%s is not a valid IPv6 address", ip)
	}

	return nil
}

func validateNonIpAddress(recordType string, value string) error {
	if recordType != "NS" && recordType != "CNAME" {
		return nil
	}

	ip := net.ParseIP(value)
	if ip != nil {
		return fmt.Errorf("%s looks like an ip address, which is not allowed here", value)
	}

	return nil
}

func validateMxValue(recordType string, value string) error {
	if recordType != "MX" {
		return nil
	}

	m, err := regexp.Match(`^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])*\.?$`, []byte(value))
	if err != nil {
		return err
	}
	if !m {
		return fmt.Errorf("%s is not a valid value for this DNS record type %s", value, recordType)
	}

	return nil
}

// resourceMyrasecDNSRecordCreate ...
func resourceMyrasecDNSRecordCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	record, err := buildDNSRecord(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building DNS record",
			Detail:   formatError(err),
		})
		return diags
	}

	domainName := d.Get("domain_name").(string)

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	// The lists of the DNS records show the domain without the new record
	defer forgetRefreshLists(meta)

	resp, err := client.CreateDNSRecordContext(untiedWrite(ctx), record, domainID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating DNS record",
			Detail:   formatError(err),
		})
		return diags
	}

	if resp.ID <= 0 {
		return diag.Errorf("API returned a DNS record without a positive ID")
	}

	d.SetId(fmt.Sprintf("%d", resp.ID))
	diags = readDNSRecord(ctx, d, meta, false)
	if !diags.HasError() && d.Id() == "" {
		// The request created the record although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created DNS record %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecDNSRecordRead is the read of a refresh. It takes the record from the list of
// the DNS records of its domain where that saves the request for the record, see
// listedDNSRecord.
func resourceMyrasecDNSRecordRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return readDNSRecord(ctx, d, meta, true)
}

// resourceMyrasecDNSRecordReadByID reads the record by its ID. It is the read of an import,
// which looked the record up by its ID a moment before.
func resourceMyrasecDNSRecordReadByID(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return readDNSRecord(ctx, d, meta, false)
}

// readDNSRecord reads the record into the state. With listed it asks the list of the DNS
// records of the domain first. A record the list does not show is read by ID, as without
// listed: only that read says that a record is gone.
func readDNSRecord(ctx context.Context, d *schema.ResourceData, meta any, listed bool) diag.Diagnostics {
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
	recordID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing DNS record ID",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	var record *myrasec.DNSRecord
	if listed {
		record = listedDNSRecord(ctx, meta, domainID, recordID)
	}
	if record == nil {
		record, diags = findDNSRecord(recordID, meta, domainID)
		if diags.HasError() {
			return diags
		}
	}

	if record == nil {
		d.SetId("")
		return nil
	}

	setDNSRecordData(d, record, domainName, domainID)

	return diags
}

// resourceMyrasecDNSRecordUpdate ...
func resourceMyrasecDNSRecordUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	// The subdomain of the record can go with it, see forgetDomainLookups.
	defer forgetDomainLookups(meta, domainLookupBySubdomainName)
	defer forgetRefreshLists(meta)

	var diags diag.Diagnostics

	recordID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing record id",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating DNS record: %v", recordID)

	record, err := buildDNSRecord(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building DNS record",
			Detail:   formatError(err),
		})
		return diags
	}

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

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	record, err = client.UpdateDNSRecordContext(untiedWrite(ctx), record, domainID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating DNS record",
			Detail:   formatError(err),
		})
		return diags
	}

	setDNSRecordData(d, record, domainName, domainID)

	return diags
}

// resourceMyrasecDNSRecordDelete ...
func resourceMyrasecDNSRecordDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	// The subdomain of the record can go with it, see forgetDomainLookups.
	defer forgetDomainLookups(meta, domainLookupBySubdomainName)
	defer forgetRefreshLists(meta)

	var diags diag.Diagnostics

	recordID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing record id",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting DNS record: %v", recordID)

	domainName := storedString(d, "domain_name")
	if domainName == "" {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[domain_name] is not set")),
		})
		return diags
	}

	domainID, domainDiag := findDomainIDByDomainName(d, meta, domainName)
	if domainDiag.HasError() {
		return domainDiag
	}

	// The API takes the record from the route and reads nothing of the request body.
	_, err = client.DeleteDNSRecordContext(untiedWrite(ctx), &myrasec.DNSRecord{ID: recordID}, domainID)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting DNS record",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecDNSRecordImport ...
func resourceMyrasecDNSRecordImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	domainName, recordID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing DNS record ID: [%s]", err.Error())
	}

	domainID, diags := findDomainIDByDomainName(d, meta, domainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}

	record, diags := findDNSRecord(recordID, meta, domainID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if record == nil {
		return nil, fmt.Errorf("unable to find DNS record for domain [%s] with ID = [%d]", domainName, recordID)
	}

	d.SetId(strconv.Itoa(recordID))
	d.Set("record_id", record.ID)
	d.Set("domain_name", domainName)

	return finishImport(ctx, d, meta, resourceMyrasecDNSRecordReadByID)
}

// buildDNSRecord ...
func buildDNSRecord(d *schema.ResourceData) (*myrasec.DNSRecord, error) {
	record := &myrasec.DNSRecord{
		Name:                 d.Get("name").(string),
		Value:                d.Get("value").(string),
		RecordType:           d.Get("record_type").(string),
		TTL:                  d.Get("ttl").(int),
		AlternativeCNAME:     d.Get("alternative_cname").(string),
		Active:               d.Get("active").(bool),
		Enabled:              d.Get("enabled").(bool),
		Priority:             d.Get("priority").(int),
		Port:                 d.Get("port").(int),
		Comment:              d.Get("comment").(string),
		Weight:               d.Get("weight").(int),
		CAATag:               d.Get("caa_tag").(string),
		CAAFlags:             d.Get("caa_flags").(int),
		Encryption:           d.Get("encryption").(int),
		HashType:             d.Get("hash_type").(int),
		IdentificationNumber: d.Get("identificationnumber").(int),
	}

	// The API stores paused for every record type and reports the stored value for these
	// types only, see proxiedRecordTypes. A value sent for another type would be stored
	// without an answer of the API that shows it, so it is left out.
	if StringInSlice(record.RecordType, proxiedRecordTypes) {
		record.Paused = d.Get("paused").(bool)
	}

	if d.Get("record_id").(int) > 0 {
		record.ID = d.Get("record_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			record.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	record.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	record.Modified = modified

	options, ok := d.GetOk("upstream_options")
	if !ok {
		return record, nil
	}

	for _, upstream := range options.([]any) {
		opts, err := buildUpstreamOptions(upstream)
		if err != nil {
			return nil, err
		}

		record.UpstreamOptions = opts
	}

	return record, nil
}

// buildUpstreamOptions ...
func buildUpstreamOptions(upstream any) (*myrasec.UpstreamOptions, error) {
	options := &myrasec.UpstreamOptions{}

	for key, val := range upstream.(map[string]any) {
		switch key {
		case "upstream_id":
			options.ID = val.(int)
		case "modified":
			modified, err := types.ParseDate(val.(string))
			if err != nil {
				return nil, err
			}
			options.Modified = modified
		case "created":
			created, err := types.ParseDate(val.(string))
			if err != nil {
				return nil, err
			}
			options.Created = created
		case "backup":
			options.Backup = val.(bool)
		case "down":
			options.Down = val.(bool)
		case "fail_timeout":
			options.FailTimeout = val.(string)
		case "max_fails":
			options.MaxFails = val.(int)
		case "weight":
			options.Weight = val.(int)
		}
	}

	return options, nil
}

// listedDNSRecord returns the record from the list of the DNS records of its domain, see
// listedRow. nil says nothing about the record, the caller then reads it by ID. The list is
// not ordered: the endpoint orders the records by their type and their ID.
func listedDNSRecord(ctx context.Context, meta any, domainID int, recordID int) *myrasec.DNSRecord {
	client, _ := meta.(*myrasec.API)

	return listedRow(ctx, meta, fmt.Sprintf("dns-records/%d", domainID), recordID, false, func(row myrasec.DNSRecord) int { return row.ID },
		func(ctx context.Context, params map[string]string) ([]myrasec.DNSRecord, error) {
			return client.ListDNSRecordsContext(ctx, domainID, params)
		})
}

// findDNSRecord ...
func findDNSRecord(recordID int, meta any, domainID int) (*myrasec.DNSRecord, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	r, err := client.GetDNSRecord(domainID, recordID)
	if err != nil {
		return nil, lookupDiagnostics("DNS record", recordID, err)
	}
	if r != nil {
		return r, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find DNS record",
		Detail:   fmt.Sprintf("Unable to find DNS record with ID = [%d]", recordID),
	})
	return nil, diags
}

// setDNSRecordData ...
func setDNSRecordData(d *schema.ResourceData, record *myrasec.DNSRecord, domainName string, domainID int) {
	d.SetId(strconv.Itoa(record.ID))
	d.Set("record_id", record.ID)
	d.Set("name", record.Name)

	if record.RecordType == "PTR" {
		d.Set("value", myrasec.RemoveTrailingDot(record.Value))
	} else {
		d.Set("value", record.Value)
	}

	d.Set("record_type", record.RecordType)
	d.Set("ttl", record.TTL)
	d.Set("alternative_cname", record.AlternativeCNAME)
	d.Set("alternative_cname_dnssec", record.AlternativeCNAMEDNSSEC)
	d.Set("active", record.Active)
	d.Set("paused", record.Paused)
	d.Set("enabled", record.Enabled)
	d.Set("priority", record.Priority)
	d.Set("port", record.Port)
	d.Set("created", formatDateTime(record.Created))
	d.Set("modified", formatDateTime(record.Modified))
	d.Set("comment", record.Comment)
	d.Set("weight", record.Weight)
	d.Set("caa_tag", record.CAATag)
	d.Set("caa_flags", record.CAAFlags)
	d.Set("encryption", record.Encryption)
	d.Set("hash_type", record.HashType)
	d.Set("identificationnumber", record.IdentificationNumber)
	d.Set("domain_name", domainName)
	d.Set("domain_id", domainID)

	if record.UpstreamOptions != nil && record.UpstreamOptions.ID > 0 {
		d.Set("upstream_options", []map[string]any{
			{
				"upstream_id":  record.UpstreamOptions.ID,
				"created":      formatDateTime(record.UpstreamOptions.Created),
				"modified":     formatDateTime(record.UpstreamOptions.Modified),
				"backup":       record.UpstreamOptions.Backup,
				"down":         record.UpstreamOptions.Down,
				"fail_timeout": record.UpstreamOptions.FailTimeout,
				"max_fails":    record.UpstreamOptions.MaxFails,
				"weight":       record.UpstreamOptions.Weight,
			},
		})
	}
}
