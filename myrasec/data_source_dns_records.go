package myrasec

// myrasec "github.com/Myra-Security-GmbH/myrasec-go"

import (
	"context"
	"log"
	"regexp"
	"slices"
	"strconv"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceMyrasecDNSRecords ...
func dataSourceMyrasecDNSRecords() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceMyrasecDNSRecordsRead,
		Schema: map[string]*schema.Schema{
			"filter": {
				Type:     schema.TypeList,
				Required: true,
				MaxItems: 1,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"domain_name": {
							Type:     schema.TypeString,
							Required: true,
						},
						"name": {
							Type:     schema.TypeString,
							Optional: true,
							Default:  "",
						},
						"match": {
							Type:     schema.TypeString,
							Optional: true,
						},
					},
				},
			},
			"records": {
				Type:     schema.TypeList,
				Computed: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"modified": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"created": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"name": {
							Type:     schema.TypeString,
							Computed: true,
						},

						"ttl": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"record_type": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"alternative_cname": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"alternative_cname_dnssec": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"active": {
							Type:     schema.TypeBool,
							Computed: true,
						},
						"paused": {
							Type:     schema.TypeBool,
							Computed: true,
						},
						"enabled": {
							Type:     schema.TypeBool,
							Computed: true,
						},
						"comment": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"value": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"priority": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"port": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"weight": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"caa_tag": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"caa_flags": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"encryption": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"hash_type": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"identificationnumber": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"endpoints_ipv4": {
							Type:        schema.TypeList,
							Computed:    true,
							Description: "Myra IPv4 addresses the record is served from while it is protected, sorted.",
							Elem:        &schema.Schema{Type: schema.TypeString},
						},
						"endpoints_ipv6": {
							Type:        schema.TypeList,
							Computed:    true,
							Description: "Myra IPv6 addresses the record is served from while it is protected, sorted.",
							Elem:        &schema.Schema{Type: schema.TypeString},
						},
						"upstream_options": {
							Type:     schema.TypeList,
							Computed: true,
							Elem: &schema.Resource{
								Schema: map[string]*schema.Schema{
									"upstream_id": {
										Type:     schema.TypeInt,
										Computed: true,
									},
									"modified": {
										Type:     schema.TypeString,
										Computed: true,
									},
									"created": {
										Type:     schema.TypeString,
										Computed: true,
									},
									"backup": {
										Type:     schema.TypeBool,
										Computed: true,
									},
									"down": {
										Type:     schema.TypeBool,
										Computed: true,
									},
									"fail_timeout": {
										Type:     schema.TypeString,
										Computed: true,
									},
									"max_fails": {
										Type:     schema.TypeInt,
										Computed: true,
									},
									"weight": {
										Type:     schema.TypeInt,
										Computed: true,
									},
								},
							},
						},
					},
				},
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(30 * time.Second),
		},
	}
}

// dataSourceMyrasecDNSRecordsRead ...
func dataSourceMyrasecDNSRecordsRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	f := prepareDNSRecordFilter(d.Get("filter"))
	if f == nil {
		f = &recordFilter{}
	}

	params := map[string]string{
		"loadbalancer": "true",
	}

	if f.regex == nil && len(f.name) > 0 {
		params["search"] = f.name
	}

	records, diags := listDnsRecords(meta, f.domainName, params)
	if diags.HasError() {
		return diags
	}

	recordData := make([]any, 0)

	for _, r := range records {

		if f.regex != nil && !f.regex.MatchString(r.Name) {
			continue
		}

		var created string
		if r.Created != nil {
			created = r.Created.Format(time.RFC3339)
		}

		var modified string
		if r.Created != nil {
			modified = r.Modified.Format(time.RFC3339)
		}

		data := map[string]any{
			"id":                       r.ID,
			"created":                  created,
			"modified":                 modified,
			"name":                     r.Name,
			"record_type":              r.RecordType,
			"value":                    r.Value,
			"ttl":                      r.TTL,
			"alternative_cname":        r.AlternativeCNAME,
			"alternative_cname_dnssec": r.AlternativeCNAMEDNSSEC,
			"active":                   r.Active,
			"paused":                   r.Paused,
			"enabled":                  r.Enabled,
			"priority":                 r.Priority,
			"port":                     r.Port,
			"comment":                  r.Comment,
			"weight":                   r.Weight,
			"caa_tag":                  r.CAATag,
			"caa_flags":                r.CAAFlags,
			"encryption":               r.Encryption,
			"hash_type":                r.HashType,
			"identificationnumber":     r.IdentificationNumber,
			"endpoints_ipv4":           sortedEndpoints(r.Endpoints["ipv4"]),
			"endpoints_ipv6":           sortedEndpoints(r.Endpoints["ipv6"]),
		}

		if r.UpstreamOptions != nil && r.UpstreamOptions.ID != 0 {

			var upstreamCreated string
			if r.Created != nil {
				upstreamCreated = r.UpstreamOptions.Created.Format(time.RFC3339)
			}

			var upstreamModified string
			if r.Created != nil {
				upstreamModified = r.UpstreamOptions.Modified.Format(time.RFC3339)
			}

			data["upstream_options"] = []map[string]any{
				{
					"upstream_id":  r.UpstreamOptions.ID,
					"created":      upstreamCreated,
					"modified":     upstreamModified,
					"backup":       r.UpstreamOptions.Backup,
					"down":         r.UpstreamOptions.Down,
					"fail_timeout": r.UpstreamOptions.FailTimeout,
					"max_fails":    r.UpstreamOptions.MaxFails,
					"weight":       r.UpstreamOptions.Weight,
				},
			}
		}

		recordData = append(recordData, data)
	}

	if err := d.Set("records", recordData); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return nil
}

// prepareDNSRecordFilter fetches the panic that can happen in parseDNSRecordFilter
func prepareDNSRecordFilter(d any) *recordFilter {
	defer func() {
		if r := recover(); r != nil {
			log.Println("[DEBUG] recovered in prepareDNSRecordFilter", r)
		}
	}()

	return parseDNSRecordFilter(d)
}

// parseDNSRecordFilter converts the filter data to a recordFilter struct
func parseDNSRecordFilter(d any) *recordFilter {
	cfg := d.([]any)
	f := &recordFilter{}

	m := cfg[0].(map[string]any)

	domainName, ok := m["domain_name"]
	if ok {
		f.domainName = domainName.(string)
	}

	name, ok := m["name"]
	if ok {
		f.name = name.(string)
	}

	match, ok := m["match"]
	if ok {
		regex, err := regexp.Compile(match.(string))
		if err != nil {
			log.Println("[WARN] The passed regex is not valid", err.Error())

			return f
		}

		if len(regex.String()) > 0 {
			f.regex = regex
		}
	}

	return f
}

// listDnsRecords ...
func listDnsRecords(meta any, domainName string, params map[string]string) ([]myrasec.DNSRecord, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	domain, err := client.FetchDomain(domainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching domain for given domain name",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	records, err := listPages(params, func(row myrasec.DNSRecord) int { return row.ID }, func(params map[string]string) ([]myrasec.DNSRecord, error) {
		return client.ListDNSRecords(domain.ID, params)
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching DNS records",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return records, diags
}

// recordFilter struct ...
type recordFilter struct {
	domainName string
	name       string
	regex      *regexp.Regexp
}

// sortedEndpoints returns a sorted copy of the passed addresses. The API does not return
// them in a fixed order, which would show up as a change in everything built from the list.
func sortedEndpoints(addresses []string) []string {
	sorted := slices.Clone(addresses)
	slices.Sort(sorted)
	return sorted
}
