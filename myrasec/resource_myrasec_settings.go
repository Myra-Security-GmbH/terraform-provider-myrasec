package myrasec

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const (
	ClientMaxBodySize = 5120
)

var diffieHellmanExchangeValues = []int{1024, 2048, 4096}
var proxyReadTimeoutValues = []int{1, 2, 5, 10, 15, 30, 45, 60, 120, 180, 300, 600, 1200, 2400, 3600, 7200}

// resourceMyrasecSettings ...
func resourceMyrasecSettings() *schema.Resource {
	r := &schema.Resource{
		SchemaVersion: 1,
		CreateContext: resourceMyrasecSettingsCreate,
		ReadContext:   resourceMyrasecSettingsRead,
		UpdateContext: resourceMyrasecSettingsUpdate,
		DeleteContext: resourceMyrasecSettingsDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"subdomain_name": {
				Type:     schema.TypeString,
				Required: true,
				// The settings of another subdomain are another object: the old level has to
				// be reset and the domain of the new one looked up.
				ForceNew: true,
				StateFunc: func(i any) string {
					name := i.(string)
					if myrasec.IsGeneralDomainName(name) {
						return name
					}
					return strings.ToLower(name)
				},
				// Another spelling of the same name must not replace the resource: the
				// destroy would reset the settings that are in use. The state function
				// leaves the case of ALL-<id> as it is, so the case is ignored here.
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return strings.EqualFold(myrasec.RemoveTrailingDot(old), myrasec.RemoveTrailingDot(new))
				},
				Description: "The Subdomain for the Settings. A change replaces the resource.",
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain Id for subdomain.",
			},
			"access_log": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Activate separated access log",
			},
			"antibot_post_flood": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Detection of POST floods by using a JavaScript based puzzle.",
			},
			"antibot_post_flood_threshold": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "This parameter determines the frequency how often the puzzle has to be solved. The higher the value the less likely the puzzle needs to be solved.",
			},
			"antibot_proof_of_work": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Detection of valid clients by using a JavaScript based puzzle.",
			},
			"antibot_proof_of_work_threshold": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "This parameter determines the frequency how often the puzzle has to be solved. The higher the value the less likely the puzzle needs to be solved.",
			},
			"balancing_method": {
				Type:         schema.TypeString,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.StringInSlice([]string{"round_robin", "ip_hash", "least_conn", "cookie_based"}, false),
				Description:  "Specifies with which method requests are balanced between upstream servers.",
			},
			"block_not_whitelisted": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Block all IPs, which are not whitelisted.",
			},
			"block_tor_network": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Block traffic from the TOR network.",
			},
			"bot_block_ai_category": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Block bots of the AI category, for example crawlers of AI companies.",
			},
			"bot_calc_fingerprint": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Calculate a client fingerprint for the bot detection.",
			},
			"bot_customer_regex_0": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "First customer defined regular expression used to identify bots.",
			},
			"bot_customer_regex_1": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Second customer defined regular expression used to identify bots.",
			},
			"bot_customer_regex_2": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Third customer defined regular expression used to identify bots.",
			},
			"bot_external_session_id": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Name of the external session identifier, for example a cookie, used to correlate the requests of a client.",
			},
			"cache_enabled": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Turn caching on or off.",
			},
			"cache_revalidate": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Enable stale cache item revalidation.",
			},
			"cdn": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Deprecated:  "This setting has no effect anymore.",
				Description: "Use subdomain as Content Delivery Node (CDN).",
			},
			"client_max_body_size": {
				Type:         schema.TypeInt,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.IntBetween(0, ClientMaxBodySize),
				Description:  fmt.Sprintf("Sets the maximum allowed size of the client request body, specified in the “Content-Length” request header field. Maximum %d MB.", ClientMaxBodySize),
			},
			"cookie_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Specifies the cookie name when balancing_method is cookie_based",
			},
			"diffie_hellman_exchange": {
				Type:         schema.TypeInt,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.IntInSlice(diffieHellmanExchangeValues),
				Description:  "The Diffie-Hellman key exchange parameter length.",
			},
			"disable_forwarded_for": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Disable the forwarded for replacement.",
			},
			"enable_origin_sni": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Enable or disable origin SNI.",
			},
			"enforce_cache_ttl": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Enforce using given cache TTL settings instead of origin cache information. This will set the Cache-Control header max-age to the given TTL.",
			},
			"forwarded_for_replacement": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Set your own X-Forwarded-For header.",
			},
			"host_header": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Proxy host header",
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return old == "$myra_host" && new == ""
				},
			},
			"hsts": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "HSTS Strict Transport Security (HSTS).",
			},
			"hsts_include_subdomains": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "HSTS includeSubDomains directive.",
			},
			"hsts_max_age": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "HSTS max-age.",
			},
			"hsts_preload": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "HSTS preload directive.",
			},
			"http_origin_port": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "Allows to set a port for communication with origin via HTTP.",
			},
			"ignore_nocache": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "If activated, no-cache headers (Cache-Control: [private|no-store|no-cache]) will be ignored.",
			},
			"image_optimization": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Optimization of images.",
			},
			"ip_lock": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Prevent accidental IP address changes if activated. This setting is only available on 'domain level' (general domain settings).",
			},
			"ipv6_active": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Allow connections via IPv6 to your systems.",
			},
			"limit_allowed_http_method": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Not selected HTTP methods will be blocked.",
			},
			"limit_tls_version": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Only selected TLS versions will be used.",
			},
			"log_format": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Use a different log format.",
			},
			"monitoring_alert_threshold": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "Errors per minute that must occur until a report is sent.",
			},
			"monitoring_contact_email": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Email addresses, to which monitoring emails should be send. Multiple addresses are separated with a space.",
			},
			"monitoring_send_alert": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Enables / disables the upstream error reporting.",
			},
			"myra_ssl_certificate": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Authentication to the origin. An SSL Certificate (and chain) to be used to make requests on the origin. An unmanaged certificate/key pair is not imported during refresh; see myra_ssl_certificate_key for pair management rules.",
			},
			"myra_ssl_certificate_key": {
				Sensitive: true,
				Type:      schema.TypeSet,
				Required:  false,
				Optional:  true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Private keys are not read back from the API. Configured keys are stored in Terraform state. Removing a managed certificate/key pair restores inheritance; [] creates an empty override. Remote key drift cannot be detected.",
			},
			"myra_ssl_header": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Activates the X-Myra-SSL Header.",
			},
			"next_upstream": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Specifies the error that mark the current upstream as \"down\".",
			},
			"only_https": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Shall the origin server always be requested via HTTPS?",
			},
			"origin_connection_header": {
				Type:         schema.TypeString,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.StringInSlice([]string{"none", "close", "upgrade"}, false),
				Description:  "Connection header.",
			},
			"proxy_cache_bypass": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Name of the cookie which forces Myra to deliver the response not from cache.",
			},
			"proxy_cache_stale": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Determines in which cases a stale cached response can be used when an error occurs.",
			},
			"proxy_connect_timeout": {
				Type:         schema.TypeInt,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.IntInSlice([]int{1, 2, 3, 5, 10, 15, 30, 45, 60}),
				Description:  "Timeout for establishing a connection to the upstream server.",
			},
			"proxy_host_header": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Proxy host header",
				Deprecated:  "Please use `host_header` instead",
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return old == "$myra_host" && new == ""
				},
			},
			"proxy_read_timeout": {
				Type:         schema.TypeInt,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.IntInSlice(proxyReadTimeoutValues),
				Description:  "Timeout for reading the upstream response.",
			},
			"request_limit_block": {
				Type:         schema.TypeString,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.StringInSlice([]string{"CAPTCHA", "HTTP429", "no"}, false),
				Description:  "Show CAPTCHA after exceeding the configured request limit.",
			},
			"request_limit_level": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "Sets how many requests are allowed from an IP per minute.",
			},
			"request_limit_report": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "If activated, an email will be send containing blocked ip addresses that exceeded the configured request limit.",
			},
			"request_limit_report_email": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Email addresses, to which request limit emails should be send. Multiple addresses are separated with a space.",
			},
			"rewrite": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Enable the JavaScript optimization.",
			},
			"source_protocol": {
				Type:         schema.TypeString,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.StringInSlice([]string{"same", "http", "https"}, false),
				Description:  "Protocol to query the origin server.",
			},
			"spdy": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Activates the SPDY protocol.",
			},
			"ssl_client_verify": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Enables verification of client certificates.",
			},
			"ssl_client_certificate": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Specifies a file with trusted CA certificates in the PEM format used to verify client certificates.",
			},
			"ssl_client_header_verification": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "The name of the header, which contains the ssl verification status.",
			},
			"ssl_client_header_fingerprint": {
				Type:        schema.TypeString,
				Required:    false,
				Optional:    true,
				Description: "Contains the fingerprint of the certificate, the client used to authenticate itself.",
			},
			"ssl_origin_port": {
				Type:        schema.TypeInt,
				Required:    false,
				Optional:    true,
				Description: "Allows to set a port for communication with origin via SSL.",
			},
			"waf_enable": {
				Type:        schema.TypeBool,
				Required:    false,
				Optional:    true,
				Description: "Enables / disables the Web Application Firewall.",
			},
			"waf_levels_enable": {
				Type:     schema.TypeSet,
				Required: false,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Level of applied WAF rules.",
			},
			"waf_policy": {
				Type:         schema.TypeString,
				Required:     false,
				Optional:     true,
				ValidateFunc: validation.StringInSlice([]string{"allow", "block"}, false),
				Description:  "Default policy for the Web Application Firewall in case of rule error.",
			},
			"available_attributes": {
				Type:     schema.TypeSet,
				Computed: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
			},
		},
		// A settings write is sent alone and waits for its turn, see writeOrder. The wait is
		// part of the operation, so the operation gets more time than a single request.
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(settingsWriteTimeout),
			Update: schema.DefaultTimeout(settingsWriteTimeout),
		},
		CustomizeDiff: resourceCustomizeDiffSettings,
	}
	for name, attribute := range featureSettingsSchema() {
		r.Schema[name] = attribute
	}
	r.StateUpgraders = certificatePairStateUpgraders(r)
	return r
}

// resourceCustomizeDiffSettings
func resourceCustomizeDiffSettings(ctx context.Context, d *schema.ResourceDiff, m any) error {
	availableAttributes := []string{}
	resource := resourceMyrasecSettings()
	if configuredValueUnknown(d, resource.Schema, "domain_id", "subdomain_name") {
		if err := d.SetNewComputed("available_attributes"); err != nil {
			return err
		}
		return validateCookieBasedName(d)
	}
	for name, attr := range resource.Schema {
		if name == "domain_id" || name == "subdomain_name" || name == "available_attributes" {
			continue
		}

		isNullValue := isNullValue(attr, d, name)
		if name == "forwarded_for_replacement" {
			disable, ok := d.GetOk("disable_forwarded_for")
			if ok && disable.(bool) {
				isNullValue = true
			}
		}
		if name == "proxy_host_header" {
			name = "host_header"
		}
		if !isNullValue {
			availableAttributes = append(availableAttributes, name)
		}
	}
	d.SetNew("available_attributes", availableAttributes)

	return validateCookieBasedName(d)
}

// configuredValueUnknown reports whether the configuration sets a setting to a value that is
// known only after apply, for example an attribute of a resource created in the same run. The
// plan reads such a value as empty, so it cannot tell yet whether the setting is in
// available_attributes. A set fixed now would differ from the one the apply plans once the
// value is known, which Terraform refuses as an inconsistent final plan: the set is left to
// the apply then.
//
// The attributes in identity name the level, not a setting: they are never in the set.
func configuredValueUnknown(d *schema.ResourceDiff, attributes map[string]*schema.Schema, identity ...string) bool {
	config := d.GetRawConfig()
	if config.IsNull() || !config.IsKnown() {
		return false
	}
	for name := range attributes {
		if name == "available_attributes" || slices.Contains(identity, name) || !config.Type().HasAttribute(name) {
			continue
		}
		if !config.GetAttr(name).IsWhollyKnown() {
			return true
		}
	}
	return false
}

func isNullValue(t *schema.Schema, d *schema.ResourceDiff, name string) bool {
	// Empty certificate/key overrides are managed values and must remain in state metadata.
	// The same holds for an empty keep_image_metadata: it keeps no metadata, the API stores it
	// and returns it as [].
	if name == settingsCertificate || name == settingsPrivateKey || name == settingsKeepImageMetadata {
		return d.GetRawConfig().GetAttr(name).IsNull()
	}
	isNullValue := false
	switch t.Type {
	case schema.TypeBool:
		isNullValue = d.GetRawConfig().GetAttr(name).IsNull()
	case schema.TypeInt:
		_, ok := d.GetOk(name)
		if !ok {
			isNullValue = d.GetRawConfig().GetAttr(name).IsNull()
		}
	case schema.TypeSet:
		size := len(d.Get(name).(*schema.Set).List())
		isNullValue = size == 0
	case schema.TypeList:
		size := len(d.Get(name).([]any))
		isNullValue = size == 0
	case schema.TypeString:
		value := d.Get(name)
		isNullValue = value == nil || value == ""
	}
	return isNullValue
}

// resourceMyrasecSettingsCreate ...
func resourceMyrasecSettingsCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settings, err := buildSettings(d, false)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building settings",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// A create has no prior state that tells which feature settings the level stores.
	current, err := client.ListSettingsFullContext(ctx, domainID, subDomainName, nil)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching settings",
			Detail:   formatError(err),
		})
		return diags
	}
	resetStoredFeatureSettings(settings, settingsLevel(current, "domain"))

	err = retrySettingsWrite(ctx, "subdomain "+subDomainName, func(ctx context.Context) error {
		_, err := client.UpdateSettingsPartialContext(ctx, settings, domainID, subDomainName)
		return err
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating settings",
			Detail:   formatError(err),
		})
		return diags
	}

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return readSettingsBack(ctx, d, meta, subDomainName)
}

// readSettingsBack reads the settings after they were written. A read that drops the
// resource is an error here: the apply would otherwise end without the settings in the state
// and without a word about it.
func readSettingsBack(ctx context.Context, d *schema.ResourceData, meta any, subDomainName string) diag.Diagnostics {
	diags := resourceMyrasecSettingsRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		return diag.Errorf("settings of subdomain [%s] could not be found during read-back", subDomainName)
	}

	return diags
}

// resourceMyrasecSettingsRead ...
func resourceMyrasecSettingsRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics
	var subDomainName string

	name, ok := d.GetOk("subdomain_name")
	if ok {
		subDomainName = name.(string)
	} else {
		subDomainName = d.Id()
		d.Set("subdomain_name", subDomainName)
	}

	if len(subDomainName) < 4 {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing subdomain name",
			Detail:   formatError(fmt.Errorf("[%s] is not a valid subdomain name", subDomainName)),
		})
		return diags
	}

	domainID, diags := findDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	settings, err := client.ListSettingsFull(domainID, subDomainName, nil)
	if err != nil {
		// The settings are gone with their subdomain or its domain.
		if isNotFoundError(err) {
			d.SetId("")
			return diag.Diagnostics{{
				Severity: diag.Warning,
				Summary:  "Unable to find settings",
				Detail:   fmt.Sprintf("Unable to find the settings of subdomain [%s]", subDomainName),
			}}
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching settings",
			Detail:   formatError(err),
		})
		return diags
	}

	setSettingsData(d, settings, subDomainName, domainID)
	clientMaxBodySize := d.Get("client_max_body_size")

	if clientMaxBodySize.(int) > ClientMaxBodySize {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Warning,
			Summary:  "client_max_body_size for " + subDomainName,
			Detail:   fmt.Sprintf("Value of this setting was set by Myra support to %d MB will now be changed.", clientMaxBodySize.(int)),
		})
	}

	return diags
}

// resourceMyrasecSettingsUpdate ...
func resourceMyrasecSettingsUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settings, err := buildSettings(d, false)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building settings",
			Detail:   formatError(err),
		})
		return diags
	}
	log.Printf("[INFO] Updating settings")

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// A refused update must not store the planned values: with them in the state the next
	// plan would be empty although the API holds none of them. That does not cover the
	// sets, available_attributes included: the SDK takes a set from the plan also when the
	// update failed. The next refresh reads them back.
	d.Partial(true)

	err = retrySettingsWrite(ctx, "subdomain "+subDomainName, func(ctx context.Context) error {
		_, err := client.UpdateSettingsPartialContext(ctx, settings, domainID, subDomainName)
		return err
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating settings",
			Detail:   formatError(err),
		})
		return diags
	}
	d.Partial(false)

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return readSettingsBack(ctx, d, meta, subDomainName)
}

// resourceMyrasecSettingsDelete restores the default setting values
func resourceMyrasecSettingsDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	// The ID is a Unix timestamp after create and update, but the subdomain name after an
	// import. The destroy resets the settings of subdomain_name, so it does not parse the ID.
	log.Printf("[INFO] Deleting settings: %v", d.Id())

	settings, err := buildSettings(d, true)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building settings",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findStoredSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	err = retrySettingsWrite(ctx, "subdomain "+subDomainName, func(ctx context.Context) error {
		_, err := client.UpdateSettingsPartialContext(ctx, settings, domainID, subDomainName)
		return err
	})
	if err != nil {
		// Settings whose subdomain or domain no longer exists have nothing left to reset.
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting settings",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// buildSettings ...
func buildSettings(d *schema.ResourceData, clean bool) (map[string]any, error) {
	settingsMap := make(map[string]any)

	resource := resourceMyrasecSettings()
	for name, attr := range resource.Schema {
		if name == "domain_id" || name == "subdomain_name" || name == "available_attributes" {
			continue
		}
		// Preserve an unmanaged certificate/key pair together.
		if (name == settingsPrivateKey || name == settingsCertificate) && certificatePairUnmanaged(d, clean) {
			continue
		}
		value, ok := d.GetOk(name)
		if !clean {
			ok = !d.GetRawConfig().GetAttr(name).IsNull()
		}
		if name == "host_header" || name == "proxy_host_header" {
			// host_header and its deprecated alias proxy_host_header both target the
			// API's host_header field. Resolving it once after the loop keeps the value
			// independent of the schema map's random iteration order (see hostHeaderValue).
			continue
		}
		if name == "forwarded_for_replacement" {
			disable := d.Get("disable_forwarded_for")
			if disable.(bool) {
				ok = false
			}
		}
		if ok && !clean {
			switch attr.Type {
			case schema.TypeBool:
				settingsMap[name] = settingsBoolValue(name, value.(bool))
			case schema.TypeInt:
				settingsMap[name] = value.(int)
			case schema.TypeString:
				if value.(string) != "" {
					settingsMap[name] = value.(string)
				} else {
					settingsMap[name] = nil
				}
			case schema.TypeList:
				settingsList := []string{}
				for _, item := range value.([]any) {
					settingsList = append(settingsList, item.(string))
				}
				settingsMap[name] = settingsList
			case schema.TypeSet:
				settingsList := []string{}
				for _, v := range value.(*schema.Set).List() {
					settingsList = append(settingsList, v.(string))
				}
				settingsMap[name] = settingsList
			}
		} else {
			settingsMap[name] = nil
		}
	}

	settingsMap["host_header"] = hostHeaderValue(d, clean)
	dropUnstoredFeatureResets(d, settingsMap)

	return settingsMap, nil
}

// hostHeaderValue resolves the shared API host_header field once, independent of the schema
// map iteration order, rather than in the buildSettings loop where the random order let
// host_header and its deprecated alias proxy_host_header clobber each other. A configured
// host_header is sent verbatim (only an empty string maps to null), with the deprecated
// proxy_host_header as a fallback that still omits the "$myra_host" default. It returns nil
// for a delete (clean) payload.
//
// An explicit host_header = "$myra_host" is sent as-is on purpose: null behaves like the
// delete path and removes the subdomain-level value, so the subdomain would inherit the
// parent domain's custom host_header instead of forcing the default the config asked for.
func hostHeaderValue(d *schema.ResourceData, clean bool) any {
	if clean {
		return nil
	}
	if !d.GetRawConfig().GetAttr("host_header").IsNull() {
		if value := d.Get("host_header").(string); value != "" {
			return value
		}
		return nil
	}
	if !d.GetRawConfig().GetAttr("proxy_host_header").IsNull() {
		if value := d.Get("proxy_host_header").(string); value != "" && value != "$myra_host" {
			return value
		}
	}
	return nil
}

// setSettingsData ...
func setSettingsData(d *schema.ResourceData, settingsData any, subDomainName string, domainID int) {
	trackCertificate := certificatePairInState(d)
	replacement := d.Get("forwarded_for_replacement")
	d.Set("subdomain_name", subDomainName)
	d.Set("domain_id", domainID)

	resource := resourceMyrasecSettings().Schema

	// Reset attributes before setting them, retaining the configured private key.
	for name := range resource {
		if name == settingsPrivateKey || name == "domain_id" || name == "subdomain_name" || name == "available_attributes" {
			continue
		}
		d.Set(name, nil)
	}

	allSettings, _ := settingsData.(*map[string]any)
	domainSettings := (*allSettings)["domain"]

	availableAttributes := privateKeyAvailableAttributes(d)
	mapSettings, ok := domainSettings.(map[string]any)
	if ok {
		for k, v := range mapSettings {
			if k == settingsPrivateKey || (k == settingsCertificate && !trackCertificate) {
				continue
			}
			if k == "proxy_host_header" && mapSettings["host_header"] == nil {
				k = "host_header"
			}
			if _, ok := resource[k]; !ok {
				continue
			}
			if malformedSensitiveSetting(resource[k], v) {
				log.Printf("[WARN] Ignoring setting %s from the API: the value is not a string", k)
				// The level stores something, so it stays listed and can be replaced or reset.
				availableAttributes = append(availableAttributes, k)
				continue
			}
			if err := d.Set(k, v); err != nil {
				log.Printf("[WARN] Ignoring setting %s from the API: %v", k, err)
			}
			doAppend := appendAvailableAttributes(v, k, resource)
			if k == settingsCertificate && d.Get(k).(*schema.Set).Len() == 0 {
				doAppend = d.Get("available_attributes").(*schema.Set).Contains(settingsCertificate)
			}
			if doAppend {
				availableAttributes = append(availableAttributes, k)
			}
		}
	}
	d.Set("available_attributes", availableAttributes)
	keepForwardedForReplacement(d, replacement)

	method := d.Get("balancing_method")
	if method != "cookie_based" {
		d.Set("cookie_name", "")
	}
}

// keepForwardedForReplacement keeps the forwarded_for_replacement of the state while the level
// disables the header and stores no replacement. The write resets the replacement then, so the
// API returns none and the configured one would be planned as a change forever. A replacement
// the level does store is read like every other value. A diff suppression hid that before, but
// it decided on disable_forwarded_for, which is unknown in the plan when it comes from another
// resource: the plan of the apply then differed from the first one, which Terraform refuses as
// an inconsistent final plan. Keeping the value plans the configured one in both.
func keepForwardedForReplacement(d *schema.ResourceData, replacement any) {
	if !d.Get("disable_forwarded_for").(bool) || d.Get("forwarded_for_replacement").(string) != "" {
		return
	}
	if err := d.Set("forwarded_for_replacement", replacement); err != nil {
		log.Printf("[WARN] Keeping forwarded_for_replacement failed: %v", err)
	}
}

func appendAvailableAttributes(v any, k string, resource map[string]*schema.Schema) bool {
	append := false

	if _, ok := resource[k]; !ok {
		return append
	}
	if _, ok := v.(bool); ok {
		if _, ok := resource[k]; ok {
			append = true
		}
	}
	if _, ok := v.(int); ok {
		append = true
	}
	if _, ok := v.(float32); ok {
		append = true
	}
	if _, ok := v.(float64); ok {
		append = true
	}
	if _, ok := v.(string); ok && v != "" {
		append = true
	}
	if _, ok := v.([]any); ok {
		append = true
	}

	return append
}

func validateCookieBasedName(d *schema.ResourceDiff) error {
	// A value known only after apply reads as empty here. The apply plans again with it.
	if !d.GetRawConfig().GetAttr("balancing_method").IsWhollyKnown() || !d.GetRawConfig().GetAttr("cookie_name").IsWhollyKnown() {
		return nil
	}
	method := d.Get("balancing_method")
	cookie := d.Get("cookie_name")
	if method == "cookie_based" {
		if cookie == "" {
			return fmt.Errorf("cookie_name is required when balancing_method is cookie_based")
		}
		re := regexp.MustCompile("^[a-zA-Z0-9]*$")
		if !re.MatchString(cookie.(string)) {
			return fmt.Errorf("cookie_name can only contain alphanumeric characters")
		}
	} else if cookie != "" {
		return fmt.Errorf("cookie_name is only allowed when balancing_method is cookie_based")
	}

	return nil
}
