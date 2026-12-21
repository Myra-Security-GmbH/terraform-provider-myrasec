package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecTagSettings
func resourceMyrasecTagSettings() *schema.Resource {
	r := &schema.Resource{
		SchemaVersion: 1,
		CreateContext: resourceMyrasecTagSettingsCreate,
		ReadContext:   resourceMyrasecTagSettingsRead,
		UpdateContext: resourceMyrasecTagSettingsUpdate,
		DeleteContext: resourceMyrasecTagSettingsDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecTagSettingsImport,
		},
		Schema: map[string]*schema.Schema{
			"tag_id": {
				Type:     schema.TypeInt,
				Required: true,
				// The settings of another tag are another object: the old tag has to be reset.
				ForceNew:    true,
				Description: "The tagID for the settings. A change replaces the resource.",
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
				Type:        schema.TypeSet,
				Required:    false,
				Optional:    true,
				Description: "Specifies a file with trusted CA certificates in the PEM format used to verify client certificates.",
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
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
		CustomizeDiff: resourceCustomizeDiffTagSettings,
	}
	for name, attribute := range featureSettingsSchema() {
		r.Schema[name] = attribute
	}
	r.StateUpgraders = certificatePairStateUpgraders(r)
	return r
}

// resourceCustomizeDiffTagSettings
func resourceCustomizeDiffTagSettings(ctx context.Context, d *schema.ResourceDiff, m any) error {
	availableAttributes := []string{}
	resource := resourceMyrasecTagSettings()
	if configuredValueUnknown(d, resource.Schema, "tag_id") {
		if err := d.SetNewComputed("available_attributes"); err != nil {
			return err
		}
		return validateCookieBasedName(d)
	}
	for name, attr := range resource.Schema {
		if name == "tag_id" || name == "available_attributes" {
			continue
		}

		isNullValue := isNullValue(attr, d, name)
		if name == "forwarded_for_replacement" {
			disable, ok := d.GetOk("disable_forwarded_for")
			if ok && disable.(bool) {
				isNullValue = true
			}
		}
		if !isNullValue {
			availableAttributes = append(availableAttributes, name)
		}
	}

	d.SetNew("available_attributes", availableAttributes)

	return validateCookieBasedName(d)
}

// resourceMyrasecTagSettingsCreate
func resourceMyrasecTagSettingsCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settings, err := buildTagSettings(d, false)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building tag settings",
			Detail:   formatError(err),
		})
		return diags
	}

	tagID := d.Get("tag_id").(int)
	tag, err := client.GetTag(tagID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag",
			Detail:   formatError(err),
		})
		return diags
	}

	// A create has no prior state that tells which feature settings the tag stores.
	current, err := client.ListTagSettingsMapContext(ctx, tag.ID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag settings",
			Detail:   formatError(err),
		})
		return diags
	}
	resetStoredFeatureSettings(settings, settingsLevel(current, "settings"))

	err = retrySettingsWrite(ctx, fmt.Sprintf("tag %d", tag.ID), func(ctx context.Context) error {
		_, err := client.UpdateTagSettingsPartialContext(ctx, settings, tag.ID)
		return err
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating tag settings",
			Detail:   formatError(err),
		})
		return diags
	}

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return readTagSettingsBack(ctx, d, meta, tag.ID)
}

// readTagSettingsBack reads the settings of a tag after they were written. A read that
// drops the resource is an error here: the apply would otherwise end without the settings in
// the state and without a word about it.
func readTagSettingsBack(ctx context.Context, d *schema.ResourceData, meta any, tagID int) diag.Diagnostics {
	diags := resourceMyrasecTagSettingsRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		return diag.Errorf("settings of tag %d could not be found during read-back", tagID)
	}

	return diags
}

// resourceMyrasecTagSettingsImport takes the tag from the import ID. The read only knows the
// tag from tag_id: without it the import would read no tag and the first plan would replace
// the resource.
func resourceMyrasecTagSettingsImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return nil, fmt.Errorf("error parsing the tag ID: [%s]", err.Error())
	}
	d.Set("tag_id", ids[0])

	return []*schema.ResourceData{d}, nil
}

// resourceMyrasecTagSettingsRead ...
func resourceMyrasecTagSettingsRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	tagId := d.Get("tag_id")
	settings, err := client.ListTagSettingsMap(tagId.(int))
	if err != nil {
		// The settings are gone with their tag.
		if isNotFoundError(err) {
			d.SetId("")
			return diag.Diagnostics{{
				Severity: diag.Warning,
				Summary:  "Unable to find tag settings",
				Detail:   fmt.Sprintf("Unable to find the settings of tag [%d]", tagId.(int)),
			}}
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag settings",
			Detail:   formatError(err),
		})
		return diags
	}

	setTagSettingsData(d, settings, tagId.(int))

	clientMaxBodySize := d.Get("client_max_body_size")

	if clientMaxBodySize.(int) > ClientMaxBodySize {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Warning,
			Summary:  "client_max_body_size",
			Detail:   fmt.Sprintf("Value of this setting was set by Myra support to %d will now be changed.", clientMaxBodySize.(int)),
		})
	}

	return diags
}

// resourceMyrasecTagSettingsUpdate
func resourceMyrasecTagSettingsUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settings, err := buildTagSettings(d, false)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building tag settings",
			Detail:   formatError(err),
		})
		return diags
	}

	tagID := d.Get("tag_id").(int)
	tag, err := client.GetTag(tagID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag",
			Detail:   formatError(err),
		})
		return diags
	}

	// A refused update must not store the planned values: with them in the state the next
	// plan would be empty although the API holds none of them. That does not cover the
	// sets, available_attributes included: the SDK takes a set from the plan also when the
	// update failed. The next refresh rebuilds available_attributes and resets a refused
	// set the tag does not store.
	d.Partial(true)

	err = retrySettingsWrite(ctx, fmt.Sprintf("tag %d", tag.ID), func(ctx context.Context) error {
		_, err := client.UpdateTagSettingsPartialContext(ctx, settings, tag.ID)
		return err
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating tag settings",
			Detail:   formatError(err),
		})
		return diags
	}
	d.Partial(false)

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return readTagSettingsBack(ctx, d, meta, tag.ID)
}

// resourceMyrasecTagSettingsDelete
func resourceMyrasecTagSettingsDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	// The ID is a Unix timestamp after create and update, but the ID of the tag after an
	// import. The destroy resets the settings of tag_id, so it does not parse the ID.
	log.Printf("[INFO] Deleting tag settings: %v", d.Id())

	settings, err := buildTagSettings(d, true)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building tag settings",
			Detail:   formatError(err),
		})
		return diags
	}

	// Settings whose tag no longer exists have nothing left to reset. The tag can be gone
	// before it is read and before the reset reaches it.
	tagID := d.Get("tag_id").(int)
	tag, err := client.GetTag(tagID)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag for given ID",
			Detail:   formatError(err),
		})
		return diags
	}

	err = retrySettingsWrite(ctx, fmt.Sprintf("tag %d", tag.ID), func(ctx context.Context) error {
		_, err := client.UpdateTagSettingsPartialContext(ctx, settings, tag.ID)
		return err
	})
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting tag settings",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// buildTagSettings ...
func buildTagSettings(d *schema.ResourceData, clean bool) (map[string]any, error) {
	tagSettingsMap := make(map[string]any)

	resource := resourceMyrasecTagSettings()
	for name, attr := range resource.Schema {
		if name == "tag_id" || name == "available_attributes" {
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
		if name == "forwarded_for_replacement" {
			disable := d.Get("disable_forwarded_for")
			if disable.(bool) {
				ok = false
			}
		}
		if ok && !clean {
			switch attr.Type {
			case schema.TypeBool:
				tagSettingsMap[name] = settingsBoolValue(name, value.(bool))
			case schema.TypeInt:
				tagSettingsMap[name] = value.(int)
			case schema.TypeString:
				if value.(string) != "" {
					tagSettingsMap[name] = value.(string)
				} else {
					tagSettingsMap[name] = nil
				}
			case schema.TypeList:
				settingsList := []string{}
				for _, item := range value.([]any) {
					settingsList = append(settingsList, item.(string))
				}
				tagSettingsMap[name] = settingsList
			case schema.TypeSet:
				settingsList := []string{}
				for _, v := range value.(*schema.Set).List() {
					settingsList = append(settingsList, v.(string))
				}
				tagSettingsMap[name] = settingsList
			}
		} else {
			tagSettingsMap[name] = nil
		}
	}
	dropUnstoredFeatureResets(d, tagSettingsMap)

	return tagSettingsMap, nil
}

// setTagSettingsData ...
func setTagSettingsData(d *schema.ResourceData, settingsData any, tagId int) {
	trackCertificate := certificatePairInState(d)
	replacement := d.Get("forwarded_for_replacement")
	d.Set("tag_id", tagId)

	settings, _ := settingsData.(*map[string]any)

	resource := resourceMyrasecSettings().Schema

	// Reset attributes before setting them, retaining the configured private key. The API
	// leaves out what the tag does not store, so a setting that was removed from the tag
	// would otherwise keep its last value in the state. Only attributes that hold a value
	// are reset: resetting the others would turn every set that was never configured from
	// null into an empty set.
	for name := range resourceMyrasecTagSettings().Schema {
		if name == settingsPrivateKey || name == "tag_id" || name == "available_attributes" {
			continue
		}
		if _, ok := d.GetOk(name); ok {
			d.Set(name, nil)
		}
	}

	availableAttributes := privateKeyAvailableAttributes(d)
	for k, v := range (*settings)["settings"].(map[string]any) {
		if k == settingsPrivateKey || (k == settingsCertificate && !trackCertificate) {
			continue
		}
		if malformedSensitiveSetting(resource[k], v) {
			log.Printf("[WARN] Ignoring tag setting %s from the API: the value is not a string", k)
			// The tag stores something, so it stays listed and can be replaced or reset.
			availableAttributes = append(availableAttributes, k)
			continue
		}
		if err := d.Set(k, v); err != nil {
			log.Printf("[WARN] Ignoring tag setting %s from the API: %v", k, err)
		}
		doAppend := appendAvailableAttributes(v, k, resource)
		if k == settingsCertificate && d.Get(k).(*schema.Set).Len() == 0 {
			doAppend = d.Get("available_attributes").(*schema.Set).Contains(settingsCertificate)
		}
		if doAppend {
			availableAttributes = append(availableAttributes, k)
		}
	}
	d.Set("available_attributes", availableAttributes)
	keepForwardedForReplacement(d, replacement)

	method := d.Get("balancing_method")
	if method != "cookie_based" {
		d.Set("cookie_name", "")
	}
}
