package myrasec

import (
	"context"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// Provider retruns a terraform.ResourceProvider.
func Provider() *schema.Provider {
	provider, _ := newProvider()

	return provider
}

// newProvider builds the provider and returns it with the guard that stands around the read,
// the delete and the import of its resources. They take "does not exist" as the answer for
// an object that is gone. The API gives the same answer for a route it does not know, see
// guardAPIBaseURL.
func newProvider() (*schema.Provider, *apiBaseURLGuard) {
	provider := &schema.Provider{
		Schema: map[string]*schema.Schema{
			"api_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_API_KEY", nil),
				Description: "Your MYRA API Key",
			},
			"secret": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_API_SECRET", nil),
				Description: "Your MYRA API Secret",
			},
			"api_token": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_API_TOKEN", nil),
				Description: "Your MYRA API Token",
			},
			"language": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "en",
				Description: "The API language",
			},
			"api_base_url": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_API_BASE_URL", "https://apiv2.myracloud.com/%s"),
				Description: "API base URL with the %s placeholder for the API method. It must use https. A plain http URL is refused unless it points to the local machine or allow_insecure_http is set. Keep the default value unless you run against a test endpoint.",
			},
			"allow_insecure_http": {
				Type:        schema.TypeBool,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_ALLOW_INSECURE_HTTP", false),
				Description: "Allow a plain http:// API base URL on a host other than the local machine. The API credentials are sent in clear text then, use this for a test endpoint only.",
			},
			"api_cache_ttl": {
				Type:        schema.TypeInt,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_API_CACHE_TTL", 30),
				Description: "API Cache TTL. Keep the default value. No change required.",
			},
			"api_rate_limit": {
				Type:         schema.TypeInt,
				Optional:     true,
				DefaultFunc:  schema.EnvDefaultFunc("MYRASEC_API_RATE_LIMIT", myrasec.DefaultRateLimit),
				ValidateFunc: validation.IntAtLeast(0),
				Description:  "Maximum number of requests per second the provider sends to the API. A higher value shortens runs over large configurations as long as the API accepts the requests. 0 removes the limit.",
			},
			"proxy": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("MYRASEC_PROXY", nil),
				Description: "URL of a proxy for the API requests, for example http://proxy.example.com:3128. The schemes http, https, socks5 and socks5h are supported, the URL can carry the credentials for the proxy. Requests to an API on the local machine are never sent through it. When it is not set the proxy settings of the environment (HTTPS_PROXY, HTTP_PROXY, NO_PROXY) apply.",
			},
		},
		DataSourcesMap: map[string]*schema.Resource{
			"myrasec_user_groups":                           dataSourceMyrasecUserGroups(),
			"myrasec_users":                                 dataSourceMyrasecUsers(),
			"myrasec_user_group_members":                    dataSourceMyrasecUserGroupMembers(),
			"myrasec_user_permissions":                      dataSourceMyrasecUserPermissions(),
			"myrasec_user_group_permissions":                dataSourceMyrasecUserGroupPermissions(),
			"myrasec_current_user":                          dataSourceMyrasecCurrentUser(),
			"myrasec_current_user_permissions":              dataSourceMyrasecCurrentUserPermissions(),
			"myrasec_domains":                               dataSourceMyrasecDomains(),
			"myrasec_domain_verification":                   dataSourceMyrasecDomainVerification(),
			"myrasec_subdomains":                            dataSourceMyrasecSubdomains(),
			"myrasec_dns_records":                           dataSourceMyrasecDNSRecords(),
			"myrasec_dns_zone_export":                       dataSourceMyrasecDNSZoneExport(),
			"myrasec_cache_settings":                        dataSourceMyrasecCacheSettings(),
			"myrasec_redirects":                             dataSourceMyrasecRedirects(),
			"myrasec_settings":                              dataSourceMyrasecSettings(),
			"myrasec_ip_filters":                            dataSourceMyrasecIPFilters(),
			"myrasec_waf_rules":                             dataSourceMyrasecWAFRules(),
			"myrasec_waf_conditions":                        dataSourceMyrasecWAFConditions(),
			"myrasec_waf_actions":                           dataSourceMyrasecWAFActions(),
			"myrasec_ip_ranges":                             dataSourceMyrasecIPRanges(),
			"myrasec_ssl_certificates":                      dataSourceMyrasecSSLCertificates(),
			"myrasec_ssl_configurations":                    dataSourceMyrasecSSLConfigurations(),
			"myrasec_error_pages":                           dataSourceMyrasecErrorPages(),
			"myrasec_maintenances":                          dataSourceMyrasecMaintenances(),
			"myrasec_maintenance_templates":                 dataSourceMyrasecMaintenanceTemplates(),
			"myrasec_tags":                                  dataSourceMyrasecTags(),
			"myrasec_tag_cache_settings":                    dataSourceMyrasecTagCacheSettings(),
			"myrasec_tag_information":                       dataSourceMyrasecTagInformation(),
			"myrasec_tag_settings":                          dataSourceMyrasecTagSettings(),
			"myrasec_tag_waf_rules":                         dataSourceMyrasecTagWAFRules(),
			"myrasec_waitingrooms":                          dataSourceMyrasecWaitingRooms(),
			"myrasec_api_keys":                              dataSourceMyrasecApiKeys(),
			"myrasec_api_tokens":                            dataSourceMyrasecApiTokens(),
			"myrasec_replication_dns_zones":                 dataSourceMyrasecReplicationDNSZones(),
			"myrasec_ssl_certificate_requests":              dataSourceMyrasecSSLCertificateRequests(),
			"myrasec_ssl_certificate_request_domain_checks": dataSourceMyrasecSSLCertificateRequestDomainChecks(),
			"myrasec_ssl_provider_credentials":              dataSourceMyrasecSSLProviderCredentials(),
			"myrasec_ssl_provider_certificates":             dataSourceMyrasecSSLProviderCertificates(),
		},
		ResourcesMap: map[string]*schema.Resource{
			"myrasec_user_group":               resourceMyrasecUserGroup(),
			"myrasec_user_group_member":        resourceMyrasecUserGroupMember(),
			"myrasec_user_permission":          resourceMyrasecUserPermission(),
			"myrasec_user_group_permission":    resourceMyrasecUserGroupPermission(),
			"myrasec_domain":                   resourceMyrasecDomain(),
			"myrasec_dns_record":               resourceMyrasecDNSRecord(),
			"myrasec_cache_setting":            resourceMyrasecCacheSetting(),
			"myrasec_redirect":                 resourceMyrasecRedirect(),
			"myrasec_settings":                 resourceMyrasecSettings(),
			"myrasec_ip_filter":                resourceMyrasecIPFilter(),
			"myrasec_waf_rule":                 resourceMyrasecWAFRule(),
			"myrasec_ssl_certificate":          resourceMyrasecSSLCertificate(),
			"myrasec_error_page":               resourceMyrasecErrorPage(),
			"myrasec_maintenance":              resourceMyrasecMaintenance(),
			"myrasec_maintenance_template":     resourceMyrasecMaintenanceTemplate(),
			"myrasec_tag":                      resourceMyrasecTag(),
			"myrasec_tag_cache_setting":        resourceMyrasecTagCacheSetting(),
			"myrasec_tag_information":          resourceMyrasecTagInformation(),
			"myrasec_tag_waf_rule":             resourceMyrasecTagWAFRule(),
			"myrasec_tag_settings":             resourceMyrasecTagSettings(),
			"myrasec_waitingroom":              resourceMyrasecWaitingRoom(),
			"myrasec_api_key":                  resourceMyrasecApiKey(),
			"myrasec_api_token":                resourceMyrasecApiToken(),
			"myrasec_replication_dns_zone":     resourceMyrasecReplicationDNSZone(),
			"myrasec_ssl_certificate_request":  resourceMyrasecSSLCertificateRequest(),
			"myrasec_ssl_provider_credentials": resourceMyrasecSSLProviderCredentials(),
		},
		ConfigureContextFunc: providerConfigure,
	}

	return provider, guardAPIBaseURL(provider.ResourcesMap)
}

// providerConfigure ...
func providerConfigure(ctx context.Context, d *schema.ResourceData) (any, diag.Diagnostics) {
	config := Config{
		APIKey:            d.Get("api_key").(string),
		Secret:            d.Get("secret").(string),
		APIToken:          d.Get("api_token").(string),
		Language:          d.Get("language").(string),
		APIBaseURL:        d.Get("api_base_url").(string),
		APICacheTTL:       d.Get("api_cache_ttl").(int),
		APIRateLimit:      d.Get("api_rate_limit").(int),
		APIRetryCount:     3,
		APIRetrySleep:     1,
		AllowInsecureHTTP: d.Get("allow_insecure_http").(bool),
		Proxy:             d.Get("proxy").(string),
	}

	var diags diag.Diagnostics

	if err := config.validate(); err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Configuration not valid",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	client, err := config.Client()
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Unable to create API client",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return client, diags
}
