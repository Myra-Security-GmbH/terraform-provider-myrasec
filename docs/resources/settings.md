# myrasec_settings

Provides a Myra Security settings resource.

## Example usage

```hcl
# Configure settings for a subdomain
resource "myrasec_settings" "settings" {
  subdomain_name    = "www.example.com"
  only_https        = true
  cache_enabled     = true
  limit_tls_version = [
    "TLSv1.2",
    "TLSv1.3"
  ]
}
```

## Import example
Importing existing settings requires the subdomain for the settings you want to import.
```hcl
terraform import myrasec_settings.settings www.example.com
```

## Argument Reference

The following arguments are supported:

* `subdomain_name` (**Required**) The Subdomain for the setting. To point to the "General domain", you can use the `ALL-0000` (where `0000` is the ID of the domain). A change replaces the resource, see [Changing the subdomain](#changing-the-subdomain). A trailing dot or another case is no change.
* `access_log` (Optional) Activate separated access log. Default `false`.
* `antibot_post_flood` (Optional) Detection of POST floods by using a JavaScript based puzzle.. Default `false`.
* `antibot_post_flood_threshold` (Optional) This parameter determines the frequency how often the puzzle has to be solved. The higher the value the less likely the puzzle needs to be solved. Default `540`.
* `antibot_proof_of_work` (Optional) Detection of valid clients by using a JavaScript based puzzle.. Default `true`.
* `antibot_proof_of_work_threshold` (Optional) This parameter determines the frequency how often the puzzle has to be solved. The higher the value the less likely the puzzle needs to be solved. Default `1800`.
* `authorization_caching` (Optional) Cache responses to requests with an `Authorization` header. The header is not part of the cache key, so a cached response is served to clients with other or no credentials. Enable it only if the response is the same for all users. Default `false`. An optional feature, see [Settings of optional features](#settings-of-optional-features).
* `balancing_method` (Optional) Specifies with which method requests are balanced between upstream servers. Valid values are: `round_robin`, `ip_hash`, `least_conn` or `cookie_based`. Default `round_robin`.
* `block_not_whitelisted` (Optional) Block all IPs, which are not whitelisted. Default `false`.
* `block_tor_network` (Optional) Block traffic from the TOR network. Default `false`.
* `bot_block_ai_category` (Optional) Block bots of the AI category, for example crawlers of AI companies.
* `bot_calc_fingerprint` (Optional) Calculate a client fingerprint for the bot detection.
* `bot_customer_regex_0` (Optional) First customer defined regular expression used to identify bots.
* `bot_customer_regex_1` (Optional) Second customer defined regular expression used to identify bots.
* `bot_customer_regex_2` (Optional) Third customer defined regular expression used to identify bots.
* `bot_external_session_id` (Optional) Name of the external session identifier, for example a cookie, used to correlate the requests of a client.
* `cache_enabled` (Optional) Turn caching on or off. Default `false`.
* `cache_revalidate` (Optional) Enable stale cache item revalidation. Default `false`.
* `cdn` (Optional) Use subdomain as Content Delivery Node (CDN). Default `false`. **Deprecated.**
* `client_max_body_size` (Optional) Sets the maximum allowed size of the client request body, specified in the “Content-Length” request header field. Maximum 5120MB. Default `10`.
* `cookie_name` (Optional) This value is required when `balancing_method` is set to `cookie_based`.
* `csp_nonce` (Optional) Replace the placeholder (`csp_nonce_psk`) with a new random nonce on every delivery, so pages with a strict Content Security Policy stay cacheable. Only text responses over HTTPS whose `Content-Security-Policy` header contains the placeholder are changed, in that header and in the body. Every other response is delivered unchanged, placeholder included: a placeholder in a body without that header, in another header such as `Content-Security-Policy-Report-Only` or in a response over plain HTTP reaches the visitor as it is. Requires a `csp_nonce_psk` on this or an inherited level. Not supported together with Caching 3.x (Brotli): the API refuses a subdomain that would combine both. Default `false`. Read [CSP nonce placeholder](#csp-nonce-placeholder) before switching it off. An optional feature, see [Settings of optional features](#settings-of-optional-features).
* `csp_nonce_psk` (Optional, Sensitive) The placeholder the origin sends instead of a nonce, in the CSP header and in the `nonce` attributes of inline scripts and styles. It starts and ends with `!` and contains 8 to 126 lowercase letters, digits, `-`, `_` or `,` in between, for example `!my-placeholder-123!`. Use at least 32 random characters and treat it like a password: whoever knows it can give injected markup a valid nonce. The API returns it on read, so it is stored in the Terraform state. An empty string stands for no placeholder. Read [CSP nonce placeholder](#csp-nonce-placeholder) before changing or removing it. An optional feature, see [Settings of optional features](#settings-of-optional-features).
* `diffie_hellman_exchange` (Optional) The Diffie-Hellman key exchange parameter length. Valid values are: `1024`, `2048` or `4096`. Default `2048`.
* `disable_forwarded_for` (Optional) Disable the forwarded for replacement.
* `enable_origin_sni` (Optional) Enable or disable origin SNI. Default `true`.
* `enforce_cache_ttl` (Optional) Enforce using given cache TTL settings instead of origin cache information. This will set the Cache-Control header max-age to the given TTL.
* `forwarded_for_replacement` (Optional) Set your own X-Forwarded-For header. Default `X-Forwarded-For`.
* `host_header` (Optional) If set it will be used as host header, default is `$myra_host`. To reuse the default value it must be set to an empty string.
* `hsts` (Optional) HSTS Strict Transport Security (HSTS). Default `false`.
* `hsts_include_subdomains` (Optional) HSTS includeSubDomains directive. Default `false`.
* `hsts_max_age` (Optional) HSTS max-age. Default `31536000`.
* `hsts_preload` (Optional) HSTS preload directive. Default `false`.
* `http_origin_port` (Optional) Allows to set a port for communication with origin via HTTP. Default `80`.
* `ignore_jsessionid_cookie` (Optional) Ignore the `JSESSIONID` cookie for caching and keep the `Cache-Control` headers of the origin. Responses with a `JSESSIONID` cookie are not cached otherwise. Default `false`. An optional feature, see [Settings of optional features](#settings-of-optional-features).
* `ignore_nocache` (Optional) If activated, no-cache headers (Cache-Control: [private|no-store|no-cache]) will be ignored. Default `false`.
* `image_optimization` (Optional) Optimization of images. Default `true`.
* `ipv6_active` (Optional) Allow connections via IPv6 to your systems. Default `true`.
* `ip_lock` (Oprional) Prevent accidental IP address changes if activated. This setting is only available on "domain level" (general domain settings). Default `false`.
* `keep_image_metadata` (Optional) Image metadata types that image optimization keeps. Valid values are `exif`, `icc` and `xmp`. Metadata that is not listed is removed. `[]` keeps no metadata, also when a parent level keeps some. Default keeps none. An optional feature, see [Settings of optional features](#settings-of-optional-features).
* `limit_allowed_http_method` (Optional) List of allowed HTTP methods. Valid values are `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `OPTIONS`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`, and `PATCH`. Default allows all.
* `limit_tls_version` (Optional) List of TLS versions that will be used. Valid values are `TLSv1`, `TLSv1.1`, `TLSv1.2` and `TLSv1.3`. Default uses all.
* `log_format` (Optional) Use a different log format. Default `myra-combined-waf`.
* `monitoring_alert_threshold` (Optional) Errors per minute that must occur until a report is sent. Default `300`.
* `monitoring_contact_email` (Optional) Email addresses, to which monitoring emails should be send. Multiple addresses are separated with a space. Default `""`.
* `monitoring_send_alert` (Optional) Enables / disables the upstream error reporting. Default `false`.
* `myra_ssl_header` (Optional) Activates the X-Myra-SSL Header. Default `false`.
* `myra_ssl_certificate` (Optional) An SSL Certificate (and chain) to be used to make requests on the origin. An unmanaged certificate/key pair is not imported during refresh; see `myra_ssl_certificate_key` below for pair management rules. Default `[]`
* `myra_ssl_certificate_key` (Optional, Sensitive) Private keys for the SSL certificates, not read back from the API. Refresh retains keys already in resource state and never imports server-returned keys. New keys replace the value; `[]` creates an empty override. When neither the certificate nor the key is configured or present in prior state, create and update leave both untouched and refresh does not import either into the resource. Read unmanaged certificates through a settings data source. Removing a previously configured pair sends `null` for both to restore inheritance. On create and update, when either field is configured, its omitted counterpart inherits. Explicit empty overrides are tracked in `available_attributes`, so removing them restores inheritance. Destroy resets a managed pair and leaves an unmanaged pair untouched. Remote key drift cannot be detected. Configured keys remain in Terraform state, so protect access to state storage. Older state snapshots may also contain keys previously read from the API; the provider does not remove historical snapshots. States written before schema version 1 cannot distinguish an empty override from an unset certificate, so the upgrade drops empty entries from `available_attributes`; the next plan restores a configured `[]` with one update, but a destroy before that plan leaves the empty override in place.
* `next_upstream` (Optional) List of errors that mark the current upstream as "down". Valid values are `error`, `timeout`, `invalid_header`, `http_403`, `http_404`, `http_429`, `http_500`, `http_502`, `http_503`, `http_504` and `off`. Default `error`, `timeout` and `invalid_header`.
* `only_https` (Optional) Shall the origin server always be requested via HTTPS? Default `false`.
* `origin_connection_header` (Optional) Connection header. Valid values are `none`, `close` or `upgrade`. Default `none`.
* `proxy_cache_bypass` (Optional) Name of the cookie which forces Myra to deliver the response not from cache. Default `""`.
* `proxy_cache_stale` (Optional) Determines in which cases a stale cached response can be used when an error occurs. Valid values are `error`, `timeout`, `invalid_header`, `updating`, `http_500`, `http_502`, `http_503`, `http_504`, `http_403`, `http_404` and `off`. Default `updating`.
* `proxy_connect_timeout` (Optional) Timeout for establishing a connection to the upstream server. Default `60`. 
* `proxy_read_timeout` (Optional) Timeout for reading the upstream response. Default `600`.
* `request_limit_block` (Optional) Show CAPTCHA after exceeding the configured request limit. Valid values are `CAPTCHA`, `HTTP429` or `no`. Default `CAPTCHA`.
* `request_limit_level` (Optional) Sets how many requests are allowed from an IP per minute. Default `6000`.
* `request_limit_report` (Optional) If activated, an email will be send containing blocked ip addresses that exceeded the configured request limit. Default `false`.
* `request_limit_report_email` (Optional) Email addresses, to which request limit emails should be send. Multiple addresses are separated with a space. Default `""`.
* `rewrite` (Optional) Enable the JavaScript optimization. Default `false`.
* `source_protocol` (Optional) Protocol to query the origin server. Valid values are `same`, `http` or `https`. Default `same`.
* `spdy` (Optional) Activates the SPDY protocol.. Default `true`.
* `ssl_client_verify` (Optional) Enables verification of client certificates. Valid values are `of`, `on` or `optional`. Default `off`.
* `ssl_client_certificate` (Optional) Specifies a file with trusted CA certificates in the PEM format used to verify client certificates.
* `ssl_client_header_verification` (Optional) The name of the header, which contains the ssl verification status.
* `ssl_client_header_fingerprint` (Optional) Contains the fingerprint of the certificate, the client used to authenticate itself.
* `ssl_origin_port` (Optional) Allows to set a port for communication with origin via SSL. Default `443`.
* `waf_enable` (Optional) Enables / disables the Web Application Firewall. Default `false`.
* `waf_levels_enable` (Optional) Level of applied WAF rules. Valid values are `waf_tag`, `waf_domain` and `waf_subdomain`. Default `waf_tag`, `waf_domain` and `waf_subdomain`.
* `waf_policy` (Optional) Default policy for the Web Application Firewall in case of rule error. Valid values are `allow` or `block`. Default `allow`.

## Changing the subdomain

The settings of another subdomain are another object, so a change of `subdomain_name` replaces the resource. Terraform first resets the settings of the old subdomain like a destroy does. Then it writes the configured settings to the new subdomain. The old subdomain falls back to the settings it inherits.

Terraform destroys first by default. When the create fails, for example because the new subdomain does not exist yet, the settings of the old subdomain are already reset.

Do not use `create_before_destroy` for this resource, also not through a resource that depends on it and sets it. It writes the new subdomain first, but a replacement that stays on the same subdomain (`-replace`, a tainted resource or a `subdomain_name` that is only known during the apply) then writes the settings and resets them right after with the destroy of the old object. The subdomain ends without its settings while the state still holds them.

## Settings of optional features

`authorization_caching`, `csp_nonce`, `csp_nonce_psk`, `ignore_jsessionid_cookie` and `keep_image_metadata` belong to features that are not enabled on every API. Where a feature is not enabled, the API refuses its setting as an unknown attribute and the apply fails, so configure these settings only where the feature is available.

Every other setting that is not configured is sent as `null` to restore inheritance, with one exception: a certificate and key pair the resource does not manage is left out (see `myra_ssl_certificate_key`). These five are only sent when they are configured or when the level stores a value that has to be removed. An empty `csp_nonce_psk` counts as not configured. A value that was set outside of Terraform shows up in the next plan and is reset by the apply, add it to the configuration to keep it.

## CSP nonce placeholder

`csp_nonce_psk` is a secret. The CDN replaces it only under the conditions listed at `csp_nonce`, in every other response it reaches the visitor. A placeholder that a visitor received unchanged counts as compromised: replace it and never use it again.

The CDN servers take a changed setting over at different times, so for a while some of them still replace the old placeholder and others do not. Change or remove the placeholder and switch `csp_nonce` off only while no page carries the placeholder:

1. Let every origin server deliver its policy without the placeholder, in the header and in the body. Then clear the cache and wait until that took effect.
2. Apply the change and wait until the configuration is distributed to the CDN. The API documentation of `csp_nonce_psk` describes how to check that.
3. For a new placeholder: put it on the origin only then, header and body in one deploy.

The same holds for everything that resets the two settings on this subdomain: removing them from the configuration, a destroy and a replacement of this resource (see [Changing the subdomain](#changing-the-subdomain)). Unless another level provides the same placeholder with `csp_nonce` switched on, the CDN stops replacing it and the placeholder the origin still sends reaches the visitor unchanged.

Switching `csp_nonce` on again keeps the stored placeholder. Do that only if it never reached a visitor unchanged, otherwise set a new one first.
