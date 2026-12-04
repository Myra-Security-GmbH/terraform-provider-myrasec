# myrasec_waf_rule

Provides a Myra Security WAF rule resource.

## Example usage

```hcl
# Create a new WAF rule
resource "myrasec_waf_rule" "waf" {
  subdomain_name = "www.example.com"
  name           = "WAF rule name"
  description    = "Some description of this WAF rule"
  log_identifier = "IDENTIFY_ME"
  direction      = "in"
  sort           = 1
  process_next   = false
  enabled        = true
  conditions {
      matching_type = "IREGEX"
      name          = "url"
      value         = "blockme"
  }
  actions {
    type = "block"
  }
}
```

**NOTE** The `sort` parameter has to be different for every WAF rule belonging to a specific subdomain - two of the WAF rules cannot share the same sort value.

## Import example
Importing an existing WAF rule requires the subdomain and the ID of the WAF rule you want to import.
```hcl
terraform import myrasec_waf_rule.waf www.example.com:0000000
```

## Argument Reference

The following arguments are supported:
* `rule_id` (*Computed*) ID of the rule.
* `uuid` (*Computed*) UUID of the rule, assigned by the API.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `rule_type` (*Computed*) The type of the rule.
* `subdomain_name` (**Required**) The subdomain for the rule. To point to the "General domain", you can use the `ALL-0000` (where `0000` is the ID of the domain).
* `name` (**Required**) The rule name identifies each rule.
* `direction` (**Required**) Phase specifies the condition under which a rule applies. Pre-origin means before your server (request), post-origin is past your server (response). Valid values are `in` for request or `out` for response. The API sets the direction when it creates the rule, so changing it forces a new rule.
* `description` (Optional) Your notes on this rule. Default `""`.
* `log_identifier` (Optional) A comment to identify the matching rule in the access log. Default `""`.
* `expire_date` (Optional) Expire date schedules the deactivation of the WAF rule. If none is set, the rule will be active until manual deactivation. The value is an RFC3339 date (`2027-01-01T12:00:00+01:00`), the offset may also be written without the colon as the API returns it (`2027-01-01T12:00:00+0100`). It is compared as a point in time, so the same instant written with another time zone offset causes no diff. A fraction of a second is dropped. An unset date is read back as an empty string. The API keeps the date of a rule when an update carries none, so a rule that has a date while the configuration has none is replaced. That is the case when `expire_date` is removed from the configuration, when the date was set outside Terraform on a rule whose configuration has none and when a rule with a date is imported into a configuration without one. Use `lifecycle { ignore_changes = [expire_date] }` to keep such a rule. Another date is an update in place, also when it is only known after the plan.
* `sort` (Optional) The order in which the rules take action. Default `1`. Sort has to be unique to the WAF rule, two rules for same ```subdomain_name``` cannot share the same `sort` value
* `sync` (Optional) Whether the rule is synchronized to the edge nodes. Default `false`.
* `process_next` (Optional) After a rule has been applied, the rule chain will be executed as determined. Default `false`.
* `enabled` Define wether this rule is enabled or not. (Optional) Default `true`.
* `conditions` (Optional) All conditions of a rule have to be true for a rule to be executed. See below for argument reference.
* `actions` (**Required**) Refers to actions that are executed when all conditions of a rule are true. See below for argument reference.

### WAF rule conditions arguments
**NOTE** Earlier versions of the provider did not read the conditions of a rule into the state. The first refresh after the upgrade writes the conditions the API holds into the state of every `myrasec_waf_rule`. Conditions that were changed outside Terraform are then planned back to the configuration and a configuration without a `conditions` block removes all conditions of the rule. Check the plan before the first apply.

* `conditions.condition_id` (*Computed*) ID of the WAF rule condition.
* `conditions.name` (**Required**)
* `conditions.matching_type` (**Required**)  
    IREGEX - Pattern matching using case insensitive regex  
    REGEX - Pattern matching using case sensitive regex  
    NOT IREGEX - Pattern not matching using case insensitive regex  
    NOT REGEX - Pattern not matching using case sensitive regex  
  
    EXACT - String matching using the whole string verbatim  
    SUFFIX - String matching at the end  
    PREFIX - String matching from the beginning  
    NOT EXACT - String not matching using the whole string verbatim  
    NOT SUFFIX - String not matching at the end  
    NOT PREFIX - String not matching from the beginning  
* `conditions.value` (**Required**)
* `conditions.key` (Depends on the type)
* `conditions.alias` (*Computed*) An alias for the name of this condition
* `conditions.category` (*Computed*) The category of this condition
* `conditions.available_phases` (*Computed*) The allowed phases where this condition can be used. `1`: Request|in, `2`: Response|out, `3`: both

### WAF rule actions arguments
* `actions.type` (**Required**)
* `actions.value` (**Required**)
* `actions.custom_key` (Depends on the type)
* `actions.name` (*Computed*) The name of the action.
* `actions.available_phases` (*Computed*) The allowed phases where this action can be used. `1`: Request|in, `2`: Response|out, `3`: both


## Available WAF condtions
### Valid conditions for `direction` = `in` (request)
```hcl
name = "accept|accept_encoding|fingerprint|host|method|querystring|querystring_decode|remote_addr|url|user_agent"
matching_type = "EXACT|IREGEX|PREFIX|REGEX|SUFFIX|NOT EXACT|NOT IREGEX|NOT PREFIX|NOT REGEX|NOT SUFFIX"
value = "SOME VALUE"
```
```hcl
name = "score"
matching_type = "EQUALS|GREATER_THAN|LESS_THAN"
value = "1"
```
```hcl
name = "arg|cookie|custom_header|header|header_custom|postarg"
matching_type = "EXACT|IREGEX|PREFIX|REGEX|SUFFIX|NOT EXACT|NOT IREGEX|NOT PREFIX|NOT REGEX|NOT SUFFIX"
key = "SOME KEY"
value = "SOME VALUE"
```

`custom_header` is the legacy variant kept for backwards compatibility. New rules should use `header` (matches any standard or custom HTTP header) or `header_custom` (matches only custom headers, rejects standard HTTP header names).
```hcl
name = "country|continent"
matching_type = "EQUALS|NOT_EQUALS"
value = "DE,CH,AT" // ISO 3166 alpha 2 country codes | AF (Africa), AN (Antarctica), AS (Asia), EU (Europe), NA (North America), OC (Oceania) and SA (South America) for continents
```
### Valid conditions for `direction` = `out` (response)
```hcl
name = "content_type|fingerprint|remote_addr|set_cookie"
matching_type = "EXACT|IREGEX|PREFIX|REGEX|SUFFIX|NOT EXACT|NOT IREGEX|NOT PREFIX|NOT REGEX|NOT SUFFIX"
value = "SOME VALUE"
```
```hcl
name = "custom_header|header|header_custom"
matching_type = "EXACT|IREGEX|PREFIX|REGEX|SUFFIX|NOT EXACT|NOT IREGEX|NOT PREFIX|NOT REGEX|NOT SUFFIX"
key = "SOME KEY"
value = "SOME VALUE"
```

## Available WAF actions
### Valid actions for `direction` = `in` (request)
```hcl
type = "change_upstream|remove_header|del_qs_param"
value = "SOME VALUE"
```
```hcl
type = "add_header|modify_header|remove_header_value_regex|uri_subst"
custom_key = "SOME KEY"
value = "SOME VALUE"
```
```hcl
type = "origin_rate_limit"
custom_key = "1|2|5|10|15|30|45|60|120|180|300|600|1200|3600|10800|21600|43200|64800|86400"
value = "1"
```
```hcl
type = "score"
custom_key = "+|-|*"
value = "1"
```
```hcl
type = "set_http_status"
custom_key = "301|302|404"
value = "SOME VALUE"
```
```hcl
type = "allow|block|log|verify_human"
```

### Valid actions for `direction` = `out` (response)
```hcl
type = "change_upstream|remove_header"
value = "SOME VALUE"
```
```hcl
type = "add_header|modify_header|remove_header_value_regex|uri_subst"
custom_key = "SOME KEY"
value = "SOME VALUE"
```
```hcl
type = "origin_rate_limit"
custom_key = "1|2|5|10|15|30|45|60|120|180|300|600|1200|3600|10800|21600|43200|64800|86400"
value = "1"
```
```hcl
type = "score"
custom_key = "+|-|*"
value = "1"
```
```hcl
type = "set_http_status"
custom_key = "301|302|404"
value = "SOME VALUE"
```