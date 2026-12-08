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

**NOTE** Two WAF rules of one subdomain must not have the same configured `sort`. A create, an update that changes `sort` and a replacement (which is a create) can ask for a value another rule of the subdomain has. The API then moves that one and every one with a higher value up by one. Only for the highest value, 2147483647, it moves nothing. A moved rule with a configured `sort` shows the change in the next plan and its apply sets the value back, which can move others again: it may take further applies until all configured values hold. Two equal configured values never settle. With distinct configured values a move still happens when a rule without `sort` holds one of them at that moment, for example after both kinds were created in one apply. A rule without `sort` gets the value behind the highest one when it is created and follows the API from then on: an update sends the value the API holds for it and no change is planned when the API moves it. With a configured `sort` that Terraform is told to ignore (`ignore_changes`), an update still sends the value of the state. Its create fails and asks for a configured `sort` when the highest value in use is 2147483646 or more. An API key or token that sees only some of the WAF rules of a subdomain cannot place a new one reliably, because the API orders all of them. Earlier versions of the provider reset `sort` to the default `1` when it was removed from the configuration, now the rule keeps the value it has.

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
* `direction` (**Required**) Phase specifies the condition under which a rule applies. Pre-origin means before your server (request), post-origin is past your server (response). Valid values are `in` for request or `out` for response.
* `description` (Optional) Your notes on this rule. Default `""`.
* `log_identifier` (Optional) A comment to identify the matching rule in the access log. Default `""`.
* `expire_date` (Optional) Expire date schedules the deactivation of the WAF rule. If none is set, the rule will be active until manual deactivation. The value is an RFC3339 date (`2027-01-01T12:00:00+01:00`), the offset may also be written without the colon as the API returns it (`2027-01-01T12:00:00+0100`). It is compared as a point in time, so the same instant written with another time zone offset causes no diff. A fraction of a second is dropped. An unset date is read back as an empty string.
* `sort` (Optional) The order in which the rules take action. Without it a new rule is placed behind the existing ones of the subdomain and takes over the value the API holds for it from then on. A rule that is replaced is placed behind the others again. See the note above.
* `sync` (Optional) Whether the rule is synchronized to the edge nodes. Default `false`.
* `process_next` (Optional) After a rule has been applied, the rule chain will be executed as determined. Default `false`.
* `enabled` Define wether this rule is enabled or not. (Optional) Default `true`.
* `conditions` (Optional) All conditions of a rule have to be true for a rule to be executed. A configuration with `conditions` blocks sets the conditions of the rule. A configuration without a `conditions` block keeps the conditions the API holds for the rule as long as the rule is updated in place, see the notes below. See below for argument reference.
* `actions` (**Required**) Refers to actions that are executed when all conditions of a rule are true. See below for argument reference.

### WAF rule conditions arguments
**NOTE** From version 1.75.0 until the version that brings this note the provider did not read the conditions of a rule into the state. The first refresh after the upgrade writes the conditions the API holds into the state of every `myrasec_waf_rule`. For a configuration with `conditions` blocks, conditions that were changed outside Terraform are then planned back to the configuration: check the plan before the first apply. A configuration without a `conditions` block keeps the conditions of the API and plans no change for them.

**NOTE** A configuration without a `conditions` block only keeps the conditions as long as the rule is updated in place. Every replacement of such a rule (`terraform apply -replace`, a tainted rule, `create_before_destroy`) creates the new rule from the configuration alone, that is without conditions. The plan does not show that. Write the conditions into the configuration before a rule is replaced. The provider refuses the one replacement it can see, a changed `subdomain_name` of a rule with conditions whose configuration has no `conditions` block.

**NOTE** Removing every `conditions` block from a configuration does not remove the conditions of the rule, the rule keeps the ones the API holds. To get a rule without conditions, replace it with the blocks removed (`terraform apply -replace=myrasec_waf_rule.waf`), which creates the new rule without conditions as described above. The other way is to remove the conditions outside Terraform and let the next refresh take that over.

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

## Timeouts

The `create` and `update` operations default to 5 minutes. Their timeout includes the time spent waiting for other writes to the WAF rules of the same subdomain, which the provider sends one after the other, as well as the API requests. Override these limits with a `timeouts` block when needed for larger configurations or slower API responses.
