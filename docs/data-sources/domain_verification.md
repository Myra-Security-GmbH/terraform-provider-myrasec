# myrasec_domain_verification

Reads the state of the ownership verification of a domain: whether the domain is verified, what blocks the verification and which TXT record has to be published.

A domain whose name overlaps with a verified domain of another organization is created pending verification. It is stored but not published until the TXT record is found or the Myra support verifies the domain.

The data source only reads. It does not start a check for the TXT record and it does not verify the domain.

## Example usage

```hcl
resource "myrasec_domain" "shop" {
  name = "shop.example.com"
}

data "myrasec_domain_verification" "shop" {
  domain_name = myrasec_domain.shop.name
}

# The TXT record to publish, at one of the names
output "verification_record_names" {
  value = data.myrasec_domain_verification.shop.record_names
}

output "verification_record_value" {
  value = data.myrasec_domain_verification.shop.record_value
}

output "verification_blocker" {
  value = data.myrasec_domain_verification.shop.blocker
}
```

## Argument Reference

The following arguments are supported:

* `domain_name` (**Required**) Name of the domain whose verification is read. It has to be the exact name of a domain. A parent domain or a domain below the name is not used. Upper and lower case and a trailing dot make no difference. A name that is not in the domain list of the credentials is an error.

## Attributes Reference

* `domain_id` ID of the domain.
* `verified` Whether the domain is verified.
* `blocker` Why the domain is not verified, empty for a verified domain:
  * `foreign_parent` The nearest domain or replication DNS zone above the name belongs to another organization. A domain counts when it is verified and also when the Myra support revoked its verification.
  * `foreign_child` A domain or replication DNS zone of another organization exists below the name. A domain counts when it is verified and also when the Myra support revoked its verification.
  * `name_conflict` Another organization already uses the name itself in a verified domain: as the name of a DNS record or of a subdomain that has DNS records.
  * `record_conflict` Another organization already uses the name of a DNS record of the domain: as the name of a verified domain, of a DNS record in it or of a subdomain in it that has DNS records.
  * `manual_revoked` The Myra support revoked the verification. Only the support can verify the domain again.
  * `needs_review` The domain has no TXT record value to publish. The Myra support has to verify it.
* `record_names` Names at which the TXT record may be published, in the order they are checked. One of them is enough. Empty for a domain that was verified when it was created.
* `record_value` Value of the TXT record. Empty for a domain that was verified when it was created. A domain that is not verified and has no value can only be verified by the Myra support.
* `conflicting_names` For the blockers `name_conflict` and `record_conflict`: the names another organization already uses. With `name_conflict` that is the domain name itself, with `record_conflict` the names of the DNS records of the domain that collide. A listed name does not have to be a DNS record of the other organization: it can also be the name of its domain or of one of its subdomains. The list can be empty for `name_conflict` as long as no check has compared the names. The names have to be resolved before a check can verify the domain.
* `parent_ns_at_myra` Whether the parent zone is delegated to the Myra name servers, as seen by the last check that could determine its name servers. `true` tells that the TXT record belongs in DNS records managed at Myra. `false` as long as no check has determined the name servers: `false` alone does not say that the zone is hosted at an external DNS provider.
* `last_checked_at` Time of the last check for the TXT record. Empty until the first check.
* `last_check_result` Result of the last check: `not_checked`, `not_found`, `wrong_value`, `dns_error` or `found`. Empty for a domain that was verified when it was created.
* `verified_at` Time the domain was verified. Empty for a domain that is not verified and for one that was verified when it was created.
* `verified_by` How the domain was verified: `txt` (the TXT record was found) or `agent` (by the Myra support). Empty for a domain that is not verified and for one that was verified when it was created.
* `foreign_descendants_exist` Whether verified domains or DNS zones of other organizations exist below the domain. Only evaluated for a verified domain: `false` for a domain that is not verified does not say that there are none.

## Verifying a domain

1. Read `record_names` and `record_value`.
2. Publish a TXT record with the value at one of the names, in the DNS zone that is authoritative for that name. For a name below a domain of another organization that is usually the zone of that domain.
3. Wait. The API checks domains that are not verified on its own. The data source does not shorten the wait.
4. Run `terraform plan` or `terraform apply -refresh-only` again. `verified`, `last_checked_at` and `last_check_result` show the outcome.

The TXT record is not enough for every blocker. With `name_conflict` and `record_conflict` the names in `conflicting_names` have to be resolved before a check can verify the domain. With `manual_revoked` and `needs_review` only the Myra support can verify the domain.

## The values change between runs

The attributes describe the state at the time of the read. `verified`, `blocker`, `last_checked_at` and `last_check_result` change when a check ran, without a change of the configuration.

Do not use `verified` in `count` or `for_each`. In a run that creates or changes the domain Terraform reads the data source during the apply only. `verified` is not known in the plan then and the plan fails with `Invalid count argument` or `Invalid for_each argument`. Resources that need a verified domain belong in a configuration of their own that is applied once the domain is verified.

## Notes

* The data source needs read access to the domain. A domain that is listed for the credentials but not readable ends the read with the error `Forbidden (403)`.
* An API that does not offer the verification answers with `Not Found (404)`, the read ends with that error.
