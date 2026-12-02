# myrasec_replication_dns_zone

Provides a Myra Security replication DNS zone resource. A replication DNS zone is a zone that is transferred from your own primary name servers (the masters) by zone transfer.

## Example usage

```hcl
# Create a new replication DNS zone
resource "myrasec_replication_dns_zone" "example" {
  zone_name          = "example.com"
  replication_method = "IXFR"
  masters            = ["192.0.2.1", "2001:db8::1"]

  tsig_key_name      = "transfer-key"
  tsig_key_algorithm = "hmac-sha256"
  tsig_key           = var.tsig_key
}
```

## Import example
Importing an existing replication DNS zone requires the name or the ID of the zone you want to import.
```hcl
terraform import myrasec_replication_dns_zone.example example.com
```

A value that is a number is taken as the ID of the zone, every other value as its name. The secret of a TSIG key of an imported zone is not known, see the notes below.

## Argument Reference

The following arguments are supported:

* `zone_id` (*Computed*) ID of the replication DNS zone.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `zone_name` (**Required**) Fully qualified name of the zone, e.g. `example.com`: at least two labels, at most 253 characters without a trailing dot. The labels before the last one hold letters, digits and hyphens, at most 63 characters each and no hyphen at the start or end. The last label holds at least two letters and nothing else. It has no limit of its own, only the length of the whole name bounds it. A name of another form is refused when the configuration is validated, before the plan. A name that is only known during the apply is checked there, for a zone that is replaced after Terraform has deleted the old one. The name of a zone cannot be changed: another name destroys the zone and creates a new one. A name that differs only in upper and lower case or in a trailing dot is not another name. The state shows the name as the API stores it, in the case it was created with.
* `replication_method` (Optional) How the zone is transferred from the masters. Valid values are `AXFR` (the whole zone), `IXFR` (the changes only) and `IXFR_UDP` (the changes only, over UDP). Default `IXFR`.
* `masters` (**Required**) IPv4 or IPv6 addresses of the primary name servers the zone is transferred from. At least one address is required.
* `tsig_key_name` (Optional) Name of the TSIG key that signs the zone transfers. Leave it out for transfers without TSIG.
* `tsig_key_algorithm` (Optional) Algorithm of the TSIG key. Valid values are `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512`. Required with a `tsig_key_name`.
* `tsig_key` (Optional) Secret of the TSIG key. Required when a TSIG key is added to the zone and when the zone is replaced. The attribute is sensitive: it is hidden in plans and CLI output but stored in the state.

## Notes

The API never returns the `tsig_key`. The provider keeps the configured value on later reads, so a secret that was changed outside of Terraform is not detected. Treat the state as a secret.

A zone that already has a TSIG key can be managed without `tsig_key`, for example after an import: as long as `tsig_key_name` is set, the API keeps the secret it stores. Removing only `tsig_key` from the configuration therefore does not remove the secret. Set a new `tsig_key` to replace it. Remove `tsig_key_name`, `tsig_key_algorithm` and `tsig_key` to switch to transfers without TSIG, the API then drops the secret as well.

A replacement creates a new zone and a new zone with a TSIG key needs the `tsig_key`. Terraform plans the new zone before it deletes the old one, so the plan refuses the replacement of a zone that is managed without `tsig_key`, whether it comes from another `zone_name`, from `-replace` or from a tainted resource. Nothing is deleted. Add the `tsig_key` to replace such a zone.

That check needs the values in the plan. `tsig_key_name`, `tsig_key_algorithm` and `tsig_key` can come from another resource and only be known during the apply, where a replacement is checked after Terraform has deleted the old zone. For another `zone_name` the plan therefore takes a part that is not known yet as set and refuses what is not valid then, for example a `tsig_key_name` that is not known yet without a `tsig_key`. Two cases stay open until the apply and can fail the creation of the new zone after the old one is deleted: a part that turns out empty and any part that is not known yet in a run with `-replace` or with a tainted resource, which the provider plans like a new zone. Make the TSIG key known before such a run, for example with a targeted apply of the resource it comes from.

A zone can hold an override of the SOA refresh interval that not every account can see or set. It is not part of this resource. An update sends back the value the API returns, so the override is kept.
