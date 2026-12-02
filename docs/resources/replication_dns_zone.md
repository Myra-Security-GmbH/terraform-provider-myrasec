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
* `zone_name` (**Required**) Fully qualified name of the zone, e.g. `example.com`. The name of a zone cannot be changed: another name destroys the zone and creates a new one. A name that differs only in upper and lower case or in a trailing dot is not another name. The state shows the name as the API stores it, in the case it was created with.
* `replication_method` (Optional) How the zone is transferred from the masters. Valid values are `AXFR` (the whole zone), `IXFR` (the changes only) and `IXFR_UDP` (the changes only, over UDP). Default `IXFR`.
* `masters` (**Required**) IPv4 or IPv6 addresses of the primary name servers the zone is transferred from. At least one address is required.
* `tsig_key_name` (Optional) Name of the TSIG key that signs the zone transfers. Leave it out for transfers without TSIG.
* `tsig_key_algorithm` (Optional) Algorithm of the TSIG key. Valid values are `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512`. Required with a `tsig_key_name`.
* `tsig_key` (Optional) Secret of the TSIG key. Required when a TSIG key is added to the zone and when the zone is replaced. The attribute is sensitive: it is hidden in plans and CLI output but stored in the state.

## Notes

The API never returns the `tsig_key`. The provider keeps the configured value on later reads, so a secret that was changed outside of Terraform is not detected. Treat the state as a secret.

A zone that already has a TSIG key can be managed without `tsig_key`, for example after an import: as long as `tsig_key_name` is set, the API keeps the secret it stores. Removing only `tsig_key` from the configuration therefore does not remove the secret. Set a new `tsig_key` to replace it. Remove `tsig_key_name`, `tsig_key_algorithm` and `tsig_key` to switch to transfers without TSIG, the API then drops the secret as well.

A replacement creates a new zone. A new zone with a TSIG key needs the `tsig_key`. The plan refuses another `zone_name` for a zone that is managed without it. A replacement Terraform is told to do (`-replace` or a tainted resource) is not known to the provider when it plans: Terraform deletes the zone and the creation then fails for the missing `tsig_key`. Add the `tsig_key` before such a run.

A zone can hold an override of the SOA refresh interval that not every account can see or set. It is not part of this resource. An update sends back the value the API returns, so the override is kept.
