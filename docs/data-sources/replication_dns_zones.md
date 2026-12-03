# myrasec_replication_dns_zones

Use this data source to look up replication DNS zones.

## Example usage

```hcl
# Look for a replication DNS zone
data "myrasec_replication_dns_zones" "example" {
  filter {
    search = "example.com"
  }
}
```

## Argument Reference

* `filter` (Optional) At most one filter block. Omit it to list all replication DNS zones.
* `filter.search` (Optional) Search term for the name of the zone. It is passed to the API, which also returns zones whose name only contains the term. Upper and lower case make no difference. The API reads `%` and `_` in the term as wildcards (any characters and one character).
* `filter.replication_method` (Optional) Restrict the result to zones with one transfer method. Valid values are `AXFR`, `IXFR` and `IXFR_UDP`.

## Attributes Reference

* `zones` A list of replication DNS zones.
* `zones.id` ID of the replication DNS zone.
* `zones.zone_name` Fully qualified name of the zone.
* `zones.replication_method` How the zone is transferred from the masters: `AXFR`, `IXFR` or `IXFR_UDP`.
* `zones.masters` IPv4 or IPv6 addresses of the primary name servers the zone is transferred from.
* `zones.tsig_key_name` Name of the TSIG key that signs the zone transfers, empty for transfers without TSIG.
* `zones.tsig_key_algorithm` Algorithm of the TSIG key, empty for transfers without TSIG.
* `zones.created` Date of creation.
* `zones.modified` Date of last modification.

## Notes

The secret of a TSIG key won't be part of this data source. The API never returns it.
