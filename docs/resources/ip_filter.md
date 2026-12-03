# myrasec_ip_filter

Provides a Myra Security IP filter resource.

You can create 3 different types of IP filters:
* BLACKLIST
* WHITELIST
* WHITELIST_REQUEST_LIMITER

## Example usage

```hcl
# Create a new IP filter
resource "myrasec_ip_filter" "filter" {
  subdomain_name = "www.example.com"
  type           = "BLACKLIST"
  value          = "192.168.0.1/32"
  enabled        = true
}
```

## Import example
Importing an existing IP filter requires the subdomain and the ID of the IP filter you want to import.
```hcl
terraform import myrasec_ip_filter.filter www.example.com:0000000
```

## Argument Reference

The following arguments are supported:

* `filter_id` (*Computed*) ID of the IP filter.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `subdomain_name` (**Required**) The subdomain for the IP filter. To point to the "General domain", you can use the `ALL-0000` (where `0000` is the ID of the domain).
* `type` (**Required**) Type of the IP filter. Valid types are: `BLACKLIST`, `WHITELIST` and `WHITELIST_REQUEST_LIMITER`.
* `value` (**Required**) The value of an IPFilter rule can contain a single IP address or a CIDR notation. IPv4 and IPv6 both are supported. If the type is `WHITELIST` or  `BLACKLIST`, then the value can be a single or range of IPv4 addresses or single IPv6 address.If the type is `WHITELIST_REQUEST_LIMITER`, then the value can be a single or range of IPv4 or IPv6 addresses
* `enabled` (Optional) Enable or disable a filter. Default `true`.
* `expire_date` (Optional) Expiry date schedules the deactivation of the filter. If none is set, the filter will be active until manual deactivation. The value is an RFC3339 date (`2027-01-01T12:00:00+01:00`), the offset may also be written without the colon as the API returns it (`2027-01-01T12:00:00+0100`). It is compared as a point in time, so the same instant written with another time zone offset causes no diff. A fraction of a second is dropped. An unset date is read back as an empty string.
* `comment` (Optional) A comment to describe this IP filter. Default `""`.

## Notes

* When the API refuses to create the filter and the subdomain already has a filter with the same `type`, `value` and `enabled` flag, the provider takes that filter over and reports a warning. The comment and the expire date of the existing filter stay as they are until the next apply. An existing filter that differs in one of the three is not taken over and the create fails. The lookup compares the `value` as the API stores it: the network address with its prefix length (`192.0.2.0/24`, not `192.0.2.1/24` or `192.0.2.0`) and an IPv6 address in its short form (`2001:db8::1/128`). For a value written in another way the create fails.
