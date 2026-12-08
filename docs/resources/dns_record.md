# myrasec_dns_record

Provides a Myra Security DNS record resource.

-> To manage DNS records, you need a domain. You can create a new domain, import an existing one or load an existring one as a data source as described [here](domain.md)

## Example usage

```hcl
# Create a DNS record
resource "myrasec_dns_record" "www-example-domain" {
    domain_name = "example.com"
    name        = "www"
    record_type = "A"
    value       = "192.168.0.1"
    ttl         = 300
    active      = true
    enabled     = true

    upstream_options {
        backup       = false
        down         = false
        fail_timeout = "1"
        max_fails    = 100
        weight       = 1
    }
}
```

## Referring to a DNS record from other resources

Once the record exists, `name` holds its full name (`www.example.com`), also when the configuration writes it relative to the domain (`www`). A resource that takes its `subdomain_name` from the `name` of a record written that way gets another value during the apply than in the plan. The first apply then fails with `Provider produced inconsistent final plan`, a second apply succeeds.

Write the full name in `name`, in lower case and without a trailing dot, when other resources refer to it:

```hcl
resource "myrasec_dns_record" "www" {
    domain_name = "example.com"
    name        = "www.example.com"
    record_type = "A"
    value       = "192.168.0.1"
    ttl         = 300
}

resource "myrasec_redirect" "redirect" {
    subdomain_name = myrasec_dns_record.www.name
    matching_type  = "exact"
    type           = "permanent"
    source         = "/index_old"
    destination    = "/index_new"
}
```

## Import example
Importing an existing DNS record requires the domain name and the ID of the DNS record you want to import.
```hcl
terraform import myrasec_dns_record.www example.com:0000000
```

## Argument Reference

The following arguments are supported:

* `record_id` (*Computed*) ID of the DNS record.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `domain_name` (**Required**) The Domain for the DNS record.
* `record_type` (**Required**) A record type to identify the type of a record. Valid types are: `A`, `AAAA`, `MX`, `CNAME`, `TXT`, `NS`, `SRV`, `CAA`, `PTR` and `DS`.
* `name` (**Required**) Subdomain name of a DNS record. A name relative to the domain (`www`) is accepted. The attribute holds the full name (`www.example.com`) once the record exists, see [Referring to a DNS record from other resources](#referring-to-a-dns-record-from-other-resources).
* `value` (**Required**) Depends on the record type. Typically an IPv4/6 address or a domain entry. The trailing dot of a host name is optional for `CNAME`, `MX`, `NS`, `SRV` and `PTR` records. For `CNAME`, `MX`, `NS` and `SRV` records the attribute holds the value as the API answers it, with the trailing dot. For `PTR` records it holds the value without the dot.
* `ttl` (**Required**) Time to live.
* `alternative_cname` (*Computed*) The alternative CNAME that points to the record.
* `alternative_cname_dnssec` (*Computed*) The alternative CNAME in the DNSSEC-signed zone (`ax4z-s.com`) that points to the record. Empty when no signed alias exists, for example on reverse mapping domains.
* `active` (Optional) Define whether this subdomain should be protected by Myra or not. Default `true`.
* `enabled` (Optional) Define whether this DNS record is enabled or not. Default `true`.
* `paused` (Optional) Define whether the subdomain of this DNS record is paused. Only used for `A`, `AAAA` and `CNAME` records. It is ignored for every other record type and reads `false` there. Without the attribute the record keeps the value it has. The value belongs to the subdomain: an update applies it to every `A`, `AAAA` and `CNAME` record with the same name, so set the same value on each of them.
* `priority` (Optional) Priority of MX records.
* `port` (Optional) Port for SRV records.
* `weight` (Optional) Weight for SRV records.  
* `caa_tag` (Optional) Tag value for CAA records. Available values are `issue`, `issuewild`, `issuemail`, `issuevmc`, `iodef`, `contactemail` and `contactphone`.  
* `caa_flags` (Optional) Flags value for CAA records.  
* `encryption` (Optional) Encryption for DS records. Available values are `3` (DSA/SHA1), `5` (RSA/SHA1), `6` (DSA-NSEC3-SHA1), `7` (RSASHA1-NSEC3-SHA1), `8` (RSA/SHA-256), `10` (RSA/SHA-512), `12` (GOST R 35.10-2001), `13` (ECDSA-P256/SHA256), `14` (ECDSA-P384/SHA384), `15` (ED25519) and `16` (ED448).  
* `hash_type` (Optional) Hash type for DS records. Available values are `1` (SHA-1), `2` (SHA-256), `3` (GOST R 34.11-94) and `4` (SHA-384).  
* `identificationnumber` (Optional) ID (key tag) for DS records.  
* `comment` (Optional) A comment to describe this DNS record. Default `""`.
* `upstream_options` (Optional) Loadbalancing settings.
* `upstream_options.upstream_id` (*Computed*) ID of the upstream settings.
* `upstream_options.created` (*Computed*) Date of creation.
* `upstream_options.modified` (*Computed*) Date of last modification.
* `upstream_options.backup` (Optional) Marks the server as a backup server. It will be used when the primary servers are unavailable. Cannot be used in combination with "Preserve client IP on the same upstream". Default `false`.
* `upstream_options.down` (Optional) Marks the server as unavailable. Default `false`.
* `upstream_options.fail_timeout` (Optional) Double usage: 1. Time period in which the max_fails must occur until the upstream is deactivated. 2. Time period the upstream is deactivated until it is reactivated. The time during which the specified number of unsuccessful attempts "Max fails" to communicate with the server should happen to consider the server unavailable. Also the period of time the server will be considered unavailable. A number of seconds or a number with the unit `s` (seconds), `m` (minutes), `h` (hours) or `d` (days), for example `"30"`, `"30s"` or `"5m"`. The API stores the value in seconds, a value with a unit and its number of seconds are the same setting. Default `"1"` (one second).
* `upstream_options.max_fails` (Optional) The number of unsuccessful attempts to communicate with the server that should happen in the duration set by "Fail timeout" to consider the server unavailable. Also the server is considered unavailable for the duration set by "Fail timeout". Setting the value to zero disables the accounting of attempts. What is considered an unsuccessful attempt is defined by the "Next upstream error handling". Default `100`.
* `upstream_options.weight` (Optional) Weight defines the count of requests a upstream handles before the next upstream is selected. Default `1`.

The Myra IP addresses a record is served from are only available from the data source `myrasec_dns_records` (`endpoints_ipv4` and `endpoints_ipv6`): the API returns them with the list of records only.
