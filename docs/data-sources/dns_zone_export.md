# myrasec_dns_zone_export

Exports the DNS zone of a domain the way the API renders it, as a BIND zone file or as JSON. Use this data source to keep a copy of the zone or as the starting point for a zone in another DNS system.

## Example usage

```hcl
# The zone with the addresses of Myra for the protected subdomains
data "myrasec_dns_zone_export" "zone" {
  domain_name = "example.com"
}

# The zone with the stored records of the protected subdomains
data "myrasec_dns_zone_export" "origin" {
  domain_name = "example.com"
  ip_target   = "origin"
}

output "zone_file" {
  value = data.myrasec_dns_zone_export.zone.content
}
```

## Argument Reference

The following arguments are supported:

* `domain_name` (**Required**) Name of the domain whose zone is exported. It has to be the exact name of a domain. A parent domain or a domain below the name is not used. A name that is not in the domain list of the credentials is an error.
* `ip_target` (Optional) Decides how the protected subdomains are exported, see [What the export contains](#what-the-export-contains). `myra` exports them with the addresses of Myra, `origin` with their stored records. Default: `myra`.
* `format` (Optional) Format of the export. `bind` returns a BIND zone file, `json` the complete JSON answer of the API as text for `jsondecode`. The zone is the only element of a list inside that answer. Default: `bind`.

## Attributes Reference

* `content` The exported zone as the API returned it.

## What the export contains

* Records that are not enabled are left out.
* An active A, AAAA or CNAME record is protected as long as neither the record nor the domain is paused. With `ip_target = "myra"` the protected records of a name are exported once, with the addresses of Myra. With `ip_target = "origin"` they are exported as they are stored.
* Every other record is exported as it is stored, with both targets. That applies to the records of a paused domain, to paused records, to records that are not active and to the records of every other type, MX and TXT for example.

An export of a paused domain holds the addresses of the origin servers, also with `ip_target = "myra"`. Export the zone again once the pause has ended.

`content` is not marked as sensitive. An export with the addresses of the origin servers shows them in the plan, in outputs and in the state.

## The content is not stable

The API builds the export at the time of the request:

* The serial number of the zone is taken from the time of the request.
* The name server records and the primary name server of the SOA record come from a DNS lookup of the domain name at that time. They are what the public DNS answers. Before the domain is delegated to Myra these are the name servers of the previous provider. Their order can differ between two requests.

So `content` differs between two runs although the zone did not change. A resource that takes it as an input, a file for example, shows a change with every plan. To see what changed in the zone, compare two exports without the SOA record and without the name server records.

Check the SOA record and the name server records before the zone is loaded into another DNS system. They describe the delegation at the time of the export, not the target system.

## Notes

* The export needs read access to the domain. A domain that is listed for the credentials but not readable ends the read with the error `Forbidden (403)`.
