# myrasec_subdomains

Use this data source to list the subdomains of one domain or of every domain of the organization the credentials belong to.

## Example usage

```hcl
# All subdomains of the domain "example.com"
data "myrasec_subdomains" "example" {
    filter {
        domain_name = "example.com"
    }
}

# Subdomains whose name starts with "www.", across all domains
data "myrasec_subdomains" "www" {
    filter {
        name  = "www."
        match = "^www\\."
    }
}

output "example_subdomains" {
    value = data.myrasec_subdomains.example.subdomains[*].name
}
```

## Argument Reference

The following arguments are supported:

* `filter` (Optional) At most one filter block. Without it the subdomains of every domain of the own organization are listed.

### filter
* `domain_name` (Optional) Name of the domain whose subdomains are listed. A domain with this name has to exist, the name of a subdomain is not accepted.
* `name` (Optional) Part of the subdomain name. Subdomains whose name contains it are listed, the letter case does not matter.
* `match` (Optional) A regex in [RE2 syntax](https://github.com/google/re2/wiki/Syntax) that is applied on the subdomain name. It is evaluated by the provider after `name`, both filters can be combined.

## Attributes Reference
* `subdomains` A list of subdomains, ordered by name.

### subdomains
* `id` The ID of the subdomain.
* `name` The name of the subdomain without the trailing dot.
* `domain_name` The name of the domain the subdomain belongs to.
* `paused` Whether the API reports the subdomain as paused.

## Notes

* The API lists a subdomain only when it has an A, AAAA or CNAME record.
* Only subdomains of the organization the credentials belong to are listed. For a domain of another organization the list is empty, also when the credentials can read that domain.
* Without `domain_name` the API returns the whole list in one response and lists a name that exists in two domains only once. Name the domain for accounts with many subdomains: its list is read page by page.
* The list of a domain is read in several requests and is not a snapshot. A subdomain can be missing from it when subdomains are created or deleted while it is read.
