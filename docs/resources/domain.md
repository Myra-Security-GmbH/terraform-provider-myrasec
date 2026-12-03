# myrasec_domain

Provides a Myra Security domain resource.

## Example usage

```hcl
# Create a domain
resource "myrasec_domain" "example-domain" {
    name        = "example.com"
    auto_update = true
}
```

## Import example
Importing an existing domain requires the domain name or the domain ID of the domain you want to import.
```hcl
terraform import myrasec_domain.example example.com
```
or  
```hcl
terraform import myrasec_domain.example 0000000
```
## Argument Reference

The following arguments are supported:

* `domain_id` (*Computed*) ID of the domain.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `name` (**Required**) Domain name.
* `auto_update` (Optional) Auto update flag for the domain. Default `true`.
* `auto_dns` (Optional) Scan and import the existing DNS records of the domain when it is created. The result may be incomplete depending on the DNS provider. Only used on create, a later change has no effect. Default `false`.
* `environment` (Optional) Environment of the domain, `live` or `test`. Without the attribute the domain keeps the environment it has. A new domain always starts as `live`: for another value the provider sends a second request after the create. When that request fails the create reports a warning and the domain stays `live`, apply again to set the environment.
* `template` (Optional) A text the API stores with the domain, up to 128 characters. Without the attribute the domain keeps the value it has, an empty string removes it. Terraform shows the removal as `(known after apply)` in the plan.
* `reversed` (*Computed*) Whether the domain is reversed.
* `verified` (*Computed*) Whether domain ownership is verified. Defaults to `true` if the API does not return verification status.

A domain with `verified = false` is stored but is not published: ownership verification is pending or has been revoked. Reading or updating such a domain returns a warning, including reads during creation, refresh and import. The `myrasec_domain_verification` data source and the Myra dashboard show the reason and the TXT record to publish. Terraform does not verify the domain.
