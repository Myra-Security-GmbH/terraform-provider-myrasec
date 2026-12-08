# myrasec_redirect

Provides a Myra Security redirect resource.

## Example usage

```hcl
# Create a new redirect
resource "myrasec_redirect" "redirect" {
  subdomain_name = "www.example.com"
  matching_type  = "exact"
  type           = "permanent"
  source         = "/index_old"
  destination    = "/index_new"
}
```

## Import example
Importing an existing redirect requires the subdomain and the ID of the redirect you want to import.
```hcl
terraform import myrasec_redirect.redirect www.example.com:0000000
```

## Argument Reference

The following arguments are supported:

* `redirect_id` (*Computed*) ID of the redirect.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `subdomain_name` (**Required**) The Subdomain for the redirect. To point to the "General domain", you can use the `ALL-0000` (where `0000` is the ID of the domain). The API keeps the subdomain of a redirect, so changing it forces a new redirect.
* `matching_type` (**Required**) Type to match the redirect. Valid types are: `exact`, `prefix` and `suffix`.
* `source` (**Required**) Location to match against.
* `destination` (**Required**) Target where redirect should point to.
* `comment` (Optional) A comment to describe this redirect.
* `type` (**Required**) Type of redirection. Valid types are: `permanent` and `redirect`.
* `enabled` (Optional) Define wether this redirect is enabled or not. Default `true`.
* `expert_mode` (Optional) Disable redirect loop detection. Default `false`.
* `sort` (Optional) The ascending order for the redirect rules. Without it a new redirect is placed behind the existing ones of the subdomain and takes over the value the API holds for it from then on. A redirect that is replaced is placed behind the others again. See the note below.

**NOTE** The API keeps `sort` unique among the redirects of one subdomain. A write that asks for a value another redirect has moves that one and every one above it up by one (nothing moves at 2147483647). Leave `sort` out or give every redirect of the subdomain its own value.

A redirect without `sort` is created behind the highest value in use, so it takes effect after all existing redirects of the subdomain. It then follows the value the API gives it and moves no other redirect. Configure `sort` for a redirect that has to win over existing ones.

A configured value can land on a redirect without `sort` that holds it at that moment, for example when both are created in one apply. The API then moves that redirect and every one above it, configured ones included. The next apply sets the configured ones back, which can move others again: it may take more than one apply. Two equal configured values never settle.

Limits:

* New redirects without `sort` are placed one after the other within one provider configuration only. An alias, a parallel run or a change in the dashboard can take the same value.
* The create of a redirect without `sort` fails when the highest value in use is 2147483646 or more.
* An API key or token that sees only some of the redirects of a subdomain cannot place a new one reliably, because the API orders all of them.
* A configured `sort` that Terraform is told to ignore (`ignore_changes`) is sent with the value of the state.
* Changed in version 1.88.0: earlier versions created a redirect without `sort` with the value `0`, which put it in front of the others. They also reset `sort` to `0` when it was removed from the configuration. Now a new redirect comes last and an existing one keeps the value it has.

## Timeouts

The `create` and `update` operations default to 5 minutes. The limit covers the wait for other writes of this provider configuration to the redirects of the same subdomain and the read of their `sort` values. A write that was sent is finished. Override the limits with a `timeouts` block when needed for larger configurations or slower API responses.
