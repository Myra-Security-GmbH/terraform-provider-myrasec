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

**NOTE** Two redirects of one subdomain must not have the same configured `sort`. A create, an update that changes `sort` and a replacement (which is a create) can ask for a value another redirect of the subdomain has. The API then moves that one and every one with a higher value up by one. Only for the highest value, 2147483647, it moves nothing. A moved redirect with a configured `sort` shows the change in the next plan and its apply sets the value back, which can move others again: it may take further applies until all configured values hold. Two equal configured values never settle. With distinct configured values a move still happens when a redirect without `sort` holds one of them at that moment, for example after both kinds were created in one apply. A redirect without `sort` gets the value behind the highest one when it is created and follows the API from then on: an update sends the value the API holds for it and no change is planned when the API moves it. With a configured `sort` that Terraform is told to ignore (`ignore_changes`), an update still sends the value of the state. Its create fails and asks for a configured `sort` when the highest value in use is 2147483646 or more. An API key or token that sees only some of the redirects of a subdomain cannot place a new one reliably, because the API orders all of them. Earlier versions of the provider reset `sort` to the default `0` when it was removed from the configuration, now the redirect keeps the value it has.

## Timeouts

The `create` and `update` operations default to 5 minutes. Their timeout includes the time spent waiting for other writes to the redirects of the same subdomain, which the provider sends one after the other, as well as the API requests. Override these limits with a `timeouts` block when needed for larger configurations or slower API responses.
