# myrasec_cache_setting

Provides a Myra Security cache setting resource.

## Example usage

```hcl
# Create a new cache setting
resource "myrasec_cache_setting" "index" {
    subdomain_name = "www.example.com"
    type           = "exact"
    path           = "/index"
    ttl            = 2678400
    not_found_ttl  = 3600
    comment        = "Cache setting for /index"
}
```

## Import example
Importing an existing cache setting requires the subdomain and the ID of the cache setting you want to import.
```hcl
terraform import myrasec_cache_setting.index www.example.com:0000000
```

## Argument Reference

The following arguments are supported:

* `setting_id` (*Computed*) ID of the cache setting.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `subdomain_name` (**Required**) The Subdomain for the cache setting. To point to the "General domain", you can use the `ALL-0000` (where `0000` is the ID of the domain).
* `type` (**Required**) Type how path should match. Valid types are: `exact`, `prefix` and `suffix`.
* `path` (**Required**) Path which must match to cache response.
* `ttl` (**Required**) Time to live.
* `not_found_ttl` (**Required**) How long an object will be cached. Origin responses with the HTTP codes 404 will be cached.
* `sort` (Optional) The order in which the cache rules take action as long as the cache sorting is activated. Without it a new cache setting is placed behind the existing ones of the subdomain and takes over the value the API holds for it from then on. A cache setting that is replaced is placed behind the others again. See the note below.
* `enabled` (Optional) Define wether this cache setting is enabled or not. Default `true`.
* `enforce` (Optional) Enforce cache TTL allows you to set the cache TTL (Cache Control: max-age) in the backend regardless of the response sent from your Origin. Default `false`.
* `comment` A comment to describe this cache setting.

**NOTE** Two cache settings of one subdomain must not have the same configured `sort`. A create, an update that changes `sort` and a replacement (which is a create) can ask for a value another cache setting of the subdomain has. The API then moves that one and every one with a higher value up by one. Only for the highest value, 2147483647, it moves nothing. A moved cache setting with a configured `sort` shows the change in the next plan and its apply sets the value back, which can move others again: it may take further applies until all configured values hold. Two equal configured values never settle. With distinct configured values a move still happens when a cache setting without `sort` holds one of them at that moment, for example after both kinds were created in one apply. A cache setting without `sort` gets the value behind the highest one when it is created and follows the API from then on: an update sends the value the API holds for it and no change is planned when the API moves it. With a configured `sort` that Terraform is told to ignore (`ignore_changes`), an update still sends the value of the state. Its create fails and asks for a configured `sort` when the highest value in use is 2147483646 or more. An API key or token that sees only some of the cache settings of a subdomain cannot place a new one reliably, because the API orders all of them. Earlier versions of the provider reset `sort` to the default `0` when it was removed from the configuration, now the cache setting keeps the value it has.

## Timeouts

The `create` and `update` operations default to 5 minutes. Their timeout includes the time spent waiting for other writes to the cache settings of the same subdomain, which the provider sends one after the other, as well as the API requests. Override these limits with a `timeouts` block when needed for larger configurations or slower API responses.
