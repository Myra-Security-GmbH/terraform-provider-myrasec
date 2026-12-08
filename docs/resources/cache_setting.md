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

**NOTE** The API keeps `sort` unique among the cache settings of one subdomain. A write that asks for a value another cache setting has moves that one and every one above it up by one (nothing moves at 2147483647). Leave `sort` out or give every cache setting of the subdomain its own value.

A cache setting without `sort` is created behind the highest value in use, so it takes effect after all existing cache settings of the subdomain. It then follows the value the API gives it and moves no other cache setting. Configure `sort` for a cache setting that has to win over existing ones.

A configured value can land on a cache setting without `sort` that holds it at that moment, for example when both are created in one apply. The API then moves that cache setting and every one above it, configured ones included. The next apply sets the configured ones back, which can move others again: it may take more than one apply. Two equal configured values never settle.

Limits:

* New cache settings without `sort` are placed one after the other within one provider configuration only. An alias, a parallel run or a change in the dashboard can take the same value.
* The create of a cache setting without `sort` fails when the highest value in use is 2147483646 or more.
* An API key or token that sees only some of the cache settings of a subdomain cannot place a new one reliably, because the API orders all of them.
* A configured `sort` that Terraform is told to ignore (`ignore_changes`) is sent with the value of the state.
* Changed in version 1.88.0: earlier versions created a cache setting without `sort` with the value `0`, which put it in front of the others. They also reset `sort` to `0` when it was removed from the configuration. Now a new cache setting comes last and an existing one keeps the value it has.

## Timeouts

The `create` and `update` operations default to 5 minutes. The limit covers the wait for other writes of this provider configuration to the cache settings of the same subdomain and the read of their `sort` values. A write that was sent is finished. Override the limits with a `timeouts` block when needed for larger configurations or slower API responses.
