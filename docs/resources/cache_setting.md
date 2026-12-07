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
* `sort` (Optional) The order in which the cache rules take action as long as the cache sorting is activated. Without it a new cache setting is placed behind the existing ones of the subdomain and keeps the value the API holds for it, also when the API moves it. A cache setting that is replaced is placed behind the others again. See the note below.
* `enabled` (Optional) Define wether this cache setting is enabled or not. Default `true`.
* `enforce` (Optional) Enforce cache TTL allows you to set the cache TTL (Cache Control: max-age) in the backend regardless of the response sent from your Origin. Default `false`.
* `comment` A comment to describe this cache setting.

**NOTE** Two cache settings of one subdomain must not have the same configured `sort`. The API stores each value once: a write that asks for a value in use moves the cache setting that has it and every one behind it up by one, which the next plan shows as a change. A cache setting without `sort` only asks for a value when it is created, so both kinds can be mixed. When both kinds are created in the same apply, one with a configured `sort` can still be moved once. The next plan shows that and its apply sets the value back.
