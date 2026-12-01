# myrasec_api_token

Provides a Myra Security API token resource. An API token is a bearer credential that carries the permissions of the user who created it. Unlike an API key it can be disabled and it can expire.

## Example usage

```hcl
# Create a new API token
resource "myrasec_api_token" "example" {
  name        = "Example"
  expiry_date = "2027-01-01T00:00:00+01:00"
}
```

## Import example
Importing an existing API token requires the name and the ID of the API token you want to import.
```hcl
terraform import myrasec_api_token.example example:0000000
```

The format is `<name>:<token_id>`. The name is informational and is refreshed from the API. It may contain colons: the ID is the part after the last colon. The token string of an imported API token is not known, see the notes below.

## Argument Reference

The following arguments are supported:

* `token_id` (*Computed*) ID of the API token.
* `user_id` (*Computed*) ID of the user the API token belongs to.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `name` (**Required**) Name of the API token.
* `enabled` (Optional) Whether the API token can be used for authentication. A disabled token is rejected by the API. Default `true`.
* `expiry_date` (Optional) Point in time after which the API token is rejected, in the RFC3339 format (e.g. `2027-01-01T00:00:00+01:00`). Omit it for a token that does not expire. Removing the attribute from the configuration removes the expiry date of the token.
* `token` (*Computed*) The bearer token. The API returns it only when the token is created, so it is known for tokens created by this resource and empty for imported tokens. The attribute is sensitive: it is hidden in plans and CLI output but stored in the state.

## Notes

The `token` is only sent once, when creating a new API token. After this, the `token` won't be communicated again. The provider keeps the stored value on later reads. Treat the state as a secret.

The API token belongs to the user of the credentials the provider is configured with and carries the permissions of that user. Tokens of other users cannot be managed. The API shows a user only their own tokens, so the provider records the owner in `user_id`. When the provider is later configured with the credentials of another user, refresh, update and destroy fail with an error instead of treating the token as deleted: the token would otherwise leave the state while it still works for its owner. Disable or destroy the tokens with the credentials of their owner before switching to another user.

An update is refused when `name`, `enabled` or `expiry_date` were changed outside of Terraform after the plan was made, for example a token that was disabled in the meantime. Run `terraform plan` again to review the change before applying.

The API validates `expiry_date` against the start of the current day: a value before today is rejected, a value earlier today is accepted but the token cannot be used. Use a point in the future. The check also runs on every update, so a token whose `expiry_date` lies before today cannot be renamed, enabled or disabled until the date is moved to the future or removed.

The API reserves one token name for internal use. Creating a token with that name or renaming a token to it is rejected with an API error. A token that already carries that name cannot be updated, it can only be destroyed.

Disabling or destroying the API token the provider itself authenticates with (`api_token` in the provider configuration) locks the provider out: every following request is rejected. Do not manage that token in the configuration that uses it.

The date of the last use of a token is not part of this resource, because it changes with every request made with the token. It is available in the `myrasec_api_tokens` data source.
