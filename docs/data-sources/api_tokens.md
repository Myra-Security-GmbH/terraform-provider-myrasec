# myrasec_api_tokens

Use this data source to look up the API tokens of the authenticated user.

## Example usage

```hcl
# Look for an API token
data "myrasec_api_tokens" "example" {
  filter {
    name = "Example"
  }
}
```

## Argument Reference

* `filter` (Optional) At most one filter block. Omit it to list all API tokens of the user.
* `filter.name` (Optional) Search term for the name of the API token. It is passed to the API, which also returns tokens whose name only contains the term.

## Attributes Reference

* `tokens` A list of API tokens.
* `tokens.id` ID of the API token.
* `tokens.name` Name of the API token.
* `tokens.enabled` Whether the API token can be used for authentication.
* `tokens.expiry_date` Point in time after which the API token is rejected, empty for a token that does not expire.
* `tokens.last_used_date` Date of the last authentication with the API token, empty for a token that was never used.
* `tokens.created` Date of creation.
* `tokens.modified` Date of last modification.

## Notes

The token string won't be part of this data source. It is visible only right after creating a new API token and won't be communicated again.

Only the tokens of the user the provider authenticates as are listed.
