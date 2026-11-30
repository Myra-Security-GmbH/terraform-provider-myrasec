# myrasec_current_user

Returns the user the provider is authenticated as. Use this data source to find out which account and organization an API key belongs to. It also gives the own user ID without a search.

## Example usage

```hcl
data "myrasec_current_user" "me" {}

output "organization" {
  value = data.myrasec_current_user.me.organization_name
}

locals {
  is_root_administrator = anytrue([
    for role in data.myrasec_current_user.me.root_group_roles : role.role == "ADMINISTRATOR"
  ])
}
```

## Argument Reference

This data source has no arguments.

## Attributes Reference

* `user_id` User ID as a number. `id` holds the same value as a string.
* `login` Login name.
* `email` Contact email address.
* `firstname` First name.
* `lastname` Last name.
* `organization_id` ID of the organization the user belongs to.
* `organization_name` Name of the organization the user belongs to.
* `is_indirect_customer` Whether the organization of the user belongs to another organization.
* `agent` Whether the user is an agent.
* `active` Whether the account is active.
* `locked` Whether the account is locked.
* `tfa_enabled` Whether two-factor authentication is enabled.
* `tfa_required` Whether two-factor authentication is required.
* `created` Date of creation.
* `modified` Date of last modification.
* `root_group_roles` Roles of the user in the root groups, ordered by group ID.
* `root_group_roles.group_id` ID of the root group.
* `root_group_roles.group_name` Name of the root group.
* `root_group_roles.role` Role in the group (`USER` or `ADMINISTRATOR`).

## Notes

The API reports only the roles in root groups here. Read the role in another group with [myrasec_user_group_members](user_group_members.md).

The permissions of the user are listed by [myrasec_current_user_permissions](current_user_permissions.md).
