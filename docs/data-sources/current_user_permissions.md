# myrasec_current_user_permissions

Lists the object permissions of the user the provider is authenticated as: the ones granted to the user and the ones granted to the groups of the user and to their subgroups. Use it to check what an API key is allowed to do.

## Example usage

```hcl
data "myrasec_current_user_permissions" "editable_domains" {
  filter {
    actions      = ["EDIT"]
    object_types = ["Domain"]
  }
}

output "editable_domains" {
  value = [
    for permission in data.myrasec_current_user_permissions.editable_domains.permissions : permission.name
    if permission.object_instance != 0
  ]
}
```

## Argument Reference

* `filter` (Optional) At most one filter block. Omit it to list every permission.
* `filter.actions` (Optional) Set of actions to include. Each one of `READ`, `CREATE`, `EDIT`, `SWITCH`, `ADMIN`, `AGENT_MODE`, `USER_MODE`, `CACHE_CLEAR`, `REVIEW`, `PUBLISH`, `LOADBALANCE_READ` or `LOADBALANCE_EDIT`.
* `filter.object_types` (Optional) Set of exact object types to include, such as `Domain` or `DnsRecord`.

## Attributes Reference

* `permissions` List of permission rows, ordered by `permission_id`.
* `permissions.permission_id` ID of the permission.
* `permissions.object_permission_type` Recipient kind (`USER` or `GROUP`).
* `permissions.action` Granted action.
* `permissions.object_type` Target object type.
* `permissions.object_instance` Target object ID or zero for all instances within scope.
* `permissions.name` Display name derived from the target object.
* `permissions.value` Auxiliary value derived from the target object.
* `permissions.scopes` Set of permission IDs restricting the grant.
* `permissions.created` Date of creation.
* `permissions.modified` Date of last modification.

## Notes

A row is listed when its action is one of `actions` and its object type is one of `object_types`. A filter value that is left out matches every row. An object type the API does not know matches no row.

The whole list comes in one response. Name the actions that are needed to keep it short for accounts with many permissions. The object types are not sent to the API, the provider selects them from the answer.

Unlike [myrasec_user_permissions](user_permissions.md) this data source needs no user ID and the API reports no `parents` for its rows. The account itself is returned by [myrasec_current_user](current_user.md).
