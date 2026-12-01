# myrasec_tag_information

Use this data source to look up tag information.

## Example usage

```hcl
# Look for a tag information
data "myrasec_tag_information" "tag_information" {
  filter {
    tag_id = "0000"
    key    = "example-key"
  }
}

# Look for the information of the tags that are assigned to a subdomain
data "myrasec_tag_information" "subdomain" {
  filter {
    subdomain_name = "www.example.com"
  }
}
```

## Argument Reference

The following arguments are supported:

* `filter` (**Required**) One or more values to filter the tag information.

### filter
* `tag_id` (Optional) The ID of the tag to list the information of. Conflicts with `subdomain_name`.
* `subdomain_name` (Optional) The name of a subdomain. The information of every tag of the type `INFORMATION` that is assigned to this subdomain is listed. Conflicts with `tag_id`.
* `key` (Optional) Only information with this text in its key or in its value is listed. The letter case does not count. The text is taken as it is, it has no wildcards.

Without `tag_id` and without `subdomain_name` the information of every tag that is not a global tag is listed, whatever the type of the tag. This lookup sends one request per tag. Use `tag_id` or `subdomain_name` where one of them fits.

## Attributes Reference
* `information` A list of tag information.

### information
* `id` The ID of the tag information.
* `created` Date of creation.
* `modified` Date of last modification.
* `tag_id` The ID of the tag. It is `0` in a lookup by `subdomain_name`, the API does not name the tag there.
* `key` Key of the information.
* `value` Value of the information.
* `comment` A comment to describe this tag information.

## Lookup by subdomain

* The list holds the information of the tags that are assigned to exactly this name. A tag that is assigned to the whole domain is not part of it. To list the information of those tags pass `ALL-0000` as `subdomain_name`, where `0000` is the ID of the domain. `ALL` has to be written in upper case.
* The name has to be passed in the form the subdomain is stored in. This also applies to an internationalized name.
* A name that no tag is assigned to gives an empty list, also when the subdomain does not exist.
* The information is ordered by its ID.
