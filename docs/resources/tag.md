# myrasec_tag

Provides a Myra Security tag resource.

## Example usage

```hcl
# Create a new tag
resource "myrasec_tag" "tag_cache" {
  name = "cache tag name"
  type = "CACHE"
  assignments  {
    type           = "SUBDOMAIN"
    title          = "www.example.com"
    subdomain_name = "www.example.com"
  }
}
```

## Import example
Importing an existing tag requires the ID of the tag you want to import.
```hcl
terraform import myrasec_tag.tag_cache tag_cache:0000000
```

## Argument Reference

The following arguments are supported:

* `tag_id` (*Computed*) ID of the tag.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `type` (**Required**) Type of the tag. Valid types are: `CACHE`, `CONFIG`, `WAF` and `INFORMATION`.
* `sort` order in which WAF tags are processed
* `global` (*Computed*) Identifies global tags.
* `comment` (Optional) A comment to describe this tag. Without the attribute the tag keeps the comment it has, an empty string removes it. Terraform shows the removal as `(known after apply)` in the plan.
* `assignments` (Optional) The domain/subDomain the tag is assigned to. A tag without the block is assigned to nothing.
* `assignments.type` (**Required**) the type of the assignment. Valid types are: `DOMAIN`, `SUBDOMAIN`. Lower case is accepted, the type is sent and stored in upper case.
* `assignments.title` (*Computed*) The name of the domain or subdomain the API returns for the assignment. A configured value is ignored, the title is taken from `assignments.subdomain_name`.
* `assignments.subdomain_name` (**Required**) The domain name or subdomain name depending on the type.
