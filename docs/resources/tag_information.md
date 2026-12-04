# myrasec_tag_information

Provides a Myra Security tag information resource.

## Example usage

```hcl
# Create a new tag information
resource "myrasec_tag_information" "example" {
    tag_id  = 0000
    key     = "example key"
    value   = "example value"
    comment = "example comment"
}
```

## Import example
Importing an existing tag information requires the tagID and the ID of the tag information you want to import.
```hcl
// terraform import myrasec_tag_information.example {TAG_ID}:{INFORMATION_ID}
terraform import myrasec_tag_information.example 0000000:0000000
```

## Argument Reference

The following arguments are supported:

* `tag_id` (**Required**) ID of the tag.
* `information_id` (*Computed*) ID of the tag information.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `key` (**Required**) An arbitrary key.
* `value` (**Required**) An arbitrary value.
* `comment` (Optional) A comment to describe this tag information. Default `""`.

## Notes

* The API accepts several tag information with the same `key`, `value` and `comment` on one tag. A failed create is therefore reported as an error and never followed by a takeover of an existing information.
* When the create fails with a server error or without an answer, the API may have stored the information all the same. Check the tag before the next apply, otherwise the next apply can create a second information with the same key. An information that was stored can be imported, see the import example.
