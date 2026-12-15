# myrasec_error_page

Provides a Myra Security error page resource.

## Example usage

```hcl
# Create a new error page
resource "myrasec_error_page" "500" {
    subdomain_name = "www.example.com"
    error_code     = 500
    content        = "<html><head><title>Error 500</title></head><body><h1>Error 500</h1></body></html>"
}
```

## One error page per subdomain and error code
A subdomain has one error page per error code at most. The API saves and deletes a page by its subdomain and its error code and gives it a new ID with every save. The provider therefore creates, updates and deletes the page of that subdomain and error code, whatever ID the state holds.

Manage an error code of a subdomain in one configuration only. A create overwrites the page the subdomain already has for this error code. A destroy deletes the page the subdomain has for this error code at that moment, with and without a refresh. That includes a page somebody else created or changed after the state was written.

## Import example
Importing an existing error page requires the subdomain and the error code or the ID of the error page you want to import.
```hcl
terraform import myrasec_error_page.500 www.example.com:500
```
or using the ID of the existing error page (0000000)
```hcl
terraform import myrasec_error_page.500 www.example.com:0000000
```
The ID of an error page changes with every save, so an import by ID needs the current one.
## Argument Reference

The following arguments are supported:

* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `subdomain_name` (**Required**) The Subdomain for the error page. To point to the "General domain", you can use the `ALL-0000` (where `0000` is the ID of the domain).
* `error_code` (**Required**) Error code of the error page. Valid codes are: `400`, `404`, `405`, `413`, `429`, `500`, `502`, `503`, `504` and `9999` for `blocked`.
* `content` (**Required**) HTML content of the error page.
* `content_hash` (*Computed*) In the tfstate file only the hash of the content is stored.
