# myrasec_maintenance

Provides a Myra Security maintenance resource.

## Example usage

```hcl
# Create a new maintenance
resource "myrasec_maintenance" "maintenance" {
    content        = "<html><body>Page</body></html>"
    subdomain_name = "www.example.com"
    start          = "2022-07-01T00:00:00+02:00"
    end            = "2022-07-31T23:59:59+02:00"
}
```

## Import example
Importing an existing maintenance requires the subdomain and the ID of the maintenance you want to import.
```hcl
terraform import myrasec_maintenance.maintenance www.example.com:00000000
```

## Argument Reference

The following arguments are supporeted:

* `maintenance_id` (*Computed*) ID of the maintenance.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `subdomain_name` (**Required**) The subdomain name for the maintenance.
* `start` (**Required**) The scheduled start date for the maintenance.
* `end` (**Required**) The planned end date for the maintenance.
* `content` (Optional) The HTML content of the maintenance. Exactly one of `content` and `content_from` is required.
* `content_from` (Optional) Name of a subdomain whose maintenance page is copied, instead of `content`. See [Copying the content](#copying-the-content).
* `content_hash` (*Computed*) In the tfstate file only the hash of the content is stored.
* `active` (*Computed*) Status if the maintenance page is active or not.

## Copying the content

With `content_from` the API copies the page of another subdomain. It takes the maintenance of that subdomain with the latest start, which can be one that is scheduled for the future. The subdomain has to belong to the same organization and needs at least one maintenance.

```hcl
# The maintenance that provides the page
resource "myrasec_maintenance" "shop" {
    content        = "<html><body>Page</body></html>"
    subdomain_name = "shop.example.com"
    start          = "2022-07-01T00:00:00+02:00"
    end            = "2022-07-31T23:59:59+02:00"
}

# Create a new maintenance with the page of another subdomain
resource "myrasec_maintenance" "copy" {
    content_from   = myrasec_maintenance.shop.subdomain_name
    subdomain_name = "www.example.com"
    start          = "2022-07-01T00:00:00+02:00"
    end            = "2022-07-31T23:59:59+02:00"
}
```

* When the source is managed in the same configuration, reference its resource as shown above. With a plain string Terraform does not create the source first, so the copy can fail or take an older page.
* The page is copied when the maintenance is created and again when `content_from` names another subdomain. Another letter case or a trailing dot is not another subdomain. A later change of the source page is not taken over.
* To copy the page again, replace the resource (`terraform apply -replace=myrasec_maintenance.copy`). Terraform deletes the maintenance before it creates the new one, so the subdomain has no maintenance for a moment.
* The API does not return the source. After an import `content_from` is empty in the state, so a configuration with `content_from` copies the page again with the first apply.
* The provider cannot compare the page with its source. A page that was edited outside of Terraform changes the `content_hash` in the state, which `terraform plan -refresh-only` shows. A normal plan shows no change.
