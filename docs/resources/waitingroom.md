# myrasec_waitingroom

Provides a Myra Security waitingroom resource.

## Example usage

```hcl
# Create a new waitingroom
resource "myrasec_waitingroom" "waitingroom" {
   name = "test"
   subdomain_name = "www.example.com"
   max_concurrent = 100
   session_timeout = 60
   wait_refresh = 30
   paths = ["test_path_1", "test_path_2"]
   content = "<html>Content</html>"
}
```

## Import example
Importing an existing waitingroom requires the subdomain and the ID of the waitingroom you want to import.
```hcl
terraform import myrasec_waitingroom.waitingroom www.example.com:0000000
```

## Argument Reference

The following arguments are supported:

* `waitingroom_id` (*Computed*) ID of the Waiting Room.
* `created` (*Computed*) Date of creation.
* `modified` (*Computed*) Date of last modification.
* `vhost_id` (*Computed*) The VHost ID for the Waiting Room.
* `subdomain_name` (**Required**) Identifies the subdomain via a FQDN (Full Qualified Domain Name) that the Waiting Room belongs to. A change replaces the Waiting Room.
* `name` (Optional) Name of the Waiting Room. The API refuses a Waiting Room without a name.
* `max_concurrent` (Optional) The maximum number of visitors allowed on the Origin server at the same time. As soon as this value is exceeded, each additional visitor is directed to the waiting room. Default `1000`.
* `session_timeout` (Optional) Defines the duration in seconds during which an inactive session may access the Origin server. If the same session does not access the server again during this time, access for that session will be disabled. Default `50`.
* `wait_refresh` (Optional) Defines the duration in seconds after which the waiting page is reloaded. If the session is not accessed again after the third reload, the session will be removed from the queue. Default `60`.
* `paths` (**Required**) Defines the paths within the apex domain or subdomain for which the waiting room is to be valid. Each path needs to be defined as a regular expression. There is no default: at least one path is needed, the API refuses an empty list. If "." is used as the path, the waiting pages and settings of all waiting rooms with a specific path of the corresponding apex domain or subdomain are overwritten.
* `content` (Optional) The HTML content of the Waiting Room. It is needed to create the Waiting Room, also when a change replaces it: the API refuses a Waiting Room without content. An update without it keeps the content the Waiting Room has.
* `content_hash` (*Computed*) In the tfstate file only the hash of the content is stored.