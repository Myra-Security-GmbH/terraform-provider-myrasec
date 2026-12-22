# Myra Security provider

The myrasec provider is used to interact with the Myra Security API

## Basic Configuration

In order to use the Myra Security Provider you first need your API_KEY and your API_SECRET.

## Example Usage
```hcl
terraform {
  required_providers {
    myrasec = {
      source  = "Myra-Security-GmbH/myrasec"
      version = "~> 1.0.0"
    }
  }
}

# Configure the Myra Security Provider
provider "myrasec" {
  api_key = "${var.myra_api_key}"
  secret = "${var.myra_api_secret}"
}
...
```

In case you prefer to use the API token for authentication, you can use this token, too:
```
# Configure the Myra Security Provider
provider "myrasec" {
  api_token = "${var.myra_api_token}"
}
```

## Argument Reference

The following arguments are supported in the `provider` block. Most of them can also be set through the environment variable named next to it.

* `api_key` (Optional) The API key. Environment variable `MYRASEC_API_KEY`.
* `secret` (Optional) The secret part of the API key. Environment variable `MYRASEC_API_SECRET`.
* `api_token` (Optional) An API token, used instead of `api_key` and `secret`. Environment variable `MYRASEC_API_TOKEN`.
* `language` (Optional) The API language. Default `en`.
* `api_base_url` (Optional) API base URL with the `%s` placeholder for the API method. It must use `https`. A plain `http` URL is refused unless it points to the local machine or `allow_insecure_http` is set. Default `https://apiv2.myracloud.com/%s`. Environment variable `MYRASEC_API_BASE_URL`. The URL must end with the placeholder. See [Wrong API base URL](#wrong-api-base-url).
* `api_cache_ttl` (Optional) Lifetime of cached API responses in seconds. Default `30`. A refresh takes DNS records, redirects and IP filters from one list request per 250 objects for that time. With `0` nothing is cached and each of them is read with a request of its own. Environment variable `MYRASEC_API_CACHE_TTL`.
* `api_rate_limit` (Optional) Maximum number of requests per second the provider sends to the API. `0` removes the limit. Default `5`. Environment variable `MYRASEC_API_RATE_LIMIT`. See [Request rate](#request-rate).
* `allow_insecure_http` (Optional) Allow a plain `http` API base URL on a host other than the local machine. The API credentials are sent in clear text then, use it for a test endpoint only. Default `false`. Environment variable `MYRASEC_ALLOW_INSECURE_HTTP`.
* `proxy` (Optional) URL of a proxy for the API requests, for example `http://proxy.example.com:3128`. The scheme is required: `http`, `https`, `socks5` and `socks5h` are supported. The URL can carry the credentials for the proxy (`http://user:password@proxy.example.com:3128`), with reserved characters such as `#`, `/`, `?` or `@` percent-encoded. Only a proxy reached over `https` receives them encrypted. Environment variable `MYRASEC_PROXY`. See [Transport](#transport) for the details and for the behaviour without it.

## Transport

The provider refuses redirects from `https` to `http` and redirects to another host. Requests that fail with HTTP status 429 are retried, with the delay from the `Retry-After` header when the API sends one. Read requests are also retried on 500, 502, 503 and 504. Write requests are retried on 503 only when the response carries `Retry-After`, and never on 500, 502 and 504, as the API may have applied them already.

The writes of `myrasec_settings` and `myrasec_tag_settings` are the exception. The API was seen to answer such a write with HTTP status 500 while other writes were on their way. The provider therefore sends a settings write alone: its other writes wait until that write has its answer, whatever `-parallelism` is set to. Reads do not wait for a settings write. This covers the writes of one provider configuration. The writes of another configuration (an alias), of another Terraform run and of other API clients are not held back, so a settings write that is answered with 500 all the same is sent up to three times. It sets every setting to an absolute value, so a repeated write applies nothing twice.

A write that waits for its turn uses up the time of its operation (the `timeouts` block of the resource). A write that still waits when that time is over is not sent and the operation fails. The same holds for a run that is cancelled. An operation that sends several writes can have sent some of them by then. Settings writes are sent one after the other and every other write waits for them. The operations that write therefore have at least 5 minutes by default, where they had 30 seconds up to v1.89.0. The writes that waited are then sent at the request rate (`api_rate_limit`) like every other request, not all at the moment the settings write has its answer. A request that was sent has up to 30 seconds for its answer. A write the API refuses with HTTP status 429 is repeated after the delay the API asks for. When the operation has ended by then, the repeat is not sent.

Without `proxy` the requests follow the proxy settings of the environment (`HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`). A configured `proxy` replaces them for this provider only and `NO_PROXY` is not evaluated. Requests to an API on the local machine (`localhost` or a loopback address) are never sent through a proxy, in both cases.

Lists are read in pages of 250 entries. An import whose final read fails reports the error instead of a resource with an empty ID.

## Request rate

The provider sends at most 5 requests per second, whatever `-parallelism` is set to. A run therefore takes at least 200 ms per request, which adds up for a configuration with many resources.

`api_rate_limit` changes the limit, `0` removes it:

```hcl
provider "myrasec" {
  api_rate_limit = 20
}
```

Raise the value with care. The platform in front of the API limits the requests of a client address as well. It refuses requests above its limit with HTTP status 429 and can block an address that keeps sending too fast for some time. Other runs behind the same address (CI runners, NAT) share that limit and that block. The provider retries a refused request, see [Transport](#transport). Lower the value when a run fails with status 429 or the API stops answering.

## Variables
Some attributes in the resources require specific values, therefore we created a list of variables that you can import to your terraform project:
[Variable list](variables.md)

## Wrong API base URL

The API answers a path it does not know like an object that does not exist. With a wrong path in `api_base_url` every object would look deleted. Before the provider drops a resource from the state or destroys one, it therefore asks the API for the user of the credentials (`user/me`). When that request is answered with "does not exist" or HTTP 404 as well, the provider keeps the resource and reports that the API does not know `api_base_url`. A gateway in front of the API has to let this request through.
