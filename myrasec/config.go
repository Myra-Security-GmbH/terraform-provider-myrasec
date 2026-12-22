package myrasec

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Myra-Security-GmbH/terraform-provider-myrasec/version"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"

	"github.com/hashicorp/go-multierror"
)

// Config ...
type Config struct {
	APIKey      string
	Secret      string
	APIToken    string
	Language    string
	APIBaseURL  string
	APICacheTTL int
	// APIRateLimit is the number of requests per second the client sends at most, 0 removes
	// the limit. The provider attribute brings the default of the API client.
	APIRateLimit      int
	APIRetryCount     int
	APIRetrySleep     int
	AllowInsecureHTTP bool
	Proxy             string

	// network sends the requests in place of the transport of net/http and of the proxy.
	// The provider leaves it empty. A test sets it to talk to a stand-in of the API through
	// the HTTP client the provider configures.
	network http.RoundTripper
}

// validate ...
func (c Config) validate() error {
	var err *multierror.Error

	hasToken := c.APIToken != ""

	if !hasToken && c.APIKey == "" && c.Secret == "" {
		err = multierror.Append(err, fmt.Errorf("API token or API Key and API Secret is required for using the Myrasec provider"))
	}

	if !hasToken && c.APIKey == "" {
		err = multierror.Append(err, fmt.Errorf("API Key must be configured for the Myrasec provider"))
	}
	if !hasToken && c.Secret == "" {
		err = multierror.Append(err, fmt.Errorf("API Secret must be configured for the Myrasec provider"))
	}

	if c.APIBaseURL == "" {
		err = multierror.Append(err, fmt.Errorf("API base URL must be configured for the Myrasec provider"))
	} else if urlErr := validateAPIBaseURL(c.APIBaseURL, c.AllowInsecureHTTP); urlErr != nil {
		err = multierror.Append(err, urlErr)
	}

	if c.Proxy != "" {
		if _, proxyErr := parseProxyURL(c.Proxy); proxyErr != nil {
			err = multierror.Append(err, proxyErr)
		}
	}

	return err.ErrorOrNil()
}

// validateAPIBaseURL checks the configured API base URL: it must end with the one %s
// placeholder for the API method, name a host and use https. Plain http is accepted for the
// local machine and, with allow_insecure_http, for any host. Text behind the placeholder is
// refused because the API may answer some methods for such a path and not others: with a
// trailing slash it answers a read and takes a delete for one of an object that is gone.
func validateAPIBaseURL(baseURL string, allowInsecureHTTP bool) error {
	if !strings.Contains(baseURL, "%s") {
		return fmt.Errorf("API base URL must contain the %%s placeholder for the API method, for example %s", myrasec.APIBaseURL)
	}

	if strings.Count(baseURL, "%s") != 1 || !strings.HasSuffix(baseURL, "%s") {
		return fmt.Errorf("API base URL must end with the %%s placeholder for the API method and hold it once, for example %s", myrasec.APIBaseURL)
	}

	// url.Parse rejects the placeholder as a broken escape sequence
	u, err := url.Parse(strings.ReplaceAll(baseURL, "%s", "method"))
	if err != nil {
		return fmt.Errorf("API base URL is not a valid URL: %w", err)
	}

	if u.Host == "" {
		return fmt.Errorf("API base URL must name a host, for example %s", myrasec.APIBaseURL)
	}

	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowInsecureHTTP || isLoopbackHost(u.Hostname()) {
			return nil
		}

		return fmt.Errorf("API base URL uses plain http, the API credentials would be sent in clear text: use https or set allow_insecure_http = true for a test endpoint")
	default:
		return fmt.Errorf("API base URL must use https, got scheme %q", u.Scheme)
	}
}

// parseProxyURL parses the configured proxy: an absolute URL with a scheme the HTTP client
// supports, a host and a valid port. The messages never repeat the value, it can carry the
// credentials for the proxy.
func parseProxyURL(proxy string) (*url.URL, error) {
	const example = "for example http://proxy.example.com:3128"

	u, err := url.Parse(proxy)
	if err != nil {
		return nil, fmt.Errorf("proxy is not a valid URL, expected %s", example)
	}

	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy must be a URL with the scheme http, https, socks5 or socks5h, %s", example)
	}

	if u.Hostname() == "" {
		return nil, fmt.Errorf("proxy must name a host, %s", example)
	}

	if port := u.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
			return nil, fmt.Errorf("proxy must use a port from 1 to 65535, %s", example)
		}
	}

	return u, nil
}

// apiRequestTimeout limits one API request, from the moment it is sent. It is the value the
// API client sets on the HTTP client it creates itself.
const apiRequestTimeout = 30 * time.Second

// newProxyTransport returns a transport that sends its requests through the passed proxy. It
// starts from the default transport to keep its timeouts and connection settings.
//
// A request to the local machine never goes through the proxy, like with the proxy settings
// of the environment. Plain http is accepted for such an API without the opt-in because the
// request stays on the machine, through a proxy the API credentials would leave it.
func newProxyTransport(proxyURL *url.URL) (*http.Transport, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("can not configure the proxy, the default HTTP transport is a %T", http.DefaultTransport)
	}

	transport := base.Clone()
	transport.Proxy = func(r *http.Request) (*url.URL, error) {
		if isLoopbackHost(r.URL.Hostname()) {
			return nil, nil
		}
		return proxyURL, nil
	}

	return transport, nil
}

// isLoopbackHost reports whether host names the local machine: localhost or a loopback IP
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// httpClient returns the HTTP client of the API client. Its requests go through the
// configured proxy, wait for their turn in the write order of the process and are sent at
// the configured request rate. The API client waits for that rate before a write waits for
// its turn, so the HTTP client takes it again for what is sent (see requestPace).
func (c Config) httpClient() (*http.Client, error) {
	// Without a configured proxy the requests go through the default transport, which reads
	// the proxy from the environment (HTTPS_PROXY, HTTP_PROXY, NO_PROXY).
	transport := http.DefaultTransport
	if c.Proxy != "" {
		proxyURL, err := parseProxyURL(c.Proxy)
		if err != nil {
			return nil, err
		}
		transport, err = newProxyTransport(proxyURL)
		if err != nil {
			return nil, err
		}
	}

	if c.network != nil {
		transport = c.network
	}

	return newAPIHTTPClient(transport, c.APIRateLimit), nil
}

// Client returns a new instance of myrasec API client
func (c Config) Client() (*myrasec.API, error) {
	var api *myrasec.API
	var err error
	if c.APIToken != "" {
		api, err = myrasec.NewWithToken(c.APIToken)
	} else {
		api, err = myrasec.New(c.APIKey, c.Secret)
	}
	if err != nil {
		return nil, err
	}

	err = api.SetLanguage(c.Language)
	if err != nil {
		return nil, err
	}

	userAgent := fmt.Sprintf("terraform-provider-myrasec_%s", version.ProviderVersion)
	api.SetUserAgent(userAgent)

	api.BaseURL = c.APIBaseURL
	api.SetInsecureHTTP(c.AllowInsecureHTTP)

	httpClient, err := c.httpClient()
	if err != nil {
		return nil, err
	}
	// The API client adds its redirect policy to a client that brings none.
	if err := api.SetHTTPClient(httpClient); err != nil {
		return nil, err
	}

	if c.APICacheTTL > 0 {
		api.EnableCaching()
		api.SetCachingTTL(c.APICacheTTL)
		// The refresh takes DNS records, redirects and IP filters from the list they are in
		// for as long as the response cache keeps an answer
		useRefreshLists(api, time.Duration(c.APICacheTTL)*time.Second)
	}

	api.SetRateLimit(float64(c.APIRateLimit))

	if c.APIRetryCount > myrasec.DefaultRetryCount {
		api.SetMaxRetries(c.APIRetryCount)
	}
	if c.APIRetrySleep > myrasec.DefaultRetrySleep {
		api.SetRetrySleep(c.APIRetrySleep)
	}

	return api, nil
}
