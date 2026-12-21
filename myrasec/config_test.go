package myrasec

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestValidateAPIBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name     string
		url      string
		insecure bool
		wantErr  string
	}{
		{name: "https", url: "https://api.example.com/%s"},
		{name: "https with port and path", url: "https://api.example.com:8443/v2/%s"},
		{name: "http localhost", url: "http://localhost:8080/%s"},
		{name: "http loopback IPv4", url: "http://127.0.0.1/%s"},
		{name: "http loopback IPv6", url: "http://[::1]:8080/%s"},
		{name: "http other host", url: "http://api.example.com/%s", wantErr: "plain http"},
		{name: "http other host with opt-in", url: "http://api.example.com/%s", insecure: true},
		{name: "missing placeholder", url: "https://api.example.com/", wantErr: "%s placeholder"},
		{name: "slash behind the placeholder", url: "https://api.example.com/%s/", wantErr: "end with the %s placeholder"},
		{name: "query behind the placeholder", url: "https://api.example.com/%s?x=1", wantErr: "end with the %s placeholder"},
		{name: "two placeholders", url: "https://api.example.com/%s/%s", wantErr: "hold it once"},
		{name: "missing host", url: "https:///%s", wantErr: "name a host"},
		{name: "other scheme", url: "ftp://api.example.com/%s", wantErr: "scheme"},
		{name: "opt-in does not allow other schemes", url: "ftp://api.example.com/%s", insecure: true, wantErr: "scheme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAPIBaseURL(tc.url, tc.insecure)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %v does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestConfigValidateRejectsPlainHTTP(t *testing.T) {
	config := Config{APIToken: "token", APIBaseURL: "http://api.example.com/%s"}
	if err := config.validate(); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("plain http was accepted: %v", err)
	}

	config.AllowInsecureHTTP = true
	if err := config.validate(); err != nil {
		t.Fatalf("insecure opt-in was ignored: %v", err)
	}
}

// TestClientInsecureHTTP sends a request through the configured client: the client itself
// refuses a plain http base URL on a host other than the local machine unless the opt-in
// reaches it.
func TestClientInsecureHTTP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		insecure bool
	}{
		{name: "refused"},
		{name: "allowed with opt-in", insecure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"error": false, "page": 1, "pageSize": 250, "count": 1, "data": [{"id": 1, "name": "example.com"}]}`))
			}))
			t.Cleanup(server.Close)

			client, err := (Config{APIToken: "token", Language: "en", APIBaseURL: "http://api.example.com/%s", AllowInsecureHTTP: tc.insecure}).Client()
			if err != nil {
				t.Fatal(err)
			}
			// Every connection lands on the test server, the URL keeps its non-loopback host.
			err = client.SetHTTPClient(&http.Client{Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
				},
			}})
			if err != nil {
				t.Fatal(err)
			}

			_, err = client.ListDomainsContext(context.Background(), nil)
			if tc.insecure {
				if err != nil || hits.Load() != 1 {
					t.Fatalf("request with opt-in failed: err=%v hits=%d", err, hits.Load())
				}
				return
			}
			if !errors.Is(err, myrasec.ErrInsecureEndpoint) || hits.Load() != 0 {
				t.Fatalf("plain http was not refused: err=%v hits=%d", err, hits.Load())
			}
		})
	}
}

// TestProviderConfigureInsecure covers the provider attribute end to end: a plain http base
// URL fails the provider configuration unless allow_insecure_http is set, in the
// configuration or through the environment.
func TestProviderConfigureInsecure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		insecure bool
		env      string
		wantErr  bool
	}{
		{name: "refused by default", wantErr: true},
		{name: "allowed with opt-in", insecure: true},
		{name: "allowed through the environment", env: "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYRASEC_ALLOW_INSECURE_HTTP", tc.env)
			raw := map[string]any{
				"api_token":    "token",
				"api_base_url": "http://api.example.com/%s",
			}
			if tc.env == "" {
				raw["allow_insecure_http"] = tc.insecure
			}

			provider := Provider()
			d := schema.TestResourceDataRaw(t, provider.Schema, raw)

			client, diags := providerConfigure(context.Background(), d)
			if diags.HasError() != tc.wantErr {
				t.Fatalf("error = %v, want error %v", diags, tc.wantErr)
			}
			if !tc.wantErr && client == nil {
				t.Fatal("no client returned")
			}
		})
	}
}

// proxyPassword stands for the credentials a proxy URL can carry. No message may repeat it.
const proxyPassword = "proxy-password"

func TestParseProxyURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proxy   string
		wantErr string
	}{
		{name: "http", proxy: "http://proxy.example.com:3128"},
		{name: "https without port", proxy: "https://proxy.example.com"},
		{name: "upper case scheme", proxy: "HTTP://proxy.example.com:3128"},
		{name: "credentials", proxy: "http://user:" + proxyPassword + "@proxy.example.com:3128"},
		{name: "encoded credentials", proxy: "http://user:p%23ss%2Fword@proxy.example.com:3128"},
		{name: "socks5", proxy: "socks5://proxy.example.com:1080"},
		{name: "socks5h with IPv6", proxy: "socks5h://[2001:db8::1]:1080"},
		{name: "highest port", proxy: "http://proxy.example.com:65535"},
		{name: "host and port only", proxy: "proxy.example.com:3128", wantErr: "scheme"},
		{name: "localhost and port only", proxy: "localhost:3128", wantErr: "scheme"},
		{name: "host only", proxy: "proxy.example.com", wantErr: "scheme"},
		{name: "no scheme", proxy: "//user:" + proxyPassword + "@proxy.example.com:3128", wantErr: "scheme"},
		{name: "other scheme", proxy: "ftp://user:" + proxyPassword + "@proxy.example.com", wantErr: "scheme"},
		{name: "no host", proxy: "http://", wantErr: "name a host"},
		{name: "port without host", proxy: "http://user:" + proxyPassword + "@:3128", wantErr: "name a host"},
		{name: "port is no number", proxy: "http://user:" + proxyPassword + "@proxy.example.com:port", wantErr: "not a valid URL"},
		{name: "space in the host", proxy: "http://user:" + proxyPassword + "@proxy example.com", wantErr: "not a valid URL"},
		{name: "unencoded password", proxy: "http://user:" + proxyPassword + "#1@proxy.example.com:3128", wantErr: "not a valid URL"},
		{name: "port zero", proxy: "http://user:" + proxyPassword + "@proxy.example.com:0", wantErr: "port"},
		{name: "port too high", proxy: "http://user:" + proxyPassword + "@proxy.example.com:65536", wantErr: "port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := parseProxyURL(tc.proxy)
			if tc.wantErr == "" {
				if err != nil || u == nil || u.Hostname() == "" {
					t.Fatalf("parsed %v, error %v", u, err)
				}
				return
			}
			if err == nil || u != nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("parsed %v, error = %v, want one containing %q", u, err, tc.wantErr)
			}
			if strings.Contains(err.Error(), proxyPassword) {
				t.Fatalf("the error repeats the credentials: %v", err)
			}
		})
	}
}

// TestConfigValidateProxy covers the check of the provider configuration, which reports
// an invalid proxy together with every other mistake before a client is built.
func TestConfigValidateProxy(t *testing.T) {
	config := Config{APIToken: "token", APIBaseURL: "https://api.example.com/%s", Proxy: "http://user:" + proxyPassword + "@proxy.example.com:3128"}
	if err := config.validate(); err != nil {
		t.Fatalf("valid proxy was refused: %v", err)
	}

	config.Proxy = "user:" + proxyPassword + "@proxy.example.com:3128"
	config.APIBaseURL = "http://api.example.com/%s"
	err := config.validate()
	if err == nil || !strings.Contains(err.Error(), "proxy must be a URL") || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("error = %v, want the proxy and the base URL reported", err)
	}
	if strings.Contains(err.Error(), proxyPassword) {
		t.Fatalf("the error repeats the credentials: %v", err)
	}
}

// proxyRequest is what a server received for one request of the client.
type proxyRequest struct {
	method string
	// target is the URL of a forwarded request, the host and port of a tunnel (CONNECT) and
	// the path of a request the server received as the API itself.
	target string
	// auth is the Proxy-Authorization header, apiAuth the Authorization header.
	auth    string
	apiAuth string
}

// recordingProxy answers like an HTTP proxy in front of the API. For a plain http API the
// client sends it the absolute URL of the request, the answer is an empty list. For an https
// API the client asks for a tunnel, which the proxy refuses: the test has no API to connect.
type recordingProxy struct {
	*httptest.Server
	mu   sync.Mutex
	seen []proxyRequest
	// redirectTo makes the proxy answer a forwarded request with a redirect to this URL.
	redirectTo string
}

func newRecordingProxy(t *testing.T) *recordingProxy {
	t.Helper()
	proxy := &recordingProxy{}
	proxy.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := proxyRequest{method: r.Method, auth: r.Header.Get("Proxy-Authorization"), apiAuth: r.Header.Get("Authorization")}
		switch {
		case r.Method == http.MethodConnect:
			seen.target = r.Host
		case r.URL.IsAbs():
			seen.target = r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
		default:
			seen.target = r.URL.Path
		}
		proxy.mu.Lock()
		proxy.seen = append(proxy.seen, seen)
		redirectTo := proxy.redirectTo
		proxy.mu.Unlock()

		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if redirectTo != "" && seen.target != redirectTo {
			http.Redirect(w, r, redirectTo, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error": false, "page": 1, "pageSize": 250, "count": 0, "data": []}`))
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

// requests returns what the proxy received since the last call and forgets it.
func (p *recordingProxy) requests() []proxyRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := p.seen
	p.seen = nil
	return seen
}

// TestClientProxy sends a request through the configured client: with a proxy it reaches the
// proxy, addressed to the API host and with the credentials of the proxy URL.
func TestClientProxy(t *testing.T) {
	proxy := newRecordingProxy(t)
	withCredentials := strings.Replace(proxy.URL, "http://", "http://user:"+proxyPassword+"@", 1)
	credentials := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+proxyPassword))

	for _, tc := range []struct {
		name     string
		proxy    string
		wantAuth string
	}{
		{name: "plain", proxy: proxy.URL},
		{name: "with credentials", proxy: withCredentials, wantAuth: credentials},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The API host does not resolve, only a request through the proxy can succeed.
			client, err := (Config{APIToken: "token", Language: "en", APIBaseURL: "http://api.example.com/%s", AllowInsecureHTTP: true, Proxy: tc.proxy}).Client()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListDomainsContext(context.Background(), nil); err != nil {
				t.Fatalf("request through the proxy failed: %v", err)
			}
			seen := proxy.requests()
			if len(seen) != 1 || seen[0].method != http.MethodGet || seen[0].target != "http://api.example.com/domains" || seen[0].auth != tc.wantAuth {
				t.Fatalf("proxy received %+v", seen)
			}
		})
	}

	// The default setup: for an https API the client asks the proxy for a tunnel to the API
	// host. The credentials of the proxy go with that request, those of the API stay inside
	// the tunnel.
	t.Run("https API", func(t *testing.T) {
		client, err := (Config{APIToken: "secret-api-token", Language: "en", APIBaseURL: "https://api.example.com/%s", Proxy: withCredentials}).Client()
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ListDomainsContext(context.Background(), nil)
		if err == nil || strings.Contains(err.Error(), proxyPassword) {
			t.Fatalf("error = %v, want the refused tunnel without the credentials", err)
		}
		seen := proxy.requests()
		if len(seen) == 0 {
			t.Fatal("the proxy received no request")
		}
		for _, request := range seen {
			if request.method != http.MethodConnect || request.target != "api.example.com:443" || request.auth != credentials || request.apiAuth != "" {
				t.Fatalf("proxy received %+v", seen)
			}
		}
	})

	t.Run("invalid", func(t *testing.T) {
		_, err := (Config{APIToken: "token", Language: "en", APIBaseURL: "https://api.example.com/%s", Proxy: "ftp://user:" + proxyPassword + "@proxy.example.com"}).Client()
		if err == nil || strings.Contains(err.Error(), proxyPassword) {
			t.Fatalf("error = %v, want one that does not repeat the credentials", err)
		}
	})
}

// TestClientProxyKeepsRedirectPolicy covers the redirect rules of the API client, which
// must hold for the HTTP client the provider builds for a proxy as well: a redirect to
// another host is not followed, the API credentials would go with it.
func TestClientProxyKeepsRedirectPolicy(t *testing.T) {
	proxy := newRecordingProxy(t)
	proxy.redirectTo = "http://other.example.com/domains"

	client, err := (Config{APIToken: "secret-api-token", Language: "en", APIBaseURL: "http://api.example.com/%s", AllowInsecureHTTP: true, Proxy: proxy.URL}).Client()
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ListDomainsContext(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "different host") {
		t.Fatalf("error = %v, want the refused redirect", err)
	}
	seen := proxy.requests()
	if len(seen) == 0 {
		t.Fatal("the proxy received no request")
	}
	for _, request := range seen {
		if request.target != "http://api.example.com/domains" {
			t.Fatalf("the client followed the redirect: %+v", seen)
		}
	}
}

// TestClientProxyNotForLocalMachine covers an API on the local machine, for which plain
// http needs no opt-in because the request stays on the machine. A configured proxy must
// not change that: through it the API credentials would leave the machine.
func TestClientProxyNotForLocalMachine(t *testing.T) {
	proxy, api := newRecordingProxy(t), newRecordingProxy(t)
	localhost := strings.Replace(api.URL, "127.0.0.1", "localhost", 1)

	for _, tc := range []struct {
		name    string
		baseURL string
	}{
		{name: "loopback address", baseURL: api.URL},
		{name: "localhost", baseURL: localhost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{APIToken: "secret-api-token", Language: "en", APIBaseURL: tc.baseURL + "/%s", Proxy: proxy.URL}
			if err := config.validate(); err != nil {
				t.Fatal(err)
			}
			client, err := config.Client()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListDomainsContext(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			if seen := proxy.requests(); len(seen) != 0 {
				t.Fatalf("the proxy received the request for the local machine: %+v", seen)
			}
			seen := api.requests()
			if len(seen) != 1 || seen[0].target != "/domains" || seen[0].apiAuth != "Bearer secret-api-token" {
				t.Fatalf("API received %+v", seen)
			}
		})
	}
}

// TestProviderConfigureProxy covers the provider attribute end to end: the proxy is taken
// from the configuration or from the environment, the configuration wins, an invalid value
// fails the provider configuration.
func TestProviderConfigureProxy(t *testing.T) {
	proxy, other := newRecordingProxy(t), newRecordingProxy(t)
	// Without a proxy the request goes to the API itself. The stand-in listens on the local
	// machine, which the proxy settings of the environment never apply to.
	api := newRecordingProxy(t)

	if attribute := Provider().Schema["proxy"]; attribute == nil || !attribute.Sensitive || !attribute.Optional {
		t.Fatalf("proxy attribute %+v, want an optional sensitive one", attribute)
	}

	for _, tc := range []struct {
		name    string
		config  string
		env     string
		wantErr string
		// direct expects the request at the API and none at a proxy.
		direct bool
	}{
		{name: "configuration", config: proxy.URL},
		{name: "environment", env: proxy.URL},
		{name: "configuration wins", config: proxy.URL, env: other.URL},
		{name: "not set", direct: true},
		{name: "invalid", config: "user:" + proxyPassword + "@proxy.example.com", wantErr: "proxy must be a URL"},
		{name: "invalid in the environment", env: "ftp://user:" + proxyPassword + "@proxy.example.com", wantErr: "proxy must be a URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYRASEC_PROXY", tc.env)
			// The API host does not resolve, only a request through a proxy reaches a server.
			raw := map[string]any{
				"api_token":           "token",
				"api_base_url":        "http://api.example.com/%s",
				"allow_insecure_http": true,
			}
			if tc.config != "" {
				raw["proxy"] = tc.config
			}
			if tc.direct {
				raw["api_base_url"] = api.URL + "/%s"
			}

			d := schema.TestResourceDataRaw(t, Provider().Schema, raw)
			meta, diags := providerConfigure(context.Background(), d)
			if tc.wantErr != "" {
				if !diags.HasError() {
					t.Fatal("expected the provider configuration to fail")
				}
				// The check of the configuration reports it, before a client is built.
				message := diagnosticsError(diags).Error()
				if !strings.Contains(message, "Configuration not valid") || !strings.Contains(message, tc.wantErr) || strings.Contains(message, proxyPassword) {
					t.Fatalf("error = %q", message)
				}
				return
			}
			if diags.HasError() {
				t.Fatal(diags)
			}

			_, err := meta.(*myrasec.API).ListDomainsContext(context.Background(), nil)
			wantProxy, wantAPI := 1, 0
			if tc.direct {
				wantProxy, wantAPI = 0, 1
			}
			seen, otherSeen, apiSeen := proxy.requests(), other.requests(), api.requests()
			if err != nil || len(seen) != wantProxy || len(otherSeen) != 0 || len(apiSeen) != wantAPI {
				t.Fatalf("err=%v, proxy saw %v, other proxy saw %v, API saw %v", err, seen, otherSeen, apiSeen)
			}
		})
	}
}

// TestConfigHTTPClientRateLimit pins that the HTTP client of the API client gets the
// configured request rate. The API client waits for it before a write waits for its turn, the
// HTTP client takes it again for what is sent.
func TestConfigHTTPClientRateLimit(t *testing.T) {
	for limit, want := range map[int]time.Duration{5: 200 * time.Millisecond, 50: 20 * time.Millisecond} {
		client, err := Config{APIRateLimit: limit}.httpClient()
		if err != nil {
			t.Fatal(err)
		}
		transport, ok := client.Transport.(*orderedTransport)
		if !ok || transport.pace == nil || transport.pace.interval != want {
			t.Errorf("api_rate_limit = %d: the client sends through %T at the pace %+v, want a request every %v", limit, client.Transport, transport.pace, want)
		}
	}

	client, err := Config{APIRateLimit: 0}.httpClient()
	if err != nil {
		t.Fatal(err)
	}
	if transport, ok := client.Transport.(*orderedTransport); !ok || transport.pace != nil {
		t.Errorf("api_rate_limit = 0: the client sends through %T with a pace, want none", client.Transport)
	}

	if _, err := (Config{Proxy: "ftp://proxy.example.com"}).httpClient(); err == nil {
		t.Error("a proxy that is not valid was accepted")
	}
}

// TestProviderConfigureRateLimit covers the provider attribute end to end: the client paces
// its requests at 5 per second unless api_rate_limit says otherwise, in the configuration or
// through the environment. 0 removes the limit.
func TestProviderConfigureRateLimit(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"error": false, "data": []}`))
	}))
	t.Cleanup(server.Close)

	for _, tc := range []struct {
		name string
		// config is the value of the attribute, nil leaves it out.
		config any
		env    string
		// The first request is sent at once, each further one waits for its turn.
		requests int
		atLeast  time.Duration
		below    time.Duration
	}{
		{name: "5 requests per second by default", requests: 3, atLeast: 380 * time.Millisecond, below: 2 * time.Second},
		{name: "configuration", config: 50, requests: 11, atLeast: 190 * time.Millisecond, below: time.Second},
		{name: "environment", env: "50", requests: 11, atLeast: 190 * time.Millisecond, below: time.Second},
		{name: "configuration wins", config: 50, env: "1", requests: 11, atLeast: 190 * time.Millisecond, below: time.Second},
		// At the default 11 requests take 2 seconds.
		{name: "0 removes the limit", config: 0, requests: 11, below: time.Second},
		{name: "0 in the environment removes the limit", env: "0", requests: 11, below: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYRASEC_API_RATE_LIMIT", tc.env)
			raw := map[string]any{
				"api_token":    "token",
				"api_base_url": server.URL + "/%s",
				// Without the cache every call is a request.
				"api_cache_ttl": 0,
			}
			if tc.config != nil {
				raw["api_rate_limit"] = tc.config
			}

			d := schema.TestResourceDataRaw(t, Provider().Schema, raw)
			meta, diags := providerConfigure(context.Background(), d)
			if diags.HasError() {
				t.Fatal(diags)
			}
			client := meta.(*myrasec.API)

			hits.Store(0)
			start := time.Now()
			for range tc.requests {
				if _, err := client.ListDomainsContext(context.Background(), nil); err != nil {
					t.Fatal(err)
				}
			}
			elapsed := time.Since(start)

			if elapsed < tc.atLeast || elapsed >= tc.below {
				t.Errorf("%d requests took %s, want at least %s and less than %s", tc.requests, elapsed, tc.atLeast, tc.below)
			}
			if got := int(hits.Load()); got != tc.requests {
				t.Errorf("requests = %d, want %d", got, tc.requests)
			}
		})
	}
}

// TestProviderValidateRateLimit pins what the provider accepts for api_rate_limit: whole
// numbers from 0, also as the text the environment brings.
func TestProviderValidateRateLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  any
		env     string
		wantErr bool
	}{
		{name: "not set"},
		{name: "0", config: 0},
		{name: "above the default", config: 50},
		{name: "negative", config: -1, wantErr: true},
		{name: "environment", env: "50"},
		{name: "negative in the environment", env: "-1", wantErr: true},
		{name: "no number in the environment", env: "fast", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYRASEC_API_RATE_LIMIT", tc.env)
			raw := map[string]any{"api_token": "token"}
			if tc.config != nil {
				raw["api_rate_limit"] = tc.config
			}

			diags := Provider().Validate(terraform.NewResourceConfigRaw(raw))
			if diags.HasError() != tc.wantErr {
				t.Fatalf("error = %v, want error %v", diags, tc.wantErr)
			}
		})
	}
}
