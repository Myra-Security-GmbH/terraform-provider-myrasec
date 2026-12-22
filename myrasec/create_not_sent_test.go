package myrasec

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"golang.org/x/sync/semaphore"
)

// createNotSentParent counts the domains and tags of TestCreateThatWasNotSentTakesNothingOver.
// Every case of every run of the test has its own: the creates of sorted objects share a
// lock per domain or tag for the whole process. A lock that one bubble of testing/synctest
// made cannot be used by another.
var createNotSentParent atomic.Int64

// TestCreateThatWasNotSentTakesNothingOver covers the creates that look for an equal object
// after a failed create and take it over, see TestCreateFallback. A create that waited for
// its turn in the write order until its operation ended was not sent. It has to end with
// that error: it must not look for an equal object, it must not take one over and it must
// not send anything once its operation has ended.
//
// The stand-in lists an object that equals the configuration and would accept the create,
// so a lookup would find the object and a write that is sent late would be counted.
func TestCreateThatWasNotSentTakesNothingOver(t *testing.T) {
	createNotSentParent.CompareAndSwap(0, 1000)
	const stamp = "2026-10-01T00:00:00Z"

	resources := []struct {
		name     string
		resource func() *schema.Resource
		// config is the configuration of the resource. The cache setting and the redirect get
		// a sort: without a configured one they read their siblings before the create.
		config map[string]any
		// equal is the object on the server that equals the configuration
		equal map[string]any
		// summary is the summary of the error of a failed create
		summary string
	}{
		{
			name:     "myrasec_ip_filter",
			resource: resourceMyrasecIPFilter,
			config:   map[string]any{"subdomain_name": "www.example.com", "domain_id": 1, "value": "192.0.2.0/24", "type": "BLACKLIST", "enabled": true, "comment": "configured"},
			equal: map[string]any{
				"id": 7, "value": "192.0.2.0/24", "type": "BLACKLIST", "enabled": true, "subDomainName": "www.example.com",
				"comment": "set by hand", "created": stamp, "modified": stamp,
			},
			summary: "Error creating IP filter",
		},
		{
			name:     "myrasec_cache_setting",
			resource: resourceMyrasecCacheSetting,
			config:   map[string]any{"subdomain_name": "www.example.com", "domain_id": 1, "type": "exact", "path": "/index.html", "ttl": 60, "not_found_ttl": 10, "sort": 5},
			equal:    map[string]any{"id": 7, "type": "exact", "path": "/index.html", "ttl": 60, "notFoundTtl": 10, "sort": 5, "created": stamp, "modified": stamp},
			summary:  "Error creating cache setting",
		},
		{
			name:     "myrasec_tag_cache_setting",
			resource: resourceMyrasecTagCacheSetting,
			config:   map[string]any{"tag_id": 1, "type": "exact", "path": "/index.html", "ttl": 60, "not_found_ttl": 10},
			equal:    map[string]any{"id": 7, "type": "exact", "path": "/index.html", "ttl": 60, "notFoundTtl": 10, "created": stamp, "modified": stamp},
			summary:  "Error creating tag cache setting",
		},
		{
			name:     "myrasec_redirect",
			resource: resourceMyrasecRedirect,
			config: map[string]any{
				"subdomain_name": "www.example.com", "domain_id": 1, "type": "permanent", "matching_type": "exact",
				"source": "/old", "destination": "/new", "sort": 5,
			},
			equal: map[string]any{
				"id": 7, "type": "permanent", "matchingType": "exact", "subDomainName": "www.example.com.",
				"source": "/old", "destination": "/new", "sort": 5, "created": stamp, "modified": stamp,
			},
			summary: "Error creating redirect",
		},
		{
			name:     "myrasec_domain",
			resource: resourceMyrasecDomain,
			config:   map[string]any{"name": "example.com"},
			equal:    map[string]any{"id": 7, "name": "example.com", "created": stamp, "modified": stamp},
			summary:  "Error creating domain",
		},
	}

	endings := []struct {
		name   string
		cancel bool
		want   error
	}{
		{name: "the run is cancelled", cancel: true, want: context.Canceled},
		{name: "the time of the operation is over", want: context.DeadlineExceeded},
	}

	for _, res := range resources {
		for _, ending := range endings {
			parent := int(createNotSentParent.Add(1))
			config := maps.Clone(res.config)
			for _, key := range []string{"domain_id", "tag_id"} {
				if _, ok := config[key]; ok {
					config[key] = parent
				}
			}

			t.Run(res.name+"/"+ending.name, func(t *testing.T) {
				var mu sync.Mutex
				var requests []string
				api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					requests = append(requests, r.Method+" "+r.URL.Path)
					mu.Unlock()

					if r.Method == http.MethodGet {
						accessResponse(w, []any{res.equal})
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "targetObject": []any{res.equal}})
				})
				sent := func() []string {
					mu.Lock()
					defer mu.Unlock()
					return slices.Clone(requests)
				}
				client := domainTestClient(t, api)

				r := res.resource()
				d := r.TestResourceData()
				// The create tells a configured sort from none by the configuration as it is
				// written. The ID of the domain is no part of it, the state knows it from a read.
				if _, sorted := config["sort"]; sorted {
					written := maps.Clone(config)
					delete(written, "domain_id")
					d = r.Data(&terraform.InstanceState{RawConfig: lifecycleRawConfig(t, r, written)})
				}
				for k, v := range config {
					if err := d.Set(k, v); err != nil {
						t.Fatal(err)
					}
				}

				synctest.Test(t, func(t *testing.T) {
					order := semaphore.NewWeighted(writeOrderSlots)
					transport := &orderedTransport{next: lifecycleWithoutNetwork{api}, order: order, timeout: apiRequestTimeout}
					if err := client.SetHTTPClient(&http.Client{Transport: transport}); err != nil {
						t.Fatal(err)
					}

					// A settings write is on its way.
					if !order.TryAcquire(writeOrderSlots) {
						t.Fatal("the write order is not free")
					}

					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					defer cancel()
					done := make(chan diag.Diagnostics, 1)
					go func() { done <- r.CreateContext(ctx, d, client) }()

					time.Sleep(30 * time.Second)
					synctest.Wait()
					select {
					case diags := <-done:
						t.Fatalf("the create ended with %v, want it to wait for its turn", diags)
					default:
					}
					before := sent()
					for _, request := range before {
						if !strings.HasPrefix(request, http.MethodGet+" ") {
							t.Fatalf("%s reached the API while the settings write was on its way", request)
						}
					}

					if ending.cancel {
						cancel()
					} else {
						time.Sleep(31 * time.Second)
					}
					synctest.Wait()

					var diags diag.Diagnostics
					select {
					case diags = <-done:
					default:
						t.Fatal("the create did not end with its operation")
					}

					text := fmt.Sprint(diags)
					if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != res.summary {
						t.Errorf("diagnostics = %v, want the one error %q", diags, res.summary)
					}
					if !strings.Contains(text, "the request was not sent, it waited for other writes") || !strings.Contains(text, ending.want.Error()) {
						t.Errorf("diagnostics = %v, want the write that was not sent and %q", diags, ending.want)
					}
					if strings.Contains(text, "utomatic import") || strings.Contains(text, "taken over") {
						t.Errorf("diagnostics = %v, want no word about an equal object", diags)
					}
					if d.Id() != "" {
						t.Errorf("ID = %q, want none: the create was not sent", d.Id())
					}
					if got := sent(); !slices.Equal(got, before) {
						t.Errorf("requests after the end of the operation = %v, want none", got[len(before):])
					}

					// The settings write is done. Nothing of the create is sent now.
					order.Release(writeOrderSlots)
					time.Sleep(time.Minute)
					synctest.Wait()
					if got := sent(); !slices.Equal(got, before) {
						t.Errorf("requests after the settings write = %v, want none", got[len(before):])
					}
					if !free(order) {
						t.Error("the create kept its place in the write order")
					}
				})
			})
		}
	}
}

// sentWithoutAnswer takes every write and never answers it: the request ends with its
// context, as one does that reached the API and got no answer. Reads go to the stand-in.
type sentWithoutAnswer struct {
	reads http.Handler

	mu     sync.Mutex
	writes int
}

func (s *sentWithoutAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		return lifecycleWithoutNetwork{s.reads}.RoundTrip(r)
	}
	s.mu.Lock()
	s.writes++
	s.mu.Unlock()

	<-r.Context().Done()
	return nil, r.Context().Err()
}

func (s *sentWithoutAnswer) sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

// TestTagInformationCreateTellsNotSentFromUnknown covers the hint of a failed create of a tag
// information, see tagInformationCreateUnknown. A create that was sent and got no answer can
// be stored, the hint says so. A create that waited for its turn until its operation ended
// was not sent: nothing is stored and the hint would mislead.
func TestTagInformationCreateTellsNotSentFromUnknown(t *testing.T) {
	for _, tc := range []struct {
		name string
		// held lets a settings write be on its way, so the create waits for its turn
		held     bool
		wantHint bool
		// wantSent is the number of creates that reach the API
		wantSent int
		wantText string
	}{
		{name: "the create waits for its turn until the run is cancelled", held: true, wantText: "the request was not sent, it waited for other writes"},
		{name: "the create is sent and gets no answer", wantHint: true, wantSent: 1, wantText: context.DeadlineExceeded.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			})
			client := domainTestClient(t, reads)

			r := resourceMyrasecTagInformation()
			d := r.TestResourceData()
			for k, v := range map[string]any{"tag_id": 1, "key": "environment", "value": "production", "comment": "set by the team"} {
				if err := d.Set(k, v); err != nil {
					t.Fatal(err)
				}
			}

			synctest.Test(t, func(t *testing.T) {
				api := &sentWithoutAnswer{reads: reads}
				order := semaphore.NewWeighted(writeOrderSlots)
				transport := &orderedTransport{next: api, order: order, timeout: apiRequestTimeout}
				if err := client.SetHTTPClient(&http.Client{Transport: transport}); err != nil {
					t.Fatal(err)
				}
				if tc.held && !order.TryAcquire(writeOrderSlots) {
					t.Fatal("the write order is not free")
				}

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan diag.Diagnostics, 1)
				go func() { done <- r.CreateContext(ctx, d, client) }()

				// The run is cancelled after 10 seconds. A create that was sent is not given up
				// with it and ends with the time limit of its request.
				time.Sleep(10 * time.Second)
				cancel()
				time.Sleep(apiRequestTimeout)
				synctest.Wait()

				var diags diag.Diagnostics
				select {
				case diags = <-done:
				default:
					t.Fatal("the create did not end")
				}
				if len(diags) != 1 || diags[0].Severity != diag.Error || diags[0].Summary != "Error creating tag information" || !strings.Contains(diags[0].Detail, tc.wantText) {
					t.Fatalf("diagnostics = %v, want the one error of the create with %q", diags, tc.wantText)
				}
				if got := strings.Contains(diags[0].Detail, tagInformationCreateUnknown); got != tc.wantHint {
					t.Errorf("the error names a create that may be stored: %t, want %t\n%s", got, tc.wantHint, diags[0].Detail)
				}
				if d.Id() != "" {
					t.Errorf("ID = %q, want none", d.Id())
				}
				if got := api.sent(); got != tc.wantSent {
					t.Errorf("%d creates reached the API, want %d", got, tc.wantSent)
				}
			})
		})
	}
}

// TestSSLCertificateUpdateEndsWithItsOperation runs the update of the resource that changes
// the subdomains of a certificate and leaves the certificate and the key as they are. The
// resource hands its context to updateSSLCertificateRetryingStale, which sends the PUT and
// can send it a second time. Neither PUT may be sent for an operation that has ended.
func TestSSLCertificateUpdateEndsWithItsOperation(t *testing.T) {
	t.Run("an update that waits behind a settings write is not sent later", func(t *testing.T) {
		r := resourceMyrasecSSLCertificate()
		srv := &staleCertServer{t: t, putStatus: []int{http.StatusOK}, getStatus: http.StatusOK, read: deletedRecordServer()}
		client := domainTestClient(t, srv)
		d := sslCertificateUpdateData(t, r, nil)

		synctest.Test(t, func(t *testing.T) {
			order := semaphore.NewWeighted(writeOrderSlots)
			transport := &orderedTransport{next: lifecycleWithoutNetwork{srv}, order: order, timeout: apiRequestTimeout}
			if err := client.SetHTTPClient(&http.Client{Transport: transport}); err != nil {
				t.Fatal(err)
			}
			// A settings write is on its way.
			if !order.TryAcquire(writeOrderSlots) {
				t.Fatal("the write order is not free")
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan diag.Diagnostics, 1)
			go func() { done <- r.UpdateContext(ctx, d, client) }()

			time.Sleep(30 * time.Second)
			synctest.Wait()
			select {
			case diags := <-done:
				t.Fatalf("the update ended with %v, want it to wait for its turn", diags)
			default:
			}

			cancel()
			synctest.Wait()
			select {
			case diags := <-done:
				if text := fmt.Sprint(diags); !diags.HasError() || !strings.Contains(text, "the request was not sent, it waited for other writes") || !strings.Contains(text, context.Canceled.Error()) {
					t.Errorf("diagnostics = %v, want the update that was not sent", diags)
				}
			default:
				t.Fatal("the update did not end with its run")
			}

			// The settings write is done. An update that only gave up its answer would be
			// sent now.
			order.Release(writeOrderSlots)
			time.Sleep(time.Minute)
			synctest.Wait()
			if len(srv.putModified) != 0 || srv.gets != 0 {
				t.Errorf("%d updates and %d reads reached the API, want none of an operation that has ended", len(srv.putModified), srv.gets)
			}
			if !free(order) {
				t.Error("the update kept its place in the write order")
			}
		})
	})

	// The API refuses the first PUT as edited in the meantime and the run is cancelled while
	// that answer is on its way. The update reads the certificate and would send the PUT
	// once more, see TestSSLCertificateUpdateRetriesThroughTheResource.
	t.Run("an update whose run ends after the refusal is not sent a second time", func(t *testing.T) {
		r := resourceMyrasecSSLCertificate()
		srv := &staleCertServer{t: t, putStatus: []int{http.StatusBadRequest, http.StatusOK}, getStatus: http.StatusOK, read: deletedRecordServer()}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client := domainTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			srv.ServeHTTP(w, req)
			if req.Method == http.MethodPut {
				cancel()
			}
		}))
		d := sslCertificateUpdateData(t, r, nil)

		diags := r.UpdateContext(ctx, d, client)

		if text := fmt.Sprint(diags); !diags.HasError() || !strings.Contains(text, "the request was not sent, its operation had ended") || !strings.Contains(text, context.Canceled.Error()) {
			t.Errorf("diagnostics = %v, want the second update that was not sent", diags)
		}
		if want := []string{plannedModified}; !slices.Equal(srv.putModified, want) {
			t.Errorf("PUT modified timestamps = %v, want the first update only (%v)", srv.putModified, want)
		}
	})
}
