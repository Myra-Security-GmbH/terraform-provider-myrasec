package myrasec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	stateIntermediate = "intermediate in the state"
	// goneMessage is the answer of the API for an object that does not exist. It comes with
	// HTTP 403, the API has no 404 for it.
	goneMessage = "The entity does not exist."
)

// destroyCertServer stands in for the API of certificate 7 on domain 1. Like the API it
// refuses an update whose modified timestamp is not the stored one, stamps a new timestamp
// when an update changes the subdomains and refuses the delete while subdomains are assigned.
type destroyCertServer struct {
	t  *testing.T
	mu sync.Mutex
	// gone is true once the certificate is deleted
	gone       bool
	modified   string
	subdomains []string
	// updateStatus refuses every update with this status
	updateStatus int
	// deleteStatus lists the status of each delete in order, a missing entry or 0 is the
	// answer the API gives on its own
	deleteStatus []int
	// deleteLost lets a delete go through that is answered with a status of deleteStatus
	deleteLost bool
	// readStatus refuses every read with this status
	readStatus int
	// changedAfterRead moves the modified timestamp after every read, the way another change
	// between the read and the next request does
	changedAfterRead bool
	// goneAfterRead removes the certificate once a read is answered, the way a delete by
	// someone else between the read and the next request does
	goneAfterRead bool
	// assignedBeforeDelete is a name the certificate gets between the update and the delete,
	// the way a DNS record that is created in the same run can assign one
	assignedBeforeDelete string
	// hold is the number of the request that gets no answer: the stand-in waits until the
	// client gives it up. held is closed when that request arrives.
	hold int
	held chan struct{}
	// drop is the number of the update or delete request whose connection is closed without
	// an answer. A read is never dropped: the HTTP client sends a read again on its own.
	drop int
	// requests lists the requests in order: "PUT <modified>", "DELETE" and "GET"
	requests []string
	// updates and deletes hold the bodies of the requests
	updates []string
	deletes []string
	stamps  int
}

func (s *destroyCertServer) stamp() {
	s.stamps++
	s.modified = fmt.Sprintf("2026-10-01T09:%02d:00Z", s.stamps)
}

func (s *destroyCertServer) answer(w http.ResponseWriter) {
	subdomains := s.subdomains
	if subdomains == nil {
		subdomains = []string{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "data": []any{
		map[string]any{"id": 7, "created": plannedModified, "modified": s.modified, "fingerprint": stateFingerprint,
			"sslConfigurationName": stateConfiguration, "subdomains": subdomains},
	}})
}

// holdRequest reports whether the request that was just recorded is the one to hold. It then
// waits, without the lock, until the client gives the request up.
func (s *destroyCertServer) holdRequest(r *http.Request) bool {
	if s.hold == 0 || len(s.requests) != s.hold {
		return false
	}

	s.mu.Unlock()
	defer s.mu.Lock()

	close(s.held)
	select {
	case <-r.Context().Done():
	case <-time.After(5 * time.Second):
		s.t.Errorf("request #%d was not given up when the context of the destroy ended", s.hold)
	}

	return true
}

// dropRequest reports whether the request that was just recorded is the one to drop. It then
// closes the connection without an answer.
func (s *destroyCertServer) dropRequest(w http.ResponseWriter) bool {
	if s.drop == 0 || len(s.requests) != s.drop {
		return false
	}

	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		s.t.Errorf("taking over the connection: %v", err)
		return true
	}
	_ = conn.Close()

	return true
}

func (s *destroyCertServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Errorf("reading the request: %v", err)
	}

	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPut && r.URL.Path == staleCertPath:
		var body struct {
			Modified   string   `json:"modified"`
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			s.t.Errorf("decoding the update: %v", err)
		}
		s.requests = append(s.requests, "PUT "+body.Modified)
		s.updates = append(s.updates, string(raw))
		if s.holdRequest(r) || s.dropRequest(w) {
			return
		}
		switch {
		case s.gone:
			accessError(w, http.StatusBadRequest, "Certificate not found")
		case s.updateStatus != 0:
			accessError(w, s.updateStatus, "update denied")
		case body.Modified != s.modified:
			accessError(w, http.StatusBadRequest, staleMessage)
		default:
			if !slices.Equal(body.Subdomains, s.subdomains) {
				s.subdomains = body.Subdomains
				s.stamp()
			}
			s.answer(w)
		}
	case r.Method == http.MethodDelete && r.URL.Path == staleCertPath:
		s.requests = append(s.requests, "DELETE")
		s.deletes = append(s.deletes, string(raw))
		if s.holdRequest(r) || s.dropRequest(w) {
			return
		}
		status := 0
		if n := len(s.deletes); n <= len(s.deleteStatus) {
			status = s.deleteStatus[n-1]
		}
		if s.assignedBeforeDelete != "" && !s.gone {
			s.subdomains = append(s.subdomains, s.assignedBeforeDelete)
			s.stamp()
		}
		switch {
		case s.gone:
			accessError(w, http.StatusForbidden, goneMessage)
		case status != 0:
			s.gone = s.deleteLost
			accessError(w, status, "delete denied")
		case len(s.subdomains) > 0:
			accessError(w, http.StatusBadRequest, "The certificate still has subdomains.")
		default:
			s.gone = true
			w.WriteHeader(http.StatusNoContent)
		}
	case r.Method == http.MethodGet && r.URL.Path == staleCertReadPath:
		s.requests = append(s.requests, "GET")
		if s.holdRequest(r) {
			return
		}
		switch {
		case s.readStatus != 0:
			accessError(w, s.readStatus, "read denied")
		case s.gone:
			accessError(w, http.StatusForbidden, goneMessage)
		default:
			s.answer(w)
			if s.changedAfterRead {
				s.stamp()
			}
			if s.goneAfterRead {
				s.gone = true
			}
		}
	default:
		s.t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

// destroySSLCertificate destroys certificate 7 through the provider protocol the way Terraform
// does and returns the errors. The state holds the timestamp of the last refresh
// (plannedModified), the subdomains "www.example.com" and "old.example.com" and a chain.
func destroySSLCertificate(t *testing.T, srv *destroyCertServer) []string {
	t.Helper()

	p := newProtocolResource(t, "myrasec_ssl_certificate", domainTestClient(t, srv))
	typ := p.schema.ValueType().(tftypes.Object)
	chain := typ.AttributeTypes["intermediate"].(tftypes.Set).ElementType
	state := p.object(map[string]any{
		"id":                  "7",
		"certificate_id":      big.NewFloat(7),
		"domain_name":         "example.com",
		"domain_id":           big.NewFloat(1),
		"certificate":         stateCertificate,
		"key":                 stateKey,
		"fingerprint":         stateFingerprint,
		"configuration_name":  stateConfiguration,
		"modified":            plannedModified,
		"created":             plannedModified,
		"cert_refresh_forced": true,
		"cert_to_refresh":     big.NewFloat(0),
		"subdomains": []tftypes.Value{
			tftypes.NewValue(tftypes.String, "www.example.com"),
			tftypes.NewValue(tftypes.String, "old.example.com"),
		},
		"intermediate": []tftypes.Value{
			tftypes.NewValue(chain, map[string]tftypes.Value{"certificate": tftypes.NewValue(tftypes.String, stateIntermediate)}),
		},
	})
	none := tftypes.NewValue(p.schema.ValueType(), nil)

	resp, err := p.server.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName: p.name, PriorState: p.encode(state), PlannedState: p.encode(none), Config: p.encode(none),
	})
	if err != nil {
		t.Fatalf("the destroy failed: %v", err)
	}

	// The handler of the last request can still run when the client has its answer or sees
	// the closed connection. It takes the lock before it answers or closes, so taking the lock
	// here puts everything it wrote before what the caller reads from the stand-in.
	srv.mu.Lock()
	defer srv.mu.Unlock()

	var failures []string
	for _, diagnostic := range resp.Diagnostics {
		if diagnostic.Severity == tfprotov5.DiagnosticSeverityError {
			failures = append(failures, diagnostic.Summary+": "+diagnostic.Detail)
		}
	}

	return failures
}

// TestSSLCertificateDestroy pins what a destroy of myrasec_ssl_certificate sends and how it
// deals with a certificate that changed or went away since the last refresh. The certificate
// is deleted with two requests: an update without subdomains, then the delete.
func TestSSLCertificateDestroy(t *testing.T) {
	both := []string{"www.example.com", "old.example.com"}
	const removed = "the subdomains of SSL certificate 7 are removed"

	cases := []struct {
		name string
		srv  *destroyCertServer
		// wantErr is a text the error has to hold, empty for a destroy that succeeds
		wantErr      string
		wantRequests []string
		wantGone     bool
		// wantSubdomains are the subdomains the certificate has on the server afterwards
		wantSubdomains []string
	}{
		{
			name:         "the update removes the subdomains, then the certificate is deleted",
			srv:          &destroyCertServer{modified: plannedModified, subdomains: both},
			wantRequests: []string{"PUT " + plannedModified, "DELETE"},
			wantGone:     true,
		},
		{
			name:         "a name the server took off the certificate since the refresh: sent once more",
			srv:          &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}},
			wantRequests: []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified, "DELETE"},
			wantGone:     true,
		},
		{
			name:           "a name the certificate gained since the refresh: not deleted",
			srv:            &destroyCertServer{modified: serverSideModified, subdomains: append(slices.Clone(both), "new.example.com")},
			wantErr:        staleMessage,
			wantRequests:   []string{"PUT " + plannedModified, "GET"},
			wantSubdomains: append(slices.Clone(both), "new.example.com"),
		},
		{
			name:           "another change with the subdomains of the state: not deleted",
			srv:            &destroyCertServer{modified: serverSideModified, subdomains: both},
			wantErr:        staleMessage,
			wantRequests:   []string{"PUT " + plannedModified, "GET"},
			wantSubdomains: both,
		},
		{
			name:           "the certificate changes again before the second attempt: no third one",
			srv:            &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, changedAfterRead: true},
			wantErr:        staleMessage,
			wantRequests:   []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified, "GET"},
			wantSubdomains: []string{"www.example.com"},
		},
		{
			name:         "the certificate is removed between the read and the second attempt",
			srv:          &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, goneAfterRead: true},
			wantRequests: []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified, "GET"},
			wantGone:     true,
		},
		{
			name:         "the second attempt deletes behind an error answer",
			srv:          &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, deleteStatus: []int{http.StatusInternalServerError}, deleteLost: true},
			wantRequests: []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified, "DELETE", "GET"},
			wantGone:     true,
		},
		{
			name:         "the second attempt fails on the delete: reported, no third attempt",
			srv:          &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, deleteStatus: []int{http.StatusBadRequest}},
			wantErr:      removed,
			wantRequests: []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified, "DELETE", "GET"},
		},
		{
			name:           "the connection breaks during the update: reported, the certificate is not read",
			srv:            &destroyCertServer{modified: plannedModified, subdomains: both, drop: 1},
			wantErr:        `Put "`,
			wantRequests:   []string{"PUT " + plannedModified},
			wantSubdomains: both,
		},
		{
			// The error is the one of the second update, not the refusal of the first.
			name:           "the connection breaks during the second update: reported, the certificate is not read",
			srv:            &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, drop: 3},
			wantErr:        `Put "`,
			wantRequests:   []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified},
			wantSubdomains: []string{"www.example.com"},
		},
		{
			// Everything but the timestamp would allow the second attempt: the certificate
			// lost a subdomain and nothing else differs. The stored timestamp is still the
			// one that was sent, so the refusal has another reason.
			name:           "an update refused with HTTP 400 while the stored timestamp is the sent one: not sent again",
			srv:            &destroyCertServer{modified: plannedModified, subdomains: []string{"www.example.com"}, updateStatus: http.StatusBadRequest},
			wantErr:        "update denied",
			wantRequests:   []string{"PUT " + plannedModified, "GET"},
			wantSubdomains: []string{"www.example.com"},
		},
		{
			name:           "the read after the refusal fails: the refusal is reported",
			srv:            &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, readStatus: http.StatusForbidden},
			wantErr:        staleMessage,
			wantRequests:   []string{"PUT " + plannedModified, "GET"},
			wantSubdomains: []string{"www.example.com"},
		},
		{
			name:           "an update refused for another reason: reported, not sent again",
			srv:            &destroyCertServer{modified: serverSideModified, subdomains: []string{"www.example.com"}, updateStatus: http.StatusForbidden},
			wantErr:        "update denied",
			wantRequests:   []string{"PUT " + plannedModified, "GET"},
			wantSubdomains: []string{"www.example.com"},
		},
		{
			name:         "the certificate no longer exists: nothing is left to delete",
			srv:          &destroyCertServer{gone: true},
			wantRequests: []string{"PUT " + plannedModified, "GET"},
			wantGone:     true,
		},
		{
			name:         "a delete that fails after the update: the error names the removed subdomains, not sent again",
			srv:          &destroyCertServer{modified: plannedModified, subdomains: both, deleteStatus: []int{http.StatusBadRequest}},
			wantErr:      removed,
			wantRequests: []string{"PUT " + plannedModified, "DELETE", "GET"},
		},
		{
			name:           "a name the certificate gets between the update and the delete: reported, not sent again",
			srv:            &destroyCertServer{modified: plannedModified, subdomains: both, assignedBeforeDelete: "new.example.com"},
			wantErr:        removed,
			wantRequests:   []string{"PUT " + plannedModified, "DELETE", "GET"},
			wantSubdomains: []string{"new.example.com"},
		},
		{
			name:         "a delete that went through behind an error answer",
			srv:          &destroyCertServer{modified: plannedModified, subdomains: both, deleteStatus: []int{http.StatusInternalServerError}, deleteLost: true},
			wantRequests: []string{"PUT " + plannedModified, "DELETE", "GET"},
			wantGone:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.srv
			srv.t = t

			failures := destroySSLCertificate(t, srv)

			switch {
			case tc.wantErr == "" && len(failures) > 0:
				t.Fatalf("the destroy failed: %v", failures)
			case tc.wantErr != "" && (len(failures) != 1 || !strings.Contains(failures[0], tc.wantErr)):
				t.Fatalf("errors = %v, want one that holds %q", failures, tc.wantErr)
			}
			if tc.wantErr != "" && !strings.HasPrefix(failures[0], "Error deleting SSL certificate: ") {
				t.Errorf("error = %q, want the summary of the delete", failures[0])
			}
			if tc.wantErr != removed && len(failures) > 0 && strings.Contains(failures[0], removed) {
				t.Errorf("error = %q, it claims removed subdomains although the update was refused", failures[0])
			}

			if !slices.Equal(srv.requests, tc.wantRequests) {
				t.Errorf("requests = %v, want %v", srv.requests, tc.wantRequests)
			}
			if srv.gone != tc.wantGone {
				t.Errorf("certificate deleted = %v, want %v", srv.gone, tc.wantGone)
			}
			if !srv.gone && !slices.Equal(srv.subdomains, tc.wantSubdomains) {
				t.Errorf("subdomains on the server = %v, want %v", srv.subdomains, tc.wantSubdomains)
			}

			for i, update := range srv.updates {
				var body struct {
					ID            int               `json:"id"`
					Subdomains    []string          `json:"subdomains"`
					Intermediates []json.RawMessage `json:"intermediates"`
				}
				if err := json.Unmarshal([]byte(update), &body); err != nil {
					t.Fatalf("update #%d: %v", i+1, err)
				}
				if body.ID != 7 || len(body.Subdomains) != 0 {
					t.Errorf("update #%d sent id %d and subdomains %v, want id 7 and no subdomains", i+1, body.ID, body.Subdomains)
				}
				// A chain that is sent is validated again. An intermediate that expired since
				// the upload would then keep the certificate from being deleted.
				if len(body.Intermediates) != 0 || strings.Contains(update, stateIntermediate) {
					t.Errorf("update #%d sent the chain of the state: %s", i+1, update)
				}
			}
			for i, body := range srv.deletes {
				if body != "" {
					t.Errorf("delete #%d has a body: %s", i+1, body)
				}
			}
		})
	}
}

// TestSSLCertificateDestroyAfterAFailedDelete covers the run after a destroy whose update went
// through and whose delete failed. Terraform keeps the state of before the failed destroy, so
// without a refresh the next destroy sends the old timestamp and the old subdomains again.
func TestSSLCertificateDestroyAfterAFailedDelete(t *testing.T) {
	both := []string{"www.example.com", "old.example.com"}

	// The certificate differs from the state only in the subdomains the failed run removed:
	// the second destroy must get through.
	t.Run("the certificate is left without subdomains: the next destroy deletes it", func(t *testing.T) {
		srv := &destroyCertServer{t: t, modified: plannedModified, subdomains: both, deleteStatus: []int{http.StatusBadRequest}}

		if failures := destroySSLCertificate(t, srv); len(failures) != 1 {
			t.Fatalf("errors of the first destroy = %v, want the failed delete", failures)
		}
		if srv.gone || len(srv.subdomains) != 0 {
			t.Fatalf("after the first destroy: deleted = %v, subdomains = %v, want a certificate without subdomains", srv.gone, srv.subdomains)
		}
		stamped := srv.modified
		srv.requests = nil

		if failures := destroySSLCertificate(t, srv); len(failures) > 0 {
			t.Fatalf("the second destroy failed: %v", failures)
		}
		if want := []string{"PUT " + plannedModified, "GET", "PUT " + stamped, "DELETE"}; !slices.Equal(srv.requests, want) {
			t.Errorf("requests of the second destroy = %v, want %v", srv.requests, want)
		}
		if !srv.gone {
			t.Error("the second destroy did not delete the certificate")
		}
	})

	// The API refused the delete because the certificate got a name between the two requests.
	// The state does not know that name, so the certificate is kept until a refresh shows it.
	t.Run("the certificate got a name in the meantime: the next destroy keeps it", func(t *testing.T) {
		srv := &destroyCertServer{t: t, modified: plannedModified, subdomains: both, assignedBeforeDelete: "new.example.com"}

		if failures := destroySSLCertificate(t, srv); len(failures) != 1 {
			t.Fatalf("errors of the first destroy = %v, want the refused delete", failures)
		}
		srv.requests = nil

		failures := destroySSLCertificate(t, srv)
		if len(failures) != 1 || !strings.Contains(failures[0], staleMessage) {
			t.Fatalf("errors of the second destroy = %v, want the refusal of the update", failures)
		}
		if want := []string{"PUT " + plannedModified, "GET"}; !slices.Equal(srv.requests, want) {
			t.Errorf("requests of the second destroy = %v, want %v", srv.requests, want)
		}
		if srv.gone || !slices.Equal(srv.subdomains, []string{"new.example.com"}) {
			t.Errorf("after the second destroy: deleted = %v, subdomains = %v, want the certificate with its new name", srv.gone, srv.subdomains)
		}
	})
}

// TestSSLCertificateDestroyHonoursTheContext checks that every request of the destroy runs
// under its context: an interrupted destroy gives up the request that is under way and sends
// no further one.
func TestSSLCertificateDestroyHonoursTheContext(t *testing.T) {
	cases := []struct {
		name string
		// hold is the number of the request during which the context ends, 0 ends it before
		// the destroy starts
		hold int
		// changedAfterRead lets the API refuse the second update, so that the certificate is
		// read once more
		changedAfterRead bool
		wantRequests     []string
	}{
		{name: "before the first request"},
		{name: "while the certificate is read again", hold: 2, wantRequests: []string{"PUT " + plannedModified, "GET"}},
		{name: "while the requests are sent again", hold: 3, wantRequests: []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified}},
		{name: "while the certificate is read after the second attempt", hold: 4, changedAfterRead: true, wantRequests: []string{"PUT " + plannedModified, "GET", "PUT " + serverSideModified, "GET"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := resourceMyrasecSSLCertificate()
			// The certificate lost a subdomain since the refresh, so the destroy gets to its
			// second attempt: update, read, update.
			srv := &destroyCertServer{t: t, modified: serverSideModified, subdomains: []string{"www.example.com"}, changedAfterRead: tc.changedAfterRead, hold: tc.hold, held: make(chan struct{})}

			state := &terraform.InstanceState{
				ID: "7",
				Attributes: map[string]string{
					"id":                 "7",
					"certificate_id":     "7",
					"domain_name":        "example.com",
					"domain_id":          "1",
					"certificate":        stateCertificate,
					"key":                stateKey,
					"fingerprint":        stateFingerprint,
					"configuration_name": stateConfiguration,
					"modified":           plannedModified,
					"created":            plannedModified,
					"subdomains.#":       "2",
					"subdomains." + schemaHashString("www.example.com"): "www.example.com",
					"subdomains." + schemaHashString("old.example.com"): "old.example.com",
				},
			}
			d, err := schemaMapData(r, state, &terraform.InstanceDiff{Destroy: true})
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.hold == 0 {
				cancel()
			} else {
				go func() {
					select {
					case <-srv.held:
						cancel()
					case <-ctx.Done():
					}
				}()
			}

			diags := r.DeleteContext(ctx, d, domainTestClient(t, srv))
			if !diags.HasError() {
				t.Error("a destroy with an ended context reported no error")
			}

			srv.mu.Lock()
			defer srv.mu.Unlock()
			if !slices.Equal(srv.requests, tc.wantRequests) || srv.gone {
				t.Errorf("requests = %v, deleted = %v, want %v and no delete", srv.requests, srv.gone, tc.wantRequests)
			}
		})
	}
}
