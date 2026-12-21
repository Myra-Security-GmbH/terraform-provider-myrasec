package myrasec

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/sync/semaphore"
)

// The API can answer a write of the settings of a subdomain or of a tag with HTTP 500 while
// another write is on its way. Terraform writes several objects side by side, so an apply
// that writes settings next to other objects runs into that answer. Repeating the write
// (retrySettingsWrite) covers it only while the other writes leave a gap: in an apply that
// keeps writing every attempt can meet another write.
//
// The provider therefore sends a settings write alone. Every other write waits until it has
// its answer. The settings write itself waits until the writes that are on their way have
// theirs. Writes that are no settings writes still run side by side. Reads are never held up.
//
// The order covers the writes of one provider process. Terraform starts a process for every
// provider configuration, so the writes of another configuration (an alias), of another run
// and of other clients of the API are not part of it. The repeat of a settings write remains
// for those.
//
// The wait for the turn is part of the operation that sends the write and counts against
// its timeout (the timeouts block of the resource). Settings writes are sent one after the
// other, so a write can wait for as many of them as Terraform runs operations side by side.

// writeOrderSlots is the number of writes that can be on their way at the same time. A
// settings write takes all of them, every other write takes one.
const writeOrderSlots = 1 << 30

// writeOrder is the order of the writes of this provider process. Waiting writes are let
// through in the order they arrived, so a settings write is not passed by the writes that
// arrive after it.
var writeOrder = semaphore.NewWeighted(writeOrderSlots)

// settingsWriteTimeout is the default time of the create and of the update of the settings
// resources. It leaves room for the wait for the turn behind other settings writes.
const settingsWriteTimeout = 5 * time.Minute

// settingsWriteKey marks a context whose requests are writes of settings.
type settingsWriteKey struct{}

// asSettingsWrite returns a context that marks the writes sent with it as writes of
// settings. A read sent with it stays a read.
func asSettingsWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, settingsWriteKey{}, true)
}

// writeSlots returns how many slots of the write order a request needs: none for a read, all
// of them for a write of settings and one for every other write.
func writeSlots(req *http.Request) int64 {
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		return 0
	}
	if req.Context().Value(settingsWriteKey{}) != nil {
		return writeOrderSlots
	}

	return 1
}

// orderedTransport sends the requests of an API client. It holds a write back until the
// write order lets it through and limits the time of every request.
//
// The time limit of a request starts when the request is sent, not while it waits for its
// turn. The limit of the HTTP client would count that wait and could end a write that was
// never sent. The timeout of the operation counts the wait, it comes with the context.
type orderedTransport struct {
	next    http.RoundTripper
	order   *semaphore.Weighted
	timeout time.Duration
}

// RoundTrip sends the request once the write order lets it through. A write keeps its slots
// until the API has answered. A context that ends while the request waits for its turn ends
// the request, which was not sent then.
func (t *orderedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()

	if slots := writeSlots(req); slots > 0 {
		if err := t.order.Acquire(ctx, slots); err != nil {
			return nil, fmt.Errorf("the request was not sent, it waited for other writes: %w", err)
		}
		defer t.order.Release(slots)
	}

	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	resp, err := t.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	// The time limit covers the body as well, it ends when the body is closed.
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}

	return resp, nil
}

// cancelOnClose is the body of a response whose request has a time limit. Closing it
// releases the limit.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

// Close closes the body and releases the time limit of its request.
func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()

	return err
}

// newAPIHTTPClient returns the HTTP client of an API client. It sends through next, holds
// the writes of the process in their order and limits every request to apiRequestTimeout.
func newAPIHTTPClient(next http.RoundTripper) *http.Client {
	return &http.Client{Transport: &orderedTransport{next: next, order: writeOrder, timeout: apiRequestTimeout}}
}
