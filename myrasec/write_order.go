package myrasec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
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
// theirs. Writes that are no settings writes still run side by side. Reads never wait for a turn.
//
// The order covers the writes of one provider process. Terraform starts a process for every
// provider configuration, so the writes of another configuration (an alias), of another run
// and of other clients of the API are not part of it. The repeat of a settings write remains
// for those.
//
// The wait for the turn is part of the operation that sends the write and counts against
// its timeout (the timeouts block of the resource). Settings writes are sent one after the
// other, so a write can wait for as many of them as Terraform runs operations side by side.
// That holds for every write. Most writes are not tied to the context of their operation
// once they were sent (untiedWrite): their wait ends with the operation, the sent request
// does not. The other writes are sent with the context of their operation and end with it
// at any time. TestWritesCarryTheContextOfTheirOperation lists them.
//
// The API client waits for the request rate (api_rate_limit) before it hands a request to its
// HTTP client, which is before a write waits for its turn. Writes that waited for a settings
// write would therefore all be sent at the moment that write has its answer. The transport
// takes the request rate again once a request has its turn (requestPace), so the rate holds
// for what is sent. Reads do not wait for a turn. They share the request rate.

// writeOrderSlots is the number of writes that can be on their way at the same time. A
// settings write takes all of them, every other write takes one.
const writeOrderSlots = 1 << 30

// writeOrder is the order of the writes of this provider process. Waiting writes are let
// through in the order they arrived, so a settings write is not passed by the writes that
// arrive after it.
var writeOrder = semaphore.NewWeighted(writeOrderSlots)

// writeOperationTimeout is the default time of an operation that writes. It leaves room for
// the wait for the turn behind settings writes. One request still has apiRequestTimeout.
const writeOperationTimeout = 5 * time.Minute

// settingsWriteTimeout is the default time of the create and of the update of the settings
// resources. It leaves room for the wait for the turn behind other settings writes.
const settingsWriteTimeout = writeOperationTimeout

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

// turnKey holds the context of the operation in the context of a write that is not tied to
// that operation.
type turnKey struct{}

// untiedWrite returns the context for a write that is not given up once it was sent. A
// request the client gives up can still be stored by the API, which would leave an object
// that is in no state. The returned context therefore does not end with ctx. The wait for
// the turn in the write order still ends with ctx: a write that waits there was not sent.
// The time limit of a request bounds the request itself.
func untiedWrite(ctx context.Context) context.Context {
	return context.WithValue(context.WithoutCancel(ctx), turnKey{}, turnContext(ctx))
}

// turnContext returns the context that the wait for the turn of a request sent with ctx
// ends with: the context of the operation for an untied write, ctx itself otherwise.
func turnContext(ctx context.Context) context.Context {
	if turn, ok := ctx.Value(turnKey{}).(context.Context); ok {
		return turn
	}

	return ctx
}

// requestPace spaces the requests an API client sends: one per interval. A request that
// comes after a pause is sent at once.
//
// One request at a time waits for its moment and the others wait for that request. The
// moment of a request is counted from the moment the request before it was really let
// through, not from a moment that was planned for it. Requests whose waits ran late, for
// example because the process did not run for a while, are therefore still sent an interval
// apart and not all at once.
type requestPace struct {
	interval time.Duration

	// turn is held by the request that waits for its moment
	turn chan struct{}
	// last is the moment the last request was let through. The holder of turn uses it.
	last time.Time

	// sleep waits for a duration or for the end of the context, see sleepContext. A test
	// replaces it to let a wait run late.
	sleep func(ctx context.Context, d time.Duration) error
}

// newRequestPace returns the pace for a number of requests per second. Without a limit (0)
// it returns nil, which sends every request at once.
func newRequestPace(perSecond int) *requestPace {
	if perSecond <= 0 {
		return nil
	}

	return requestPaceEvery(time.Second / time.Duration(perSecond))
}

// requestPaceEvery returns the pace that lets one request through per interval.
func requestPaceEvery(interval time.Duration) *requestPace {
	return &requestPace{interval: interval, turn: make(chan struct{}, 1), sleep: sleepContext}
}

// wait returns when the request may be sent. It returns the error of the context when the
// context ends first: the request is not sent then and takes no moment from the others.
func (p *requestPace) wait(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if err := ended(ctx); err != nil {
		return err
	}

	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.turn }()

	if wait := time.Until(p.last.Add(p.interval)); wait > 0 {
		if err := p.sleep(ctx, wait); err != nil {
			return err
		}
	}
	// The moment and the end of the context can come together. A request whose context has
	// ended is not let through.
	if err := ended(ctx); err != nil {
		return err
	}

	p.last = time.Now()

	return nil
}

// sleepContext waits for the duration. It returns the error of the context when the context
// ends first.
func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ended returns the error of a context that has ended. A deadline that is reached counts as
// the end before the context reports it: the context learns of its deadline from a timer,
// which can run after the moment a request waited for.
func ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}

	return nil
}

// errRequestNotSent is in the error of a request the transport did not hand on: the request
// never left the provider. Every other error of a request leaves open whether the API got
// it.
var errRequestNotSent = errors.New("the request was not sent")

// requestNotSent reports whether the error says that its request never left the provider,
// so the API cannot have carried it out. An error of a context alone does not say that: a
// request that was sent ends with one as well.
func requestNotSent(err error) bool {
	return errors.Is(err, errRequestNotSent)
}

// orderedTransport sends the requests of an API client. It holds a write back until the
// write order lets it through, sends the requests at the request rate and limits the time
// of every request.
//
// The time limit of a request starts when the request is sent, not while it waits for its
// turn or for the request rate. The limit of the HTTP client would count those waits and
// could end a write that was never sent. The timeout of the operation counts them, it comes
// with the context.
type orderedTransport struct {
	next  http.RoundTripper
	order *semaphore.Weighted
	// pace spaces the requests that are sent, nil sends each at once
	pace    *requestPace
	timeout time.Duration
}

// RoundTrip sends the request once the write order lets it through and the request rate
// allows it. A context that ends while the request waits for either ends the request, which
// was not sent then. A write that is not tied to its operation waits with the context of the
// operation, see untiedWrite. A request of an operation that has ended before is not sent
// either.
//
// A write keeps its slots until its answer is complete: until the body is closed, the
// request fails or its time limit ends. The headers of an answer can arrive before the API
// is done with the write, so the next write waits for the whole answer.
func (t *orderedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// An operation that has ended sends nothing more. The API client repeats a request the
	// API refuses for the moment (HTTP 429) after the delay the API asks for. For a write
	// that is not tied to its operation it does so past the end of the operation as well.
	// That repeat ends here and names its cause.
	turn := turnContext(req.Context())
	if err := ended(turn); err != nil {
		return nil, fmt.Errorf("%w, its operation had ended: %w", errRequestNotSent, err)
	}

	release := func() {}
	slots := writeSlots(req)
	if slots > 0 {
		if err := t.order.Acquire(turn, slots); err != nil {
			return nil, fmt.Errorf("%w, it waited for other writes: %w", errRequestNotSent, err)
		}
		release = sync.OnceFunc(func() { t.order.Release(slots) })
	}
	// The request rate comes after the wait for the turn: writes that waited together are
	// sent one after the other.
	if err := t.pace.wait(turn); err != nil {
		release()

		return nil, fmt.Errorf("%w, it waited for the request rate: %w", errRequestNotSent, err)
	}

	// The operation can end at the very moment the request has its turn. The request is not
	// sent then.
	if err := ended(turn); err != nil {
		release()

		return nil, fmt.Errorf("%w, its operation had ended: %w", errRequestNotSent, err)
	}

	ctx, cancel := context.WithTimeout(req.Context(), t.timeout)
	if slots > 0 {
		// The slots also come back when the request ends without its body being closed.
		context.AfterFunc(ctx, release)
	}

	resp, err := t.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		release()

		return nil, err
	}
	// The time limit covers the body as well, it ends when the body is closed.
	resp.Body = &endOnClose{ReadCloser: resp.Body, end: func() {
		cancel()
		release()
	}}

	return resp, nil
}

// endOnClose is the body of a response whose request has a time limit and, for a write,
// slots of the write order. Closing it releases both.
type endOnClose struct {
	io.ReadCloser
	end func()
}

// Close closes the body, releases the time limit of its request and returns its slots.
func (b *endOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.end()

	return err
}

// newAPIHTTPClient returns the HTTP client of an API client. It sends through next, holds
// the writes of the process in their order, sends at most rateLimit requests per second (0
// for no limit) and limits every request to apiRequestTimeout.
func newAPIHTTPClient(next http.RoundTripper, rateLimit int) *http.Client {
	return &http.Client{Transport: &orderedTransport{next: next, order: writeOrder, pace: newRequestPace(rateLimit), timeout: apiRequestTimeout}}
}
