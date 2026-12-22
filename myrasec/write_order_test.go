package myrasec

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"golang.org/x/sync/semaphore"
)

// inBubble runs a test of the write order with the clock and the scheduling of
// testing/synctest. The test sees what every request does once all of them wait: nothing is
// decided by how fast a goroutine gets to run and no time limit is a real one.
func inBubble(t *testing.T, name string, test func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, test)
	})
}

// orderProbe sends requests through a write order of its own and reports the requests the
// order let through. Such a request is held until the test lets it go, so the test decides
// which requests are on their way. It is made for a test in a bubble (inBubble).
type orderProbe struct {
	t         *testing.T
	transport *orderedTransport
	requests  sync.WaitGroup

	mu       sync.Mutex
	arrived  []string
	gates    map[string]chan struct{}
	contexts map[string]context.Context
	ended    bool
}

func newOrderProbe(t *testing.T, timeout time.Duration) *orderProbe {
	t.Helper()
	p := &orderProbe{t: t, gates: map[string]chan struct{}{}, contexts: map[string]context.Context{}}
	p.transport = &orderedTransport{
		order:   semaphore.NewWeighted(writeOrderSlots),
		timeout: timeout,
		next: roundTripper(func(r *http.Request) (*http.Response, error) {
			name := strings.TrimPrefix(r.URL.Path, "/")
			p.mu.Lock()
			p.contexts[name] = r.Context()
			p.arrived = append(p.arrived, name)
			p.mu.Unlock()

			select {
			case <-p.gate(name):
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}),
	}
	t.Cleanup(p.end)

	return p
}

// end lets every request go, the held ones and the ones that still wait for their turn, and
// waits until all of them are done. No request outlives the test.
func (p *orderProbe) end() {
	p.mu.Lock()
	p.ended = true
	for _, gate := range p.gates {
		select {
		case <-gate:
		default:
			close(gate)
		}
	}
	p.mu.Unlock()

	p.requests.Wait()
}

// gate returns the channel that holds the request of the name until it is closed. Once the
// probe has ended no request is held any more.
func (p *orderProbe) gate(name string) chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()

	gate, ok := p.gates[name]
	if !ok {
		gate = make(chan struct{})
		if p.ended {
			close(gate)
		}
		p.gates[name] = gate
	}

	return gate
}

// send starts a request and returns the channel its result arrives on. A request with
// settings set is sent the way retrySettingsWrite sends its write.
func (p *orderProbe) send(ctx context.Context, name, method string, settings bool) <-chan error {
	p.t.Helper()
	if settings {
		ctx = asSettingsWrite(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://api.example.com/"+name, nil)
	if err != nil {
		p.t.Fatal(err)
	}

	done := make(chan error, 1)
	p.requests.Go(func() {
		resp, err := p.transport.RoundTrip(req)
		if err == nil {
			err = resp.Body.Close()
		}
		done <- err
	})

	return done
}

// letGo lets the held request of the name get its answer.
func (p *orderProbe) letGo(name string) {
	close(p.gate(name))
}

// wantArrival fails unless the order has let the request of the name through and no other
// request with it.
func (p *orderProbe) wantArrival(name string) {
	p.t.Helper()
	synctest.Wait()

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.arrived) != 1 || p.arrived[0] != name {
		p.t.Fatalf("the order let %q through, want %q", p.arrived, name)
	}
	p.arrived = nil
}

// wantNoArrival fails when the order has let a request through. Every request has come as
// far as it gets by then, so a request that is not held back has arrived.
func (p *orderProbe) wantNoArrival() {
	p.t.Helper()
	synctest.Wait()

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.arrived) != 0 {
		p.t.Fatalf("the order let %q through, want it held back", p.arrived)
	}
}

// wantDone returns the result of a request that has to be done.
func (p *orderProbe) wantDone(done <-chan error) error {
	p.t.Helper()
	synctest.Wait()

	select {
	case err := <-done:
		return err
	default:
		p.t.Fatal("the request did not end")
		return nil
	}
}

// wantNotDone fails when the request has ended.
func (p *orderProbe) wantNotDone(done <-chan error) {
	p.t.Helper()
	synctest.Wait()

	select {
	case err := <-done:
		p.t.Fatalf("the request ended with %v, want it on its way", err)
	default:
	}
}

// wantAllDone fails when one of the requests has not ended or ended with an error.
func (p *orderProbe) wantAllDone(requests ...<-chan error) {
	p.t.Helper()
	for _, done := range requests {
		if err := p.wantDone(done); err != nil {
			p.t.Errorf("a request failed: %v", err)
		}
	}
}

// context returns the context the request of the name was sent with.
func (p *orderProbe) context(name string) context.Context {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.contexts[name]
}

// TestOrderProbeEndsItsRequests pins that the probe leaves no request behind: a request that
// is held and one that waits for its turn both end with the test. A request that stayed
// would fail the test, a bubble does not end while one of its goroutines waits.
func TestOrderProbeEndsItsRequests(t *testing.T) {
	inBubble(t, "held and waiting requests", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		settings := p.send(context.Background(), "settings", http.MethodPost, true)
		p.wantArrival("settings")
		waiting := p.send(context.Background(), "waiting", http.MethodPost, false)
		p.wantNoArrival()

		p.end()
		for name, done := range map[string]<-chan error{"settings": settings, "waiting": waiting} {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("%s ended with %v", name, err)
				}
			default:
				t.Errorf("%s did not end with the probe", name)
			}
		}
	})
}

// TestWriteSlots pins which requests the write order holds back: a write of settings takes
// every slot, every other write one and a read none, also a read with the context of a
// settings write.
func TestWriteSlots(t *testing.T) {
	for _, tc := range []struct {
		method   string
		settings bool
		want     int64
	}{
		{http.MethodGet, false, 0},
		{http.MethodHead, false, 0},
		{http.MethodPost, false, 1},
		{http.MethodPut, false, 1},
		{http.MethodDelete, false, 1},
		{http.MethodGet, true, 0},
		{http.MethodHead, true, 0},
		{http.MethodPost, true, writeOrderSlots},
		{http.MethodPut, true, writeOrderSlots},
		{http.MethodDelete, true, writeOrderSlots},
	} {
		for _, untied := range []bool{false, true} {
			ctx := context.Background()
			if tc.settings {
				ctx = asSettingsWrite(ctx)
			}
			if untied {
				ctx = untiedWrite(ctx)
			}
			req, err := http.NewRequestWithContext(ctx, tc.method, "http://api.example.com/domain/1/www.example.com/settings", nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := writeSlots(req); got != tc.want {
				t.Errorf("%s, settings write %v, untied %v: slots = %d, want %d", tc.method, tc.settings, untied, got, tc.want)
			}
		}
	}
}

// TestWriteOrder pins the order of the writes: a write of settings is sent alone, every other
// write waits for it and it waits for the writes that are on their way. Other writes run side
// by side and a read is never held back.
func TestWriteOrder(t *testing.T) {
	ctx := context.Background()

	inBubble(t, "a settings write waits for a write that is on its way", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		write := p.send(ctx, "write", http.MethodPost, false)
		p.wantArrival("write")
		settings := p.send(ctx, "settings", http.MethodPost, true)
		p.wantNoArrival()

		p.letGo("write")
		p.wantArrival("settings")
		p.letGo("settings")
		p.wantAllDone(write, settings)
	})

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		inBubble(t, "a write waits for a settings write that is on its way/"+method, func(t *testing.T) {
			p := newOrderProbe(t, time.Hour)

			settings := p.send(ctx, "settings", http.MethodPost, true)
			p.wantArrival("settings")
			write := p.send(ctx, "write", method, false)
			p.wantNoArrival()

			p.letGo("settings")
			p.wantArrival("write")
			p.letGo("write")
			p.wantAllDone(settings, write)
		})
	}

	inBubble(t, "two settings writes are sent one after the other", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		first := p.send(ctx, "first", http.MethodPost, true)
		p.wantArrival("first")
		second := p.send(ctx, "second", http.MethodDelete, true)
		p.wantNoArrival()

		p.letGo("first")
		p.wantArrival("second")
		p.letGo("second")
		p.wantAllDone(first, second)
	})

	inBubble(t, "other writes are sent side by side", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		first := p.send(ctx, "first", http.MethodPost, false)
		p.wantArrival("first")
		second := p.send(ctx, "second", http.MethodDelete, false)
		p.wantArrival("second")

		p.letGo("first")
		p.letGo("second")
		p.wantAllDone(first, second)
	})

	inBubble(t, "a read is not held back", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		settings := p.send(ctx, "settings", http.MethodPost, true)
		p.wantArrival("settings")
		read := p.send(ctx, "read", http.MethodGet, false)
		p.wantArrival("read")
		// The settings resources read with the context of their write as well.
		marked := p.send(ctx, "marked", http.MethodGet, true)
		p.wantArrival("marked")

		p.letGo("settings")
		p.letGo("read")
		p.letGo("marked")
		p.wantAllDone(settings, read, marked)
	})

	// Without that an apply that keeps writing would hold a settings write back for good.
	inBubble(t, "a settings write is not passed by a write that arrives after it", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		first := p.send(ctx, "first", http.MethodPost, false)
		p.wantArrival("first")
		settings := p.send(ctx, "settings", http.MethodPost, true)
		p.wantNoArrival()
		later := p.send(ctx, "later", http.MethodPost, false)
		p.wantNoArrival()

		p.letGo("first")
		p.wantArrival("settings")
		p.letGo("settings")
		p.wantArrival("later")
		p.letGo("later")
		p.wantAllDone(first, settings, later)
	})
}

// TestWriteOrderEndsWithTheContext pins that a write that waits for its turn ends with its
// context. It was not sent and takes no slot with it: the writes after it get through.
func TestWriteOrderEndsWithTheContext(t *testing.T) {
	inBubble(t, "a cancelled context", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		settings := p.send(context.Background(), "settings", http.MethodPost, true)
		p.wantArrival("settings")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		waiting := p.send(ctx, "waiting", http.MethodPost, false)
		p.wantNoArrival()
		cancel()

		err := p.wantDone(waiting)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want the end of the context", err)
		}
		if err == nil || !strings.Contains(err.Error(), "was not sent") {
			t.Errorf("error = %v, want one that says the request was not sent", err)
		}
		p.wantNoArrival()

		p.letGo("settings")
		next := p.send(context.Background(), "next", http.MethodPost, true)
		p.wantArrival("next")
		p.letGo("next")
		p.wantAllDone(settings, next)
	})
}

// TestUntiedWrite pins the context of a write that is not given up once it was sent: it does
// not end with the operation, it keeps what the context of the operation holds and it names
// the operation as the one its wait for the turn ends with.
func TestUntiedWrite(t *testing.T) {
	type key struct{}
	operation, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "operation"))
	defer cancel()

	for name, ctx := range map[string]context.Context{
		"untied":                  untiedWrite(operation),
		"untied twice":            untiedWrite(untiedWrite(operation)),
		"untied settings write":   untiedWrite(asSettingsWrite(operation)),
		"settings write, untied":  asSettingsWrite(untiedWrite(operation)),
		"derived from the untied": context.WithValue(untiedWrite(operation), key{}, "operation"),
	} {
		if turn := turnContext(ctx); turn.Done() != operation.Done() {
			t.Errorf("%s: the wait for the turn does not end with the operation", name)
		}
		if got := ctx.Value(key{}); got != "operation" {
			t.Errorf("%s: the context lost what the operation holds: %v", name, got)
		}
		if strings.Contains(name, "settings") && ctx.Value(settingsWriteKey{}) == nil {
			t.Errorf("%s: the context is no settings write any more", name)
		}
	}
	if turn := turnContext(operation); turn != operation {
		t.Error("the wait of a tied write does not end with its own context")
	}

	ctx := untiedWrite(operation)
	cancel()
	if err := ctx.Err(); err != nil {
		t.Errorf("the untied context ended with the operation: %v", err)
	}
	if err := turnContext(ctx).Err(); err == nil {
		t.Error("the turn context did not end with the operation")
	}
}

// TestUntiedWriteWaitsWithItsOperation pins what the write order does with a write that is
// not tied to its operation (untiedWrite). While it waits for its turn it was not sent and
// ends with the operation, with its end as with its timeout. Once it is sent it is finished,
// whatever happens to the operation.
func TestUntiedWriteWaitsWithItsOperation(t *testing.T) {
	inBubble(t, "the wait ends when the operation is cancelled", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		settings := p.send(context.Background(), "settings", http.MethodPost, true)
		p.wantArrival("settings")

		operation, cancel := context.WithCancel(context.Background())
		defer cancel()
		waiting := p.send(untiedWrite(operation), "waiting", http.MethodPost, false)
		p.wantNoArrival()
		p.wantNotDone(waiting)
		cancel()

		err := p.wantDone(waiting)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "the request was not sent, it waited for other writes") {
			t.Errorf("error = %v, want the end of the operation and that the request waited for other writes", err)
		}

		// The write is gone for good: it is not sent once the settings write is done.
		p.letGo("settings")
		p.wantAllDone(settings)
		p.wantNoArrival()
	})

	inBubble(t, "the wait ends with the timeout of the operation", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		settings := p.send(context.Background(), "settings", http.MethodPost, true)
		p.wantArrival("settings")

		operation, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		waiting := p.send(untiedWrite(operation), "waiting", http.MethodPost, false)

		// One second before the timeout the write still waits.
		time.Sleep(5*time.Minute - time.Second)
		p.wantNotDone(waiting)
		time.Sleep(time.Second)

		err := p.wantDone(waiting)
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "the request was not sent, it waited for other writes") {
			t.Errorf("error = %v, want the timeout of the operation and that the request waited for other writes", err)
		}

		p.letGo("settings")
		p.wantAllDone(settings)
		p.wantNoArrival()
	})

	inBubble(t, "a write whose operation is over is not sent", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		operation, cancel := context.WithCancel(context.Background())
		cancel()
		// Nothing is on its way, the order is free.
		late := p.send(untiedWrite(operation), "late", http.MethodPost, false)

		err := p.wantDone(late)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "the request was not sent, its operation had ended") {
			t.Errorf("error = %v, want that the request was not sent because its operation had ended", err)
		}
		if strings.Contains(err.Error(), "other writes") {
			t.Errorf("error = %v, want no word about other writes: nothing was on its way", err)
		}
		p.wantNoArrival()
	})

	// A read is not held back by the order. It is not sent for an operation that has ended.
	inBubble(t, "a read whose operation is over is not sent", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		operation, cancel := context.WithCancel(context.Background())
		cancel()
		late := p.send(operation, "late", http.MethodGet, false)

		err := p.wantDone(late)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "the request was not sent, its operation had ended") {
			t.Errorf("error = %v, want that the request was not sent because its operation had ended", err)
		}
		p.wantNoArrival()
	})

	inBubble(t, "a write that got its turn after a wait is sent without the end of the operation", func(t *testing.T) {
		p := newOrderProbe(t, time.Hour)

		settings := p.send(context.Background(), "settings", http.MethodPost, true)
		p.wantArrival("settings")

		operation, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		write := p.send(untiedWrite(operation), "write", http.MethodPost, false)
		time.Sleep(4 * time.Minute)
		p.letGo("settings")
		p.wantArrival("write")

		// The operation ends while the write is on its way. The write is not given up: the API
		// may store it all the same.
		time.Sleep(2 * time.Minute)
		if operation.Err() == nil {
			t.Fatal("the operation has not ended")
		}
		p.wantNotDone(write)
		if err := p.context("write").Err(); err != nil {
			t.Errorf("the sent write ended with its operation: %v", err)
		}

		p.letGo("write")
		p.wantAllDone(settings, write)
	})

	inBubble(t, "a sent write still has the time limit of a request", func(t *testing.T) {
		const limit = 30 * time.Second
		p := newOrderProbe(t, limit)

		write := p.send(untiedWrite(context.Background()), "write", http.MethodPost, false)
		p.wantArrival("write")
		time.Sleep(limit)

		if err := p.wantDone(write); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want the time limit of the request", err)
		}
	})
}

// TestRequestTimeLimitStartsWhenTheRequestIsSent pins that the wait for the turn does not
// count against the time limit of a request. A settings write that waited longer than the
// limit would otherwise end with a timeout although it was never sent.
func TestRequestTimeLimitStartsWhenTheRequestIsSent(t *testing.T) {
	inBubble(t, "a wait that is longer than the limit", func(t *testing.T) {
		const limit = 30 * time.Second
		p := newOrderProbe(t, limit)

		write := p.send(untiedWrite(context.Background()), "write", http.MethodPost, false)
		p.wantArrival("write")
		settings := p.send(context.Background(), "settings", http.MethodPost, true)

		// The write is let go just before its own limit ends. The settings write has waited
		// for nearly a whole limit by then.
		time.Sleep(limit - time.Second)
		p.wantNotDone(settings)
		p.letGo("write")
		p.wantArrival("settings")

		// The limit of the settings write starts now. One that started with the wait would end
		// in a second.
		deadline, ok := p.context("settings").Deadline()
		if !ok {
			t.Fatal("the request has no time limit")
		}
		if remaining := time.Until(deadline); remaining != limit {
			t.Errorf("the time limit ends %v after the request got its turn, want %v", remaining, limit)
		}
		time.Sleep(limit - time.Second)
		p.wantNotDone(settings)

		p.letGo("settings")
		p.wantAllDone(write, settings)
	})
}

// TestRequestTimeLimit pins the time limit of a request: a request without an answer ends
// with it and gives its slots back. A read has the limit as well.
func TestRequestTimeLimit(t *testing.T) {
	inBubble(t, "requests without an answer", func(t *testing.T) {
		const limit = 30 * time.Second
		p := newOrderProbe(t, limit)

		// Nothing lets these requests go, so only the limit ends them.
		for _, tc := range []struct {
			name, method string
			settings     bool
		}{
			{"settings", http.MethodPost, true},
			{"write", http.MethodPost, false},
			{"read", http.MethodGet, false},
		} {
			done := p.send(context.Background(), tc.name, tc.method, tc.settings)
			p.wantArrival(tc.name)

			time.Sleep(limit - time.Second)
			p.wantNotDone(done)
			time.Sleep(time.Second)
			if err := p.wantDone(done); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s: error = %v, want the time limit", tc.name, err)
			}
		}

		// The settings write that timed out holds no slot any more.
		next := p.send(context.Background(), "next", http.MethodPost, true)
		p.wantArrival("next")
		p.letGo("next")
		p.wantAllDone(next)
	})
}

// answerBody is the body of an answer that reports whether it was closed. Its Close can fail.
type answerBody struct {
	io.Reader
	closed   int
	closeErr error
}

func (b *answerBody) Close() error {
	b.closed++
	return b.closeErr
}

// answeringTransport returns an order and a transport that answers every request at once with
// the body. It records the context the request was sent with.
func answeringTransport(body io.ReadCloser, failure error) (*orderedTransport, *context.Context) {
	sent := new(context.Context)
	return &orderedTransport{
		order:   semaphore.NewWeighted(writeOrderSlots),
		timeout: 30 * time.Second,
		next: roundTripper(func(r *http.Request) (*http.Response, error) {
			*sent = r.Context()
			if failure != nil {
				return nil, failure
			}
			return &http.Response{StatusCode: http.StatusOK, Body: body, Request: r}, nil
		}),
	}, sent
}

// free reports whether no write holds a slot of the order.
func free(order *semaphore.Weighted) bool {
	if !order.TryAcquire(writeOrderSlots) {
		return false
	}
	order.Release(writeOrderSlots)

	return true
}

func roundTrip(t *testing.T, transport *orderedTransport, method, name string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, "http://api.example.com/"+name, nil)
	if err != nil {
		t.Fatal(err)
	}

	return transport.RoundTrip(req)
}

// TestRequestTimeLimitCoversTheBody pins that the time limit of a request stays in place
// until the body of its answer is closed. Closing the body releases it.
func TestRequestTimeLimitCoversTheBody(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		inBubble(t, method, func(t *testing.T) {
			body := &answerBody{Reader: strings.NewReader("answer")}
			transport, sent := answeringTransport(body, nil)

			resp, err := roundTrip(t, transport, method, "request")
			if err != nil {
				t.Fatal(err)
			}
			if remaining := time.Until(deadlineOf(t, *sent)); remaining != transport.timeout {
				t.Errorf("the time limit ends in %v, want %v", remaining, transport.timeout)
			}
			if err := (*sent).Err(); err != nil {
				t.Errorf("the context of the request ended before the body was read: %v", err)
			}
			if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "answer" {
				t.Errorf("body = %q, %v, want the answer", got, err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if body.closed != 1 {
				t.Errorf("the body of the answer was closed %d times, want once", body.closed)
			}
			if (*sent).Err() == nil {
				t.Error("closing the body did not release the time limit")
			}
		})
	}
}

func deadlineOf(t *testing.T, ctx context.Context) time.Time {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("the request has no time limit")
	}

	return deadline
}

// TestWriteKeepsItsSlotsUntilItsAnswerIsComplete pins when a write gives its slots back. The
// headers of an answer can arrive before the API is done with the write. The next write
// therefore waits until the body is closed, the request fails or its time limit ends.
func TestWriteKeepsItsSlotsUntilItsAnswerIsComplete(t *testing.T) {
	inBubble(t, "the slots come back when the body is closed", func(t *testing.T) {
		for _, settings := range []bool{false, true} {
			body := &answerBody{Reader: strings.NewReader("answer")}
			transport, _ := answeringTransport(body, nil)

			ctx := context.Background()
			if settings {
				ctx = asSettingsWrite(ctx)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://api.example.com/write", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}

			if free(transport.order) {
				t.Errorf("settings write %v: the write gave its slots back with the headers of its answer", settings)
			}
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			if free(transport.order) {
				t.Errorf("settings write %v: the write gave its slots back before its body was closed", settings)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if !free(transport.order) {
				t.Errorf("settings write %v: the write kept its slots after its body was closed", settings)
			}
		}
	})

	inBubble(t, "a settings write waits for the body of the write before it", func(t *testing.T) {
		body := &answerBody{Reader: strings.NewReader("answer")}
		transport, _ := answeringTransport(body, nil)

		resp, err := roundTrip(t, transport, http.MethodPost, "write")
		if err != nil {
			t.Fatal(err)
		}

		sent := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(asSettingsWrite(context.Background()), http.MethodPost, "http://api.example.com/settings", nil)
			settings, err := transport.RoundTrip(req)
			if err == nil {
				err = settings.Body.Close()
			}
			sent <- err
		}()
		synctest.Wait()
		select {
		case err := <-sent:
			t.Fatalf("the settings write was sent while the answer before it was not complete (%v)", err)
		default:
		}

		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case err := <-sent:
			if err != nil {
				t.Errorf("the settings write failed: %v", err)
			}
		default:
			t.Error("the settings write was not sent after the body before it was closed")
		}
	})

	inBubble(t, "a body that is closed twice gives its slot back once", func(t *testing.T) {
		transport, _ := answeringTransport(&answerBody{Reader: strings.NewReader("answer")}, nil)

		first, err := roundTrip(t, transport, http.MethodPost, "first")
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Body.Close(); err != nil {
			t.Fatal(err)
		}

		// Another write is on its way. The slot it holds is not the first one's to give back.
		second, err := roundTrip(t, transport, http.MethodPost, "second")
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Body.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if free(transport.order) {
			t.Error("the second close of a body gave back the slot of another write")
		}

		if err := second.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if !free(transport.order) {
			t.Error("the second write kept its slot")
		}
	})

	inBubble(t, "a body that fails to close still gives its slot back", func(t *testing.T) {
		failure := errors.New("close failed")
		transport, sent := answeringTransport(&answerBody{Reader: strings.NewReader("answer"), closeErr: failure}, nil)

		resp, err := roundTrip(t, transport, http.MethodPost, "write")
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); !errors.Is(err, failure) {
			t.Errorf("close = %v, want the error of the body", err)
		}
		if (*sent).Err() == nil {
			t.Error("the failed close did not release the time limit")
		}
		if !free(transport.order) {
			t.Error("the write kept its slot after the failed close")
		}
	})

	inBubble(t, "a request that fails gives its slot back at once", func(t *testing.T) {
		failure := errors.New("connection reset by peer")
		transport, sent := answeringTransport(nil, failure)

		if _, err := roundTrip(t, transport, http.MethodPost, "write"); !errors.Is(err, failure) {
			t.Fatalf("error = %v, want the error of the request", err)
		}
		// Not after the goroutines have run: the slot and the time limit are back when the
		// request returns.
		if !free(transport.order) {
			t.Error("the failed write kept its slot")
		}
		if (*sent).Err() == nil {
			t.Error("the failed request kept its time limit")
		}
	})

	inBubble(t, "a body that is never closed gives its slot back with the time limit", func(t *testing.T) {
		body := &answerBody{Reader: strings.NewReader("answer")}
		transport, _ := answeringTransport(body, nil)

		if _, err := roundTrip(t, transport, http.MethodPost, "write"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(transport.timeout - time.Second)
		synctest.Wait()
		if free(transport.order) {
			t.Error("the write gave its slot back before its time limit ended")
		}

		time.Sleep(time.Second)
		synctest.Wait()
		if !free(transport.order) {
			t.Error("the write kept its slot after its time limit ended")
		}
	})
}

// TestAPIHTTPClient pins the HTTP client the provider gives an API client: it holds the
// writes of the process in their order, sends at the request rate and limits every request to
// apiRequestTimeout from the moment it is sent. A time limit of the client itself would count
// the wait for the turn.
func TestAPIHTTPClient(t *testing.T) {
	next := roundTripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("not sent") })
	client := newAPIHTTPClient(next, 5)

	if client.Timeout != 0 {
		t.Errorf("the client has a time limit of %v that counts the wait for the turn, want none", client.Timeout)
	}
	transport, ok := client.Transport.(*orderedTransport)
	if !ok {
		t.Fatalf("the client sends through %T, want the write order", client.Transport)
	}
	if transport.order != writeOrder {
		t.Error("the client does not use the write order of the process")
	}
	if transport.timeout != apiRequestTimeout || apiRequestTimeout != 30*time.Second {
		t.Errorf("the time limit of a request is %v (apiRequestTimeout %v), want 30 seconds", transport.timeout, apiRequestTimeout)
	}
	if transport.pace == nil || transport.pace.interval != 200*time.Millisecond {
		t.Errorf("the client sends at the pace %+v, want a request every 200 ms for 5 requests per second", transport.pace)
	}
	if unlimited := newAPIHTTPClient(next, 0).Transport.(*orderedTransport); unlimited.pace != nil {
		t.Errorf("a client without a rate limit sends at the pace %+v, want none", unlimited.pace)
	}
	if _, err := transport.next.RoundTrip(nil); err == nil || err.Error() != "not sent" {
		t.Errorf("the client does not send through the passed transport: %v", err)
	}
}

// TestWriteRepeatedAfterItsOperationEndedIsNotSent pins what happens to a write the API
// refuses with HTTP 429 and a delay. The API client repeats it after the delay. For a write
// that is not tied to its operation the client sees no deadline, so it waits for the delay
// past the end of the operation as well. The repeat is not sent then and the error names the
// operation as its cause, not other writes.
func TestWriteRepeatedAfterItsOperationEndedIsNotSent(t *testing.T) {
	var attempts atomic.Int32
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Retry-After", "60")
		accessError(w, http.StatusTooManyRequests, "Too many requests.")
	})
	client := domainTestClient(t, api)

	synctest.Test(t, func(t *testing.T) {
		// The number of attempts the provider configures.
		client.SetMaxRetries(3)
		transport := &orderedTransport{next: lifecycleWithoutNetwork{api}, order: semaphore.NewWeighted(writeOrderSlots), timeout: apiRequestTimeout}
		if err := client.SetHTTPClient(&http.Client{Transport: transport}); err != nil {
			t.Fatal(err)
		}

		operation, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := client.DeleteRedirectContext(untiedWrite(operation), &myrasec.Redirect{ID: 1}, 1, "www.example.com")

		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "the request was not sent, its operation had ended") {
			t.Errorf("error = %v, want that the repeat was not sent because its operation had ended", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("%d requests reached the API, want the first attempt only", got)
		}
		if !free(transport.order) {
			t.Error("the write kept its slot")
		}
	})
}

// TestWritesCarryTheContextOfTheirOperation reads the source of the provider and checks
// every call of a writing method of the API client. A write waits for its turn in the write
// order with the context it is sent with, so every write has to be sent with one that knows
// its operation: a write sent with the background context would wait behind settings writes
// without an end and be sent after its operation has failed.
//
// A write is sent with untiedWrite(ctx): its wait ends with the operation, the sent request
// does not, because the API can still store a request the client gives up. The writes on the
// list are sent with the context of the operation itself and end with it at any time.
func TestWritesCarryTheContextOfTheirOperation(t *testing.T) {
	// tied names the writing methods that are sent with the context of their operation and
	// the number of calls that do so. They were sent that way before the write order as
	// well. Every other call of a writing method has to use untiedWrite(ctx).
	tied := map[string]int{
		// The settings of a subdomain and of a tag, see retrySettingsWrite
		"UpdateSettingsPartialContext":    3,
		"UpdateTagSettingsPartialContext": 3,
		// The environment of a new domain, set after its create. The update of the resource
		// uses the same method with untiedWrite(ctx).
		"UpdateDomainContext": 1,
		// API keys and API tokens
		"DeleteApiKeyContext":   1,
		"CreateApiTokenContext": 1,
		"UpdateApiTokenContext": 1,
		"DeleteApiTokenContext": 1,
		// Replication DNS zones
		"CreateReplicationDNSZoneContext": 1,
		"UpdateReplicationDNSZoneContext": 1,
		"DeleteReplicationDNSZoneContext": 1,
		// The delete of an SSL certificate, see deleteSSLCertificateRetryingStale
		"DeleteSSLCertificateContext": 3,
		// User groups, their members and the permissions
		"CreateUserGroupContext":           1,
		"UpdateUserGroupContext":           1,
		"DeleteUserGroupContext":           1,
		"AddUserToGroupContext":            1,
		"RemoveUserFromGroupContext":       1,
		"AddUserPermissionContext":         1,
		"RemoveUserPermissionContext":      1,
		"AddUserGroupPermissionContext":    1,
		"RemoveUserGroupPermissionContext": 1,
		// The check of a data source, which the API takes as a POST
		"CheckSSLCertificateRequestDomainsContext": 1,
	}
	// The methods that are sent both ways.
	both := map[string]bool{"UpdateDomainContext": true}

	client := reflect.TypeOf(&myrasec.API{})
	writing := regexp.MustCompile(`^(Add|Check|Clear|Clone|Create|Delete|Import|Remove|Update)[A-Z]`)

	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("the source of the provider was not found: %v", err)
	}
	// detached are the calls that make a context which does not end with the operation. A
	// function that hands such a context to a helper would untie every write of the helper,
	// although the helper itself sends them with untiedWrite(ctx). The two calls are
	// untiedWrite itself and one read.
	detached := map[string]int{}
	wantDetached := map[string]int{
		"write_order.go: context.WithoutCancel":            1,
		"resource_myrasec_waf_rule.go: context.Background": 1,
	}

	fset := token.NewFileSet()
	untied, sentTied := 0, map[string]int{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := method.X.(*ast.Ident); ok && pkg.Name == "context" && slices.Contains([]string{"Background", "TODO", "WithoutCancel"}, method.Sel.Name) {
				detached[file+": context."+method.Sel.Name]++
				return true
			}
			if !writing.MatchString(method.Sel.Name) {
				return true
			}
			name, at := method.Sel.Name, fset.Position(call.Pos())
			if _, ok := client.MethodByName(name); !ok {
				return true
			}
			if !strings.HasSuffix(name, "Context") {
				t.Errorf("%s: %s is sent without a context, want %sContext(untiedWrite(ctx), ...)", at, name, name)
				return true
			}
			if len(call.Args) == 0 {
				t.Errorf("%s: %s has no arguments", at, name)
				return true
			}

			_, listed := tied[name]
			switch with := types.ExprString(call.Args[0]); {
			case with == "untiedWrite(ctx)" && (!listed || both[name]):
				untied++
			case with == "ctx" && listed:
				sentTied[name]++
			case listed:
				t.Errorf("%s: %s is sent with %s, want ctx: it is on the list of the writes that end with their operation", at, name, with)
			default:
				t.Errorf("%s: %s is sent with %s, want untiedWrite(ctx)", at, name, with)
			}
			return true
		})
	}

	for name, want := range tied {
		if got := sentTied[name]; got != want {
			t.Errorf("%d calls send %s with ctx, want %d: a write is sent with untiedWrite(ctx) unless it is on the list", got, name, want)
		}
	}
	if !maps.Equal(detached, wantDetached) {
		t.Errorf("contexts that do not end with the operation = %v, want %v: a write has to reach the write order with the context of its operation", detached, wantDetached)
	}
	// The scan must not pass because it found nothing.
	if untied < 50 {
		t.Errorf("the scan found %d writes sent with untiedWrite(ctx), want the writes of every resource", untied)
	}
}

// sentAt collects the moments at which requests were sent, counted from its start.
type sentAt struct {
	start time.Time

	mu      sync.Mutex
	moments []time.Duration
}

func (s *sentAt) now() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.moments = append(s.moments, time.Since(s.start))
}

func (s *sentAt) want(t *testing.T, want ...time.Duration) {
	t.Helper()
	synctest.Wait()

	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.moments, want) {
		t.Errorf("requests were sent after %v, want %v", s.moments, want)
	}
}

// TestRequestPace pins the pace of the requests of a client: one per interval, a request
// after a pause at once. A request whose context ends while it waits is not sent.
func TestRequestPace(t *testing.T) {
	// wait asks for the moments of count requests at the same time.
	wait := func(pace *requestPace, sent *sentAt, count int) {
		for range count {
			go func() {
				if err := pace.wait(context.Background()); err == nil {
					sent.now()
				}
			}()
		}
	}

	inBubble(t, "requests are sent an interval apart", func(t *testing.T) {
		pace, sent := newRequestPace(5), &sentAt{start: time.Now()}
		wait(pace, sent, 4)
		time.Sleep(time.Second)
		sent.want(t, 0, 200*time.Millisecond, 400*time.Millisecond, 600*time.Millisecond)
	})

	inBubble(t, "a request after a pause is sent at once", func(t *testing.T) {
		pace, sent := newRequestPace(5), &sentAt{start: time.Now()}
		wait(pace, sent, 1)
		time.Sleep(time.Second)
		wait(pace, sent, 2)
		time.Sleep(time.Second)
		sent.want(t, 0, time.Second, 1200*time.Millisecond)
	})

	for name, ending := range map[string]error{"is cancelled": context.Canceled, "reaches its deadline": context.DeadlineExceeded} {
		inBubble(t, "a wait ends when its context "+name, func(t *testing.T) {
			pace, sent := newRequestPace(1), &sentAt{start: time.Now()}
			wait(pace, sent, 1)
			synctest.Wait()

			ctx, cancel := context.WithCancel(context.Background())
			if ending == context.DeadlineExceeded {
				ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
			}
			defer cancel()
			done := make(chan error, 1)
			ended := make(chan time.Duration, 1)
			go func() {
				done <- pace.wait(ctx)
				ended <- time.Since(sent.start)
			}()
			// The run is cancelled after 300 ms. The deadline ends the wait by itself.
			time.Sleep(300 * time.Millisecond)
			if ending == context.Canceled {
				cancel()
			}
			synctest.Wait()

			select {
			case err := <-done:
				if !errors.Is(err, ending) {
					t.Errorf("the wait ended with %v, want %v", err, ending)
				}
				if waited := <-ended; waited != 300*time.Millisecond {
					t.Errorf("the wait ended after %v, want the 300 ms of its context", waited)
				}
			default:
				t.Fatal("the wait went on after its context had ended")
			}
			sent.want(t, 0)
		})
	}

	inBubble(t, "a request whose context has ended takes no moment", func(t *testing.T) {
		pace, sent := newRequestPace(5), &sentAt{start: time.Now()}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := pace.wait(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("the wait ended with %v, want the error of its context", err)
		}
		wait(pace, sent, 2)
		time.Sleep(time.Second)
		sent.want(t, 0, 200*time.Millisecond)
	})

	// The pace goes on after a request gave up: the requests that were already waiting
	// behind it and the ones that come later keep the interval among each other, with no
	// gap and none of them early.
	inBubble(t, "a request that gives up takes no moment from the requests behind it", func(t *testing.T) {
		pace, sent := newRequestPace(5), &sentAt{start: time.Now()}
		wait(pace, sent, 1)
		synctest.Wait()

		// This request would be sent after 200 ms.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gaveUp := make(chan error, 1)
		go func() { gaveUp <- pace.wait(ctx) }()
		synctest.Wait()
		// Two requests wait behind it.
		wait(pace, sent, 2)

		time.Sleep(100 * time.Millisecond)
		cancel()
		synctest.Wait()
		select {
		case err := <-gaveUp:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("the wait ended with %v, want the error of its context", err)
			}
		default:
			t.Fatal("the wait went on after its context had ended")
		}

		// One more request comes after that.
		time.Sleep(50 * time.Millisecond)
		wait(pace, sent, 1)
		time.Sleep(time.Second)
		sent.want(t, 0, 200*time.Millisecond, 400*time.Millisecond, 600*time.Millisecond)
	})

	// The deadline of the context is the very moment the request may be sent: the wait for
	// the moment and the end of the context are over together. The request is not let
	// through, whichever of the two the wait notices first. Its moment is still free.
	inBubble(t, "a request whose context ends at its moment is not let through", func(t *testing.T) {
		for round := range 100 {
			pace, sent := newRequestPace(5), &sentAt{start: time.Now()}
			wait(pace, sent, 1)
			synctest.Wait()

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			if err := pace.wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("round %d: the wait ended with %v, want the deadline of its context", round, err)
			}
			cancel()

			wait(pace, sent, 1)
			time.Sleep(time.Second)
			sent.want(t, 0, 200*time.Millisecond)
		}
	})

	// The process does not run for a while: no wait ends before it runs again, so the waits
	// of all requests that were due in between end late and together. The requests still
	// have to be sent an interval apart, counted from the moment the first of them was
	// really sent.
	inBubble(t, "requests whose waits ran late are still sent an interval apart", func(t *testing.T) {
		pace, sent := newRequestPace(5), &sentAt{start: time.Now()}
		resume := time.Now().Add(1100 * time.Millisecond)
		pace.sleep = func(ctx context.Context, d time.Duration) error {
			if time.Now().Add(d).Before(resume) {
				d = time.Until(resume)
			}
			return sleepContext(ctx, d)
		}

		wait(pace, sent, 4)
		time.Sleep(3 * time.Second)
		sent.want(t, 0, 1100*time.Millisecond, 1300*time.Millisecond, 1500*time.Millisecond)
	})

	inBubble(t, "no limit sends every request at once", func(t *testing.T) {
		for _, perSecond := range []int{0, -1} {
			if pace := newRequestPace(perSecond); pace != nil {
				t.Errorf("newRequestPace(%d) = %+v, want no pace", perSecond, pace)
			}
		}
		var pace *requestPace
		sent := &sentAt{start: time.Now()}
		wait(pace, sent, 3)
		sent.want(t, 0, 0, 0)
	})

	t.Run("interval", func(t *testing.T) {
		for perSecond, want := range map[int]time.Duration{1: time.Second, 5: 200 * time.Millisecond, 50: 20 * time.Millisecond} {
			if got := newRequestPace(perSecond).interval; got != want {
				t.Errorf("newRequestPace(%d) sends a request every %v, want every %v", perSecond, got, want)
			}
		}
	})
}

// pacedTransport returns a transport with an order of its own that sends at the pace and
// answers every request at once. It reports the moment each request was sent at and hands
// the deadline of each to the function, if there is one.
func pacedTransport(pace *requestPace, deadline func(time.Time)) (*orderedTransport, *sentAt) {
	sent := &sentAt{start: time.Now()}
	return &orderedTransport{
		order:   semaphore.NewWeighted(writeOrderSlots),
		pace:    pace,
		timeout: 30 * time.Second,
		next: roundTripper(func(r *http.Request) (*http.Response, error) {
			sent.now()
			if deadline != nil {
				at, _ := r.Context().Deadline()
				deadline(at)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
		}),
	}, sent
}

// TestRequestsAreSentAtTheRequestRate pins where the transport takes the request rate: after
// the wait for the turn. The API client takes it before that wait, so writes that waited for
// a settings write would all be sent at the moment that write has its answer.
func TestRequestsAreSentAtTheRequestRate(t *testing.T) {
	// exchange sends a request and closes the body of its answer.
	exchange := func(transport *orderedTransport, ctx context.Context, method string) error {
		req, err := http.NewRequestWithContext(ctx, method, "http://api.example.com/request", nil)
		if err != nil {
			return err
		}
		resp, err := transport.RoundTrip(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}

	inBubble(t, "writes that waited for a settings write are sent one after the other", func(t *testing.T) {
		transport, sent := pacedTransport(newRequestPace(5), nil)
		// A settings write is on its way.
		if !transport.order.TryAcquire(writeOrderSlots) {
			t.Fatal("the order is not free")
		}
		for range 4 {
			go func() {
				if err := exchange(transport, context.Background(), http.MethodPost); err != nil {
					t.Error(err)
				}
			}()
		}
		time.Sleep(5 * time.Second)
		sent.want(t)

		transport.order.Release(writeOrderSlots)
		time.Sleep(time.Second)
		sent.want(t, 5*time.Second, 5200*time.Millisecond, 5400*time.Millisecond, 5600*time.Millisecond)
		if !free(transport.order) {
			t.Error("a write kept its slot")
		}
	})

	inBubble(t, "every kind of request takes its moment", func(t *testing.T) {
		transport, sent := pacedTransport(newRequestPace(5), nil)
		for _, send := range []struct {
			ctx    context.Context
			method string
		}{
			{context.Background(), http.MethodGet},
			{asSettingsWrite(context.Background()), http.MethodPost},
			{untiedWrite(context.Background()), http.MethodPut},
			{context.Background(), http.MethodDelete},
			{context.Background(), http.MethodGet},
		} {
			if err := exchange(transport, send.ctx, send.method); err != nil {
				t.Fatal(err)
			}
		}
		sent.want(t, 0, 200*time.Millisecond, 400*time.Millisecond, 600*time.Millisecond, 800*time.Millisecond)
	})

	inBubble(t, "the time limit of a request starts when the request is sent", func(t *testing.T) {
		// A request every minute: the second one waits longer than the time limit of a request.
		// The requests of this case are sent one after the other, by the test itself.
		var remaining []time.Duration
		transport, sent := pacedTransport(requestPaceEvery(time.Minute), func(deadline time.Time) {
			remaining = append(remaining, time.Until(deadline))
		})
		for range 2 {
			if err := exchange(transport, context.Background(), http.MethodPost); err != nil {
				t.Fatalf("the request failed: %v", err)
			}
		}
		sent.want(t, 0, time.Minute)
		if !slices.Equal(remaining, []time.Duration{transport.timeout, transport.timeout}) {
			t.Errorf("the requests had %v left when they were sent, want %v each", remaining, transport.timeout)
		}
	})

	// The operation of an untied write ends at the very moment the write may be sent. An
	// untied write is sent without the end of its operation, so nothing would stop it
	// afterwards: it must not be sent, whichever of the two the wait notices first.
	inBubble(t, "an untied write whose operation ends at its moment is not sent", func(t *testing.T) {
		for round := range 100 {
			transport, sent := pacedTransport(newRequestPace(5), nil)
			if err := exchange(transport, context.Background(), http.MethodPost); err != nil {
				t.Fatal(err)
			}

			operation, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			err := exchange(transport, untiedWrite(operation), http.MethodPost)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) || !requestNotSent(err) {
				t.Fatalf("round %d: the write ended with %v, want it not sent because of the deadline of its operation", round, err)
			}
			if !free(transport.order) {
				t.Fatalf("round %d: the write that was not sent kept its slot", round)
			}

			time.Sleep(time.Second)
			sent.want(t, 0)
		}
	})

	// Without a pace the wait for the turn is the last one. The operation of the write ends
	// at the very moment the settings write in front of it is done.
	inBubble(t, "an untied write whose operation ends at its turn is not sent", func(t *testing.T) {
		for round := range 100 {
			transport, sent := pacedTransport(nil, nil)
			if !transport.order.TryAcquire(writeOrderSlots) {
				t.Fatal("the order is not free")
			}
			operation, cancel := context.WithTimeout(context.Background(), time.Second)
			done := make(chan error, 1)
			go func() { done <- exchange(transport, untiedWrite(operation), http.MethodPost) }()

			time.Sleep(time.Second)
			transport.order.Release(writeOrderSlots)
			synctest.Wait()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) || !requestNotSent(err) {
					t.Fatalf("round %d: the write ended with %v, want it not sent because of the deadline of its operation", round, err)
				}
			default:
				t.Fatalf("round %d: the write went on after its operation had ended", round)
			}
			cancel()
			if !free(transport.order) {
				t.Fatalf("round %d: the write that was not sent kept its slot", round)
			}
			sent.want(t)
		}
	})

	for name, tc := range map[string]struct {
		method string
		untied bool
		ending error
	}{
		"a write whose run is cancelled":            {method: http.MethodPost, ending: context.Canceled},
		"a write whose operation times out":         {method: http.MethodPost, ending: context.DeadlineExceeded},
		"an untied write whose run is cancelled":    {method: http.MethodPost, untied: true, ending: context.Canceled},
		"an untied write whose operation times out": {method: http.MethodPut, untied: true, ending: context.DeadlineExceeded},
		"a read whose run is cancelled":             {method: http.MethodGet, ending: context.Canceled},
	} {
		inBubble(t, name+" while it waits for the request rate is not sent", func(t *testing.T) {
			transport, sent := pacedTransport(requestPaceEvery(time.Minute), nil)
			if err := exchange(transport, context.Background(), http.MethodPost); err != nil {
				t.Fatal(err)
			}

			operation, cancel := context.WithCancel(context.Background())
			if tc.ending == context.DeadlineExceeded {
				operation, cancel = context.WithTimeout(context.Background(), 10*time.Second)
			}
			defer cancel()
			ctx := operation
			if tc.untied {
				ctx = untiedWrite(operation)
			}
			done := make(chan error, 1)
			go func() { done <- exchange(transport, ctx, tc.method) }()

			// A run is cancelled after ten seconds. The timeout of an operation ends by itself.
			time.Sleep(9 * time.Second)
			if tc.ending == context.Canceled {
				time.Sleep(time.Second)
				cancel()
			} else {
				time.Sleep(2 * time.Second)
			}
			synctest.Wait()
			select {
			case err := <-done:
				if !errors.Is(err, tc.ending) || !strings.Contains(err.Error(), "the request was not sent, it waited for the request rate") {
					t.Errorf("the request ended with %v, want it not sent because of %v", err, tc.ending)
				}
			default:
				t.Fatal("the request went on waiting after its operation had ended")
			}
			if !free(transport.order) {
				t.Error("the request that was not sent kept its slot")
			}

			time.Sleep(2 * time.Minute)
			sent.want(t, 0)
		})
	}
}

// TestClientSendsWaitingWritesAtTheRequestRate sends writes with the API client the provider
// configures (Config.Client). Only the network is replaced by a stand-in: the client waits
// for the request rate and its HTTP client holds the writes in the write order of the
// process and takes the request rate again. Writes that do not wait must not be slowed down
// by the second wait. Writes that waited for a settings write must be sent at the request
// rate, not all at the moment the settings write has its answer.
//
// The test holds the write order of the process, so it does not run beside other tests.
func TestClientSendsWaitingWritesAtTheRequestRate(t *testing.T) {
	const perSecond = 5

	for _, tc := range []struct {
		name string
		// held is the time a settings write is on its way
		held time.Duration
	}{
		{name: "writes that do not wait"},
		{name: "writes that waited for a settings write", held: 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The settings write takes the whole order before the clock of the test starts
			// and gives it back inside the bubble, where the writes wait for it.
			holds := tc.held > 0
			if holds && !writeOrder.TryAcquire(writeOrderSlots) {
				t.Fatal("the write order of the process is not free")
			}
			defer func() {
				if holds {
					writeOrder.Release(writeOrderSlots)
				}
			}()

			synctest.Test(t, func(t *testing.T) {
				sent := &sentAt{start: time.Now()}
				api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					sent.now()
					accessResponse(w, []any{})
				})
				client, err := Config{
					APIToken: "token", Language: "en", APIBaseURL: "https://api.example.com/%s",
					APIRateLimit: perSecond, network: lifecycleWithoutNetwork{api},
				}.Client()
				if err != nil {
					t.Fatal(err)
				}

				for n := 1; n <= 6; n++ {
					go func() {
						if _, err := client.DeleteRedirectContext(untiedWrite(context.Background()), &myrasec.Redirect{ID: n}, 1, "www.example.com"); err != nil {
							t.Errorf("write %d failed: %v", n, err)
						}
					}()
				}
				if holds {
					time.Sleep(tc.held)
					sent.want(t)
					writeOrder.Release(writeOrderSlots)
					holds = false
				}
				time.Sleep(2 * time.Second)

				var want []time.Duration
				for n := range 6 {
					want = append(want, tc.held+time.Duration(n)*time.Second/perSecond)
				}
				sent.want(t, want...)
			})
		})
	}
}

// heldWrites is an API in front of the settings stand-in that can hold a write. It reports
// the writes that reach it while it watches: a write the client holds back does not arrive.
type heldWrites struct {
	api http.Handler

	mu sync.Mutex
	// failSettings is the number of settings writes that are answered with HTTP 500 before
	// one is held.
	failSettings int
	// holdSettings and holdOther hold the next write of their kind until they are closed
	holdSettings, holdOther chan struct{}
	// settingsArrived and otherArrived report the writes of their kind that arrive
	settingsArrived, otherArrived chan struct{}
}

func (h *heldWrites) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h.api.ServeHTTP(w, r)
		return
	}
	settings := strings.HasSuffix(r.URL.Path, "/settings")

	h.mu.Lock()
	var hold, arrived chan struct{}
	fail := false
	switch {
	case settings && h.failSettings > 0:
		h.failSettings--
		fail, arrived = true, h.settingsArrived
	case settings:
		hold, h.holdSettings = h.holdSettings, nil
		arrived = h.settingsArrived
	default:
		hold, h.holdOther = h.holdOther, nil
		arrived = h.otherArrived
	}
	h.mu.Unlock()

	if arrived != nil {
		arrived <- struct{}{}
	}
	if fail {
		accessError(w, http.StatusInternalServerError, "An internal error occurred.")
		return
	}
	if hold != nil {
		<-hold
	}

	if settings {
		h.api.ServeHTTP(w, r)
		return
	}
	accessResponse(w, []any{})
}

// watch starts to report the writes that arrive and holds the next settings write or the
// next other write. The returned function lets the held write go.
func (h *heldWrites) watch(holdSettings bool) (letGo func()) {
	h.mu.Lock()
	defer h.mu.Unlock()

	hold := make(chan struct{})
	if holdSettings {
		h.holdSettings = hold
	} else {
		h.holdOther = hold
	}
	h.settingsArrived, h.otherArrived = make(chan struct{}, 16), make(chan struct{}, 16)

	return sync.OnceFunc(func() { close(hold) })
}

// arrivals returns how many writes have arrived on the channel since it was asked last.
func arrivals(arrived <-chan struct{}) int {
	count := 0
	for {
		select {
		case <-arrived:
			count++
		default:
			return count
		}
	}
}

// TestSettingsResourcesSendTheirWriteAlone runs the create, the update and the destroy of
// both settings resources next to another write of the same client, the way an apply of
// Terraform does. The API must never have a settings write and another write at the same
// time: it can answer the settings write with HTTP 500 then. That also holds for the settings
// write the provider repeats after such an answer.
//
// The clients of the test use the write order of the process, like every client of the
// provider. The test and its subtests therefore do not run in parallel: the testing package
// runs such a test while no other test runs. A settings write that another test holds would
// hold the writes of this test back as well and hide a write that is not sent alone.
//
// Every subtest runs with the clock and the scheduling of testing/synctest and talks to the
// stand-in without a network. A write that must not arrive is looked for once every request
// has come as far as it gets, not within a span of real time.
func TestSettingsResourcesSendTheirWriteAlone(t *testing.T) {
	// The other write of the run. It needs no object, the stand-in answers every write.
	deleteRedirect := func(client *myrasec.API) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := client.DeleteRedirectContext(context.Background(), &myrasec.Redirect{ID: 1}, 1, "www.example.com")
			done <- err
		}()
		return done
	}
	operate := func(op settingsWriteOperation, run *featureSettingsRun) <-chan diag.Diagnostics {
		done := make(chan diag.Diagnostics, 1)
		go func() { done <- op.run(context.Background(), run) }()
		return done
	}
	// settle lets every request come as far as it gets: past the wait for the request rate
	// and past the wait before a repeated settings write. Only the write order and the
	// stand-in hold a request longer. It stays far below the time limit of a request.
	settle := func() {
		time.Sleep(3 * time.Second)
		synctest.Wait()
	}
	wantBothDone := func(t *testing.T, operation <-chan diag.Diagnostics, other <-chan error) {
		t.Helper()
		settle()
		select {
		case diags := <-operation:
			if diags.HasError() {
				t.Errorf("the operation failed: %v", diags)
			}
		default:
			t.Error("the operation did not end")
		}
		select {
		case err := <-other:
			if err != nil {
				t.Errorf("the other write failed: %v", err)
			}
		default:
			t.Error("the other write did not end")
		}
	}

	for _, v := range featureSettingsVariants() {
		for _, op := range settingsWriteOperations() {
			// inBubble runs a case with a run that is prepared outside the bubble: the
			// preparation talks to the stand-in through a network.
			inBubble := func(name string, test func(t *testing.T, held *heldWrites, run *featureSettingsRun, client *myrasec.API)) {
				t.Run(v.typeName+"/"+op.name+"/"+name, func(t *testing.T) {
					held := &heldWrites{api: &featureSettingsAPI{t: t, enabled: true, level: map[string]any{}}}
					config := map[string]any{"only_https": true}
					maps.Copy(config, v.base)
					run := &featureSettingsRun{t: t, r: v.resource(), meta: domainTestClient(t, held), config: config}
					op.prepare(run)

					synctest.Test(t, func(t *testing.T) {
						run.t = t
						client := run.meta.(*myrasec.API)
						// The client of the provider, as Config.Client builds it, without the network.
						if err := client.SetHTTPClient(newAPIHTTPClient(lifecycleWithoutNetwork{held}, 0)); err != nil {
							t.Fatal(err)
						}
						test(t, held, run, client)
					})
				})
			}

			inBubble("another write waits for the settings write", func(t *testing.T, held *heldWrites, run *featureSettingsRun, client *myrasec.API) {
				letGo := held.watch(true)
				defer letGo()

				operation := operate(op, run)
				settle()
				if got := arrivals(held.settingsArrived); got != 1 {
					t.Fatalf("%d settings writes reached the API, want the one of the operation", got)
				}
				other := deleteRedirect(client)
				settle()
				if arrivals(held.otherArrived) != 0 {
					t.Fatal("the other write reached the API while the settings write was on its way")
				}

				letGo()
				settle()
				if arrivals(held.otherArrived) != 1 {
					t.Error("the other write did not reach the API after the settings write")
				}
				wantBothDone(t, operation, other)
			})

			inBubble("the settings write waits for another write", func(t *testing.T, held *heldWrites, run *featureSettingsRun, client *myrasec.API) {
				letGo := held.watch(false)
				defer letGo()

				other := deleteRedirect(client)
				settle()
				if arrivals(held.otherArrived) != 1 {
					t.Fatal("the other write did not reach the API")
				}
				operation := operate(op, run)
				settle()
				if arrivals(held.settingsArrived) != 0 {
					t.Fatal("the settings write reached the API while the other write was on its way")
				}

				letGo()
				settle()
				if arrivals(held.settingsArrived) != 1 {
					t.Error("the settings write did not reach the API after the other write")
				}
				wantBothDone(t, operation, other)
			})

			// The API answers the first settings write with HTTP 500. The write the provider
			// sends again is a settings write like the first one.
			inBubble("another write waits for the repeated settings write", func(t *testing.T, held *heldWrites, run *featureSettingsRun, client *myrasec.API) {
				held.failSettings = 1
				letGo := held.watch(true)
				defer letGo()

				operation := operate(op, run)
				settle()
				if got := arrivals(held.settingsArrived); got != 2 {
					t.Fatalf("%d settings writes reached the API, want the refused one and its repeat", got)
				}
				other := deleteRedirect(client)
				settle()
				if arrivals(held.otherArrived) != 0 {
					t.Fatal("the other write reached the API while the repeated settings write was on its way")
				}

				letGo()
				settle()
				if arrivals(held.otherArrived) != 1 {
					t.Error("the other write did not reach the API after the settings write")
				}
				wantBothDone(t, operation, other)
			})
		}
	}
}

// TestSettingsOperationsHaveTimeForTheirTurn pins the default timeouts of the operations that
// send a settings write alone. The wait for the turn counts against the timeout of the
// operation: with the 30 seconds of a single request a write behind other settings writes
// could end before it was sent. The documentation names the 5 minutes.
func TestSettingsOperationsHaveTimeForTheirTurn(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		timeouts := v.resource().Timeouts
		if timeouts == nil {
			t.Fatalf("%s has no timeouts", v.typeName)
		}
		for name, timeout := range map[string]*time.Duration{"create": timeouts.Create, "update": timeouts.Update} {
			if timeout == nil || *timeout != 5*time.Minute {
				t.Errorf("%s: the %s has %v, want 5 minutes", v.typeName, name, timeout)
			}
		}
		// A delete without a timeout of its own gets the 20 minutes of the plugin SDK.
		if timeouts.Delete != nil {
			t.Errorf("%s: the delete has %v, want the default of the plugin SDK", v.typeName, *timeouts.Delete)
		}
	}
}

// TestWritingOperationsHaveTimeForTheirTurn pins that every operation of a resource that
// writes has time for the wait for its turn. A write waits while a settings write is on its
// way and the wait counts against the timeout of its operation. A timeout of 30 seconds, the
// time of a single request, would end a write behind a few settings writes before it was
// sent.
func TestWritingOperationsHaveTimeForTheirTurn(t *testing.T) {
	for name, resource := range Provider().ResourcesMap {
		timeouts := resource.Timeouts
		if timeouts == nil {
			// Without timeouts of its own every operation gets the 20 minutes of the plugin SDK.
			continue
		}
		for operation, timeout := range map[string]*time.Duration{"create": timeouts.Create, "update": timeouts.Update, "delete": timeouts.Delete, "default": timeouts.Default} {
			if timeout != nil && *timeout < writeOperationTimeout {
				t.Errorf("%s: the %s has %v, want at least %v", name, operation, *timeout, writeOperationTimeout)
			}
		}
	}
	if writeOperationTimeout != 5*time.Minute {
		t.Errorf("writeOperationTimeout = %v, want the 5 minutes the documentation names", writeOperationTimeout)
	}
}
