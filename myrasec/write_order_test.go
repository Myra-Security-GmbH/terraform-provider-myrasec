package myrasec

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"golang.org/x/sync/semaphore"
)

// orderWait is how long a test waits for something that has to happen. It is long because a
// busy machine must not fail a test.
const orderWait = 30 * time.Second

// orderQuiet is how long a test watches for something that must not happen. A request that
// is not held back arrives within a fraction of it.
const orderQuiet = 50 * time.Millisecond

// orderProbe sends requests through a write order of its own and reports the requests the
// order let through. Such a request is held until the test lets it go, so the test decides
// which requests are on their way.
type orderProbe struct {
	t         *testing.T
	transport *orderedTransport
	arrived   chan string

	mu       sync.Mutex
	gates    map[string]chan struct{}
	contexts map[string]context.Context
}

func newOrderProbe(t *testing.T, timeout time.Duration) *orderProbe {
	t.Helper()
	p := &orderProbe{t: t, arrived: make(chan string, 16), gates: map[string]chan struct{}{}, contexts: map[string]context.Context{}}
	p.transport = &orderedTransport{
		order:   semaphore.NewWeighted(writeOrderSlots),
		timeout: timeout,
		next: roundTripper(func(r *http.Request) (*http.Response, error) {
			name := strings.TrimPrefix(r.URL.Path, "/")
			p.mu.Lock()
			p.contexts[name] = r.Context()
			p.mu.Unlock()

			p.arrived <- name
			select {
			case <-p.gate(name):
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}),
	}
	// A request that is still held when the test ends must not outlive it.
	t.Cleanup(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for name, gate := range p.gates {
			select {
			case <-gate:
			default:
				close(gate)
			}
			delete(p.gates, name)
		}
	})

	return p
}

// gate returns the channel that holds the request of the name until it is closed.
func (p *orderProbe) gate(name string) chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()

	gate, ok := p.gates[name]
	if !ok {
		gate = make(chan struct{})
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
	go func() {
		resp, err := p.transport.RoundTrip(req)
		if err == nil {
			err = resp.Body.Close()
		}
		done <- err
	}()

	return done
}

// letGo lets the held request of the name get its answer.
func (p *orderProbe) letGo(name string) {
	close(p.gate(name))
}

// wantArrival waits until the order has let the request of the name through. No other
// request may get through before it.
func (p *orderProbe) wantArrival(name string) {
	p.t.Helper()
	select {
	case got := <-p.arrived:
		if got != name {
			p.t.Fatalf("the order let %q through, want %q", got, name)
		}
	case <-time.After(orderWait):
		p.t.Fatalf("the order did not let %q through", name)
	}
}

// wantNoArrival fails when the order lets a request through.
func (p *orderProbe) wantNoArrival() {
	p.t.Helper()
	select {
	case got := <-p.arrived:
		p.t.Fatalf("the order let %q through, want it held back", got)
	case <-time.After(orderQuiet):
	}
}

// wantQueued waits until a settings write waits for its turn. Only a test whose requests on
// their way are no settings writes can ask for that: the order refuses a slot it has free
// only while a request waits.
func (p *orderProbe) wantQueued() {
	p.t.Helper()
	for deadline := time.Now().Add(orderWait); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if !p.transport.order.TryAcquire(1) {
			return
		}
		p.transport.order.Release(1)
	}
	p.t.Fatal("no settings write waits for its turn")
}

// wantDone waits for the result of a request and returns it.
func (p *orderProbe) wantDone(done <-chan error) error {
	p.t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(orderWait):
		p.t.Fatal("the request did not end")
		return nil
	}
}

// wantAllDone fails when one of the requests does not end or ends with an error.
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
		ctx := context.Background()
		if tc.settings {
			ctx = asSettingsWrite(ctx)
		}
		req, err := http.NewRequestWithContext(ctx, tc.method, "http://api.example.com/domain/1/www.example.com/settings", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := writeSlots(req); got != tc.want {
			t.Errorf("%s, settings write %v: slots = %d, want %d", tc.method, tc.settings, got, tc.want)
		}
	}
}

// TestWriteOrder pins the order of the writes: a write of settings is sent alone, every other
// write waits for it and it waits for the writes that are on their way. Other writes run side
// by side and a read is never held back.
func TestWriteOrder(t *testing.T) {
	ctx := context.Background()

	t.Run("a settings write waits for a write that is on its way", func(t *testing.T) {
		t.Parallel()
		p := newOrderProbe(t, time.Hour)

		write := p.send(ctx, "write", http.MethodPost, false)
		p.wantArrival("write")
		settings := p.send(ctx, "settings", http.MethodPost, true)
		p.wantQueued()
		p.wantNoArrival()

		p.letGo("write")
		p.wantArrival("settings")
		p.letGo("settings")
		p.wantAllDone(write, settings)
	})

	t.Run("a write waits for a settings write that is on its way", func(t *testing.T) {
		t.Parallel()
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			p := newOrderProbe(t, time.Hour)

			settings := p.send(ctx, "settings", http.MethodPost, true)
			p.wantArrival("settings")
			write := p.send(ctx, "write", method, false)
			p.wantNoArrival()

			p.letGo("settings")
			p.wantArrival("write")
			p.letGo("write")
			p.wantAllDone(settings, write)
		}
	})

	t.Run("two settings writes are sent one after the other", func(t *testing.T) {
		t.Parallel()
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

	t.Run("other writes are sent side by side", func(t *testing.T) {
		t.Parallel()
		p := newOrderProbe(t, time.Hour)

		first := p.send(ctx, "first", http.MethodPost, false)
		p.wantArrival("first")
		second := p.send(ctx, "second", http.MethodDelete, false)
		p.wantArrival("second")

		p.letGo("first")
		p.letGo("second")
		p.wantAllDone(first, second)
	})

	t.Run("a read is not held back", func(t *testing.T) {
		t.Parallel()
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
	t.Run("a settings write is not passed by a write that arrives after it", func(t *testing.T) {
		t.Parallel()
		p := newOrderProbe(t, time.Hour)

		first := p.send(ctx, "first", http.MethodPost, false)
		p.wantArrival("first")
		settings := p.send(ctx, "settings", http.MethodPost, true)
		p.wantQueued()
		later := p.send(ctx, "later", http.MethodPost, false)
		p.wantNoArrival()

		p.letGo("first")
		p.wantArrival("settings")
		p.wantNoArrival()
		p.letGo("settings")
		p.wantArrival("later")
		p.letGo("later")
		p.wantAllDone(first, settings, later)
	})
}

// TestWriteOrderEndsWithTheContext pins that a write that waits for its turn ends with its
// context. It was not sent and takes no slot with it: the writes after it get through.
func TestWriteOrderEndsWithTheContext(t *testing.T) {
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
}

// TestRequestTimeLimitStartsWhenTheRequestIsSent pins that the wait for the turn does not
// count against the time limit of a request. A settings write that waited longer than the
// limit would otherwise end with a timeout although it was never sent.
func TestRequestTimeLimitStartsWhenTheRequestIsSent(t *testing.T) {
	const limit = time.Hour
	p := newOrderProbe(t, limit)

	write := p.send(context.Background(), "write", http.MethodPost, false)
	p.wantArrival("write")
	settings := p.send(context.Background(), "settings", http.MethodPost, true)
	p.wantQueued()

	// The settings write gets its turn after this moment, so its limit ends an hour after it
	// at the earliest. A limit that started with the wait would end before that.
	turn := time.Now()
	p.letGo("write")
	p.wantArrival("settings")

	deadline, ok := p.context("settings").Deadline()
	if !ok {
		t.Fatal("the request has no time limit")
	}
	if remaining := deadline.Sub(turn); remaining < limit {
		t.Errorf("the time limit ends %v after the request got its turn, want at least %v", remaining, limit)
	}

	p.letGo("settings")
	p.wantAllDone(write, settings)
}

// TestRequestTimeLimit pins the time limit of a request: a request without an answer ends
// with it and gives its slots back. A read has the limit as well.
func TestRequestTimeLimit(t *testing.T) {
	p := newOrderProbe(t, 20*time.Millisecond)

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
		if err := p.wantDone(done); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: error = %v, want the time limit", tc.name, err)
		}
	}

	// The settings write that timed out holds no slot any more.
	p.letGo("next")
	next := p.send(context.Background(), "next", http.MethodPost, true)
	p.wantArrival("next")
	p.wantAllDone(next)
}

// TestRequestTimeLimitCoversTheBody pins that the time limit of a request stays in place
// until the body of its answer is closed. Closing the body releases it.
func TestRequestTimeLimitCoversTheBody(t *testing.T) {
	var sent context.Context
	transport := &orderedTransport{
		order:   semaphore.NewWeighted(writeOrderSlots),
		timeout: time.Hour,
		next: roundTripper(func(r *http.Request) (*http.Response, error) {
			sent = r.Context()
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("answer")), Request: r}, nil
		}),
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://api.example.com/write", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := sent.Deadline(); !ok {
		t.Error("the request has no time limit")
	}
	if err := sent.Err(); err != nil {
		t.Errorf("the context of the request ended before the body was read: %v", err)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "answer" {
		t.Errorf("body = %q, %v, want the answer", body, err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if sent.Err() == nil {
		t.Error("closing the body did not release the time limit")
	}

	// The write gave its slot back with the answer, not with the body.
	if !transport.order.TryAcquire(writeOrderSlots) {
		t.Error("the write still holds a slot")
	}
}

// heldWrites is an API in front of the settings stand-in that can hold a write. It reports
// the writes that reach it while it watches: a write the client holds back does not arrive.
type heldWrites struct {
	api http.Handler

	// The handler runs on the goroutines of the test server.
	mu sync.Mutex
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
	if settings {
		hold, h.holdSettings = h.holdSettings, nil
		arrived = h.settingsArrived
	} else {
		hold, h.holdOther = h.holdOther, nil
		arrived = h.otherArrived
	}
	h.mu.Unlock()

	if arrived != nil {
		arrived <- struct{}{}
	}
	if hold != nil {
		select {
		case <-hold:
		case <-time.After(2 * orderWait):
		}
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

func wantWriteArrival(t *testing.T, arrived <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-arrived:
	case <-time.After(orderWait):
		t.Fatalf("%s did not reach the API", what)
	}
}

func wantNoWriteArrival(t *testing.T, arrived <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-arrived:
		t.Fatalf("%s reached the API, want it held back", what)
	case <-time.After(orderQuiet):
	}
}

// TestSettingsResourcesSendTheirWriteAlone runs the create, the update and the destroy of
// both settings resources next to another write of the same client, the way an apply of
// Terraform does. The API must never have a settings write and another write at the same
// time: it can answer the settings write with HTTP 500 then.
//
// The clients of the test use the write order of the process, like every client of the
// provider. The test and its subtests therefore do not run in parallel: the testing package
// runs such a test while no other test runs. A settings write that another test holds would
// hold the writes of this test back as well and hide a write that is not sent alone.
func TestSettingsResourcesSendTheirWriteAlone(t *testing.T) {
	// The other write of the run. It needs no object, the stand-in answers every write. The
	// function returns once the goroutine of the write runs, so that a check for a write
	// that must not arrive does not pass only because nothing was sent yet.
	deleteRedirect := func(client *myrasec.API) <-chan error {
		started, done := make(chan struct{}), make(chan error, 1)
		go func() {
			close(started)
			_, err := client.DeleteRedirectContext(context.Background(), &myrasec.Redirect{ID: 1}, 1, "www.example.com")
			done <- err
		}()
		<-started
		return done
	}
	// wantSettingsWriteQueued waits until the settings write of the operation waits for its
	// turn behind the other write. The operation reads before it writes, so the write can be
	// some time away. A settings write that reaches the API instead was not held back.
	wantSettingsWriteQueued := func(t *testing.T, held *heldWrites) {
		t.Helper()
		for deadline := time.Now().Add(orderWait); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			select {
			case <-held.settingsArrived:
				t.Fatal("the settings write reached the API, want it held back")
			default:
			}
			if !writeOrder.TryAcquire(1) {
				return
			}
			writeOrder.Release(1)
		}
		t.Fatal("the settings write did not wait for its turn")
	}
	operate := func(op settingsWriteOperation, run *featureSettingsRun) <-chan diag.Diagnostics {
		done := make(chan diag.Diagnostics, 1)
		go func() { done <- op.run(context.Background(), run) }()
		return done
	}
	wantBothDone := func(t *testing.T, operation <-chan diag.Diagnostics, other <-chan error) {
		t.Helper()
		for range 2 {
			select {
			case diags := <-operation:
				operation = nil
				if diags.HasError() {
					t.Errorf("the operation failed: %v", diags)
				}
			case err := <-other:
				other = nil
				if err != nil {
					t.Errorf("the other write failed: %v", err)
				}
			case <-time.After(orderWait):
				t.Fatal("the writes did not end")
			}
		}
	}

	for _, v := range featureSettingsVariants() {
		for _, op := range settingsWriteOperations() {
			newRun := func(t *testing.T) (*heldWrites, *featureSettingsRun) {
				t.Helper()
				held := &heldWrites{api: &featureSettingsAPI{t: t, enabled: true, level: map[string]any{}}}
				config := map[string]any{"only_https": true}
				maps.Copy(config, v.base)
				run := &featureSettingsRun{t: t, r: v.resource(), meta: domainTestClient(t, held), config: config}
				op.prepare(run)
				return held, run
			}

			t.Run(v.typeName+"/"+op.name+"/another write waits for the settings write", func(t *testing.T) {
				held, run := newRun(t)
				letGo := held.watch(true)
				defer letGo()

				operation := operate(op, run)
				wantWriteArrival(t, held.settingsArrived, "the settings write")
				other := deleteRedirect(run.meta.(*myrasec.API))
				wantNoWriteArrival(t, held.otherArrived, "the other write")

				letGo()
				wantWriteArrival(t, held.otherArrived, "the other write")
				wantBothDone(t, operation, other)
			})

			t.Run(v.typeName+"/"+op.name+"/the settings write waits for another write", func(t *testing.T) {
				held, run := newRun(t)
				letGo := held.watch(false)
				defer letGo()

				other := deleteRedirect(run.meta.(*myrasec.API))
				wantWriteArrival(t, held.otherArrived, "the other write")
				operation := operate(op, run)
				wantSettingsWriteQueued(t, held)
				wantNoWriteArrival(t, held.settingsArrived, "the settings write")

				letGo()
				wantWriteArrival(t, held.settingsArrived, "the settings write")
				wantBothDone(t, operation, other)
			})
		}
	}
}

// TestSettingsOperationsHaveTimeForTheirTurn pins the default timeouts of the operations that
// send a settings write alone. The wait for the turn counts against the timeout of the
// operation: with the 30 seconds of a single request a write behind other settings writes
// could end before it was sent.
func TestSettingsOperationsHaveTimeForTheirTurn(t *testing.T) {
	for _, v := range featureSettingsVariants() {
		timeouts := v.resource().Timeouts
		if timeouts == nil {
			t.Fatalf("%s has no timeouts", v.typeName)
		}
		for name, timeout := range map[string]*time.Duration{"create": timeouts.Create, "update": timeouts.Update} {
			if timeout == nil || *timeout < 5*time.Minute {
				t.Errorf("%s: the %s has %v, want at least 5 minutes", v.typeName, name, timeout)
			}
		}
		// A delete without a timeout of its own gets the 20 minutes of the plugin SDK.
		if timeouts.Delete != nil && *timeouts.Delete < 5*time.Minute {
			t.Errorf("%s: the delete has %v, want at least 5 minutes", v.typeName, *timeouts.Delete)
		}
	}
}
