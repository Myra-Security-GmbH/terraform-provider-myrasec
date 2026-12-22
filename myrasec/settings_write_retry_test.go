package myrasec

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// withSettingsRetryWait sets the wait between two attempts of a settings write for the test.
// The wait is a package variable. The tests that set it are top level tests that do not run
// in parallel. The testing package starts the parallel top level tests only when all others
// have ended. Their own parallel subtests only read the wait.
func withSettingsRetryWait(t *testing.T, wait time.Duration) {
	t.Helper()
	before := settingsWriteRetryWait
	settingsWriteRetryWait = wait
	t.Cleanup(func() { settingsWriteRetryWait = before })
}

// TestRetrySettingsWrite pins which answers a settings write is repeated for: HTTP 500 only,
// three attempts at most. Every other error and every answer of another status ends the write
// with the first attempt.
func TestRetrySettingsWrite(t *testing.T) {
	withSettingsRetryWait(t, time.Millisecond)

	serverError := &myrasec.APIError{StatusCode: http.StatusInternalServerError}
	refused := &myrasec.APIError{StatusCode: http.StatusBadRequest}
	unavailable := &myrasec.APIError{StatusCode: http.StatusServiceUnavailable}
	gateway := &myrasec.APIError{StatusCode: http.StatusBadGateway}
	lost := errors.New("connection reset by peer")

	for _, tc := range []struct {
		name string
		// answers are the results of the attempts in their order
		answers []error
		// wantCalls is the number of attempts, wantErr the result of the write
		wantCalls int
		wantErr   error
		// wantText is a part of the text of the result, when it has to name more than wantErr
		wantText string
	}{
		{name: "the first attempt succeeds", answers: []error{nil}, wantCalls: 1},
		{name: "the second attempt succeeds", answers: []error{serverError, nil}, wantCalls: 2},
		{name: "the third attempt succeeds", answers: []error{serverError, serverError, nil}, wantCalls: 3},
		{name: "every attempt fails", answers: []error{serverError, serverError, serverError, nil}, wantCalls: 3, wantErr: serverError},
		{name: "a wrapped server error is repeated", answers: []error{errors.Join(errors.New("write"), serverError), nil}, wantCalls: 2},
		{name: "a refusal is not repeated", answers: []error{refused, nil}, wantCalls: 1, wantErr: refused},
		{name: "a refusal after a server error ends the write", answers: []error{serverError, refused, nil}, wantCalls: 2, wantErr: refused},
		{name: "an unavailable API is not repeated", answers: []error{unavailable, nil}, wantCalls: 1, wantErr: unavailable},
		{name: "a gateway error is not repeated", answers: []error{gateway, nil}, wantCalls: 1, wantErr: gateway},
		{name: "a lost connection is not repeated", answers: []error{lost, nil}, wantCalls: 1, wantErr: lost},
		// A repeated attempt without an answer is reported with the answer that caused it.
		{name: "a lost connection after a server error names both", answers: []error{serverError, lost, nil}, wantCalls: 2, wantErr: serverError, wantText: lost.Error()},
		{name: "a lost connection after two server errors names both", answers: []error{serverError, serverError, lost}, wantCalls: 3, wantErr: serverError, wantText: lost.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := retrySettingsWrite(context.Background(), "subdomain www.example.com", func(context.Context) error {
				calls++
				return tc.answers[calls-1]
			})

			if calls != tc.wantCalls {
				t.Errorf("attempts = %d, want %d", calls, tc.wantCalls)
			}
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantText != "" && (err == nil || !strings.Contains(err.Error(), tc.wantText)) {
				t.Errorf("error = %v, want one that names %q", err, tc.wantText)
			}
		})
	}
}

// TestRetrySettingsWriteMarksEveryAttempt pins the context of the attempts of a settings
// write. Every attempt is marked as a settings write, the repeated ones like the first: the
// write order sends only a marked write alone. Every attempt also has what the context of the
// operation holds and ends with it.
func TestRetrySettingsWriteMarksEveryAttempt(t *testing.T) {
	withSettingsRetryWait(t, time.Millisecond)

	type key struct{}
	operation, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "operation"))
	defer cancel()
	serverError := &myrasec.APIError{StatusCode: http.StatusInternalServerError}

	var attempts []context.Context
	err := retrySettingsWrite(operation, "subdomain www.example.com", func(ctx context.Context) error {
		attempts = append(attempts, ctx)
		if len(attempts) < 3 {
			return serverError
		}
		return nil
	})
	if err != nil || len(attempts) != 3 {
		t.Fatalf("attempts = %d, error = %v, want the third attempt to succeed", len(attempts), err)
	}

	for i, ctx := range attempts {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://api.example.com/domain/1/www.example.com/settings", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := writeSlots(req); got != writeOrderSlots {
			t.Errorf("attempt %d takes %d slots of the write order, want all of them", i+1, got)
		}
		if got := ctx.Value(key{}); got != "operation" {
			t.Errorf("attempt %d lost what the context of the operation holds: %v", i+1, got)
		}
		if turnContext(ctx).Done() != operation.Done() {
			t.Errorf("the wait for the turn of attempt %d does not end with the operation", i+1)
		}
		if err := ctx.Err(); err != nil {
			t.Errorf("the context of attempt %d ended before the operation: %v", i+1, err)
		}
	}
	cancel()
	for i, ctx := range attempts {
		if ctx.Err() == nil {
			t.Errorf("the context of attempt %d did not end with the operation", i+1)
		}
	}
}

// TestRetrySettingsWriteEndsWithItsContext pins that a context that ends while the write
// waits for its next attempt ends the write with the answer of the API, without another
// attempt. The wait is an hour: a write that sat it out would never end.
func TestRetrySettingsWriteEndsWithItsContext(t *testing.T) {
	withSettingsRetryWait(t, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverError := &myrasec.APIError{StatusCode: http.StatusInternalServerError}

	calls := 0
	done := make(chan error, 1)
	go func() {
		done <- retrySettingsWrite(ctx, "subdomain www.example.com", func(context.Context) error {
			calls++
			// The context ends after the attempt has returned, during the wait.
			time.AfterFunc(50*time.Millisecond, cancel)
			return serverError
		})
	}()

	select {
	case err := <-done:
		if !errors.Is(err, serverError) {
			t.Errorf("error = %v, want the server error of the attempt", err)
		}
		if calls != 1 {
			t.Errorf("attempts = %d, want 1", calls)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the write did not end with its context")
	}
}

// TestRetrySettingsWriteWaitsLongerEveryTime pins that the wait before the third attempt is
// twice the wait before the second one. Only the lower bound is checked: a wait is never
// shorter than asked for, however busy the machine is.
func TestRetrySettingsWriteWaitsLongerEveryTime(t *testing.T) {
	withSettingsRetryWait(t, 40*time.Millisecond)

	start := time.Now()
	err := retrySettingsWrite(context.Background(), "subdomain www.example.com", func(context.Context) error {
		return &myrasec.APIError{StatusCode: http.StatusInternalServerError}
	})
	if err == nil {
		t.Fatal("the write reported no error")
	}
	if elapsed, want := time.Since(start), 3*settingsWriteRetryWait; elapsed < want {
		t.Errorf("three attempts took %v, want at least %v", elapsed, want)
	}
}

// failingSettingsWrites answers the first writes of settings with an error, like the API can
// do while other objects of the same subdomain or tag are written. Every other request goes
// on to the API stand-in.
type failingSettingsWrites struct {
	api *featureSettingsAPI

	// The handler runs on the goroutine of the test server.
	mu sync.Mutex
	// status is the status of a failing write, failures the number of writes that still fail
	status   int
	failures int
	// writes counts the writes that reached the API, the failing ones included
	writes int
	// hold runs for the first write after the failing ones, when it is set. That write gets
	// no answer: the stand-in waits until the client gives the request up.
	hold func()
	// givenUp reports whether the client gave the held write up, held is closed when the
	// stand-in is done with that write
	givenUp bool
	held    chan struct{}
}

func (f *failingSettingsWrites) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || !strings.HasSuffix(r.URL.Path, "/settings") {
		f.api.ServeHTTP(w, r)
		return
	}

	f.mu.Lock()
	f.writes++
	fail := f.failures > 0
	if fail {
		f.failures--
	}
	status := f.status
	var hold func()
	if !fail {
		hold, f.hold = f.hold, nil
	}
	f.mu.Unlock()

	switch {
	case fail:
		accessError(w, status, "An internal error occurred.")
	case hold != nil:
		defer close(f.held)
		// The server notices a client that gave up only after the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		hold()
		select {
		case <-r.Context().Done():
			f.mu.Lock()
			f.givenUp = true
			f.mu.Unlock()
		case <-time.After(5 * time.Second):
		}
	default:
		f.api.ServeHTTP(w, r)
	}
}

// fail lets the next writes fail with the status and starts to count the writes anew.
func (f *failingSettingsWrites) fail(status, failures int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.status, f.failures, f.writes = status, failures, 0
}

// holdNext lets the first write after the failing ones run hold and get no answer.
func (f *failingSettingsWrites) holdNext(hold func()) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.hold, f.held = hold, make(chan struct{})
}

// sent returns the number of writes that reached the API.
func (f *failingSettingsWrites) sent() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.writes
}

// gaveUp reports whether the client gave the held write up. The client returns before the
// server has noticed that, so this waits until the stand-in is done with the write.
func (f *failingSettingsWrites) gaveUp(t *testing.T) bool {
	t.Helper()

	select {
	case <-f.held:
	case <-time.After(10 * time.Second):
		t.Fatal("no write was held")
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	return f.givenUp
}

// newFailingSettingsRun returns a run of one settings resource against an API stand-in whose
// writes can be made to fail. Every run has its own client and with it its own request
// limiter.
func newFailingSettingsRun(t *testing.T, v featureSettingsVariant) (*featureSettingsAPI, *failingSettingsWrites, *featureSettingsRun) {
	t.Helper()

	api := &featureSettingsAPI{t: t, enabled: true, level: map[string]any{}}
	failing := &failingSettingsWrites{api: api}
	config := map[string]any{"only_https": true}
	maps.Copy(config, v.base)

	return api, failing, &featureSettingsRun{t: t, r: v.resource(), meta: domainTestClient(t, failing), config: config}
}

// settingsWriteOperation is one of the three operations of a settings resource that write.
type settingsWriteOperation struct {
	name string
	// prepare brings the run to the state the operation starts from
	prepare func(run *featureSettingsRun)
	run     func(ctx context.Context, run *featureSettingsRun) diag.Diagnostics
	// want is the level of the API after the operation succeeded
	want map[string]any
}

func settingsWriteOperations() []settingsWriteOperation {
	apply := func(ctx context.Context, run *featureSettingsRun) diag.Diagnostics {
		run.t.Helper()
		diff := run.plan()
		if diff == nil || diff.Empty() {
			run.t.Fatal("the plan holds no change")
		}
		// Terraform stores the state an apply returns, also when the apply failed.
		state, diags := run.r.Apply(ctx, run.state, diff, run.meta)
		run.state = state
		return diags
	}

	return []settingsWriteOperation{
		{
			name:    "create",
			prepare: func(run *featureSettingsRun) {},
			run:     apply,
			want:    map[string]any{"only_https": true},
		},
		{
			name:    "update",
			prepare: func(run *featureSettingsRun) { run.applied(); run.config["only_https"] = false },
			run:     apply,
			want:    map[string]any{"only_https": false},
		},
		{
			name:    "destroy",
			prepare: func(run *featureSettingsRun) { run.applied() },
			run: func(ctx context.Context, run *featureSettingsRun) diag.Diagnostics {
				// Terraform passes a null config when the resource is removed.
				run.state.RawConfig = cty.NullVal(run.r.CoreConfigSchema().ImpliedType())
				state, diags := run.r.Apply(ctx, run.state, &terraform.InstanceDiff{Destroy: true}, run.meta)
				run.state = state
				return diags
			},
			want: map[string]any{},
		},
	}
}

// TestSettingsWriteIsRepeatedAfterAServerError runs the create, the update and the destroy of
// both settings resources against an API that answers the first writes with an error. A
// server error is answered with another attempt, three at most. The operation succeeds when
// one of the attempts does. A refusal is reported after the first attempt.
func TestSettingsWriteIsRepeatedAfterAServerError(t *testing.T) {
	withSettingsRetryWait(t, time.Millisecond)

	cases := []struct {
		name     string
		status   int
		failures int
		// wantWrites is the number of writes that reach the API
		wantWrites int
		wantErr    bool
	}{
		{name: "one server error", status: http.StatusInternalServerError, failures: 1, wantWrites: 2},
		{name: "two server errors", status: http.StatusInternalServerError, failures: 2, wantWrites: 3},
		{name: "three server errors", status: http.StatusInternalServerError, failures: 3, wantWrites: 3, wantErr: true},
		{name: "a refusal", status: http.StatusBadRequest, failures: 1, wantWrites: 1, wantErr: true},
	}

	for _, v := range featureSettingsVariants() {
		for _, op := range settingsWriteOperations() {
			for _, tc := range cases {
				t.Run(v.typeName+"/"+op.name+"/"+tc.name, func(t *testing.T) {
					t.Parallel()

					api, failing, run := newFailingSettingsRun(t, v)
					op.prepare(run)
					before := maps.Clone(api.level)
					failing.fail(tc.status, tc.failures)
					diags := op.run(context.Background(), run)

					if writes := failing.sent(); writes != tc.wantWrites {
						t.Errorf("writes = %d, want %d", writes, tc.wantWrites)
					}

					if tc.wantErr {
						if !diags.HasError() {
							t.Fatal("the operation reported no error")
						}
						if err := diagnosticsError(diags); !strings.Contains(err.Error(), "An internal error occurred.") {
							t.Errorf("error = %v, want the answer of the API", err)
						}
						if !reflect.DeepEqual(api.level, before) {
							t.Errorf("level = %v, want it unchanged: %v", api.level, before)
						}
						// A destroy that failed keeps the settings in the state.
						if op.name == "destroy" && (run.state == nil || run.state.ID == "") {
							t.Errorf("state = %v after the failed destroy, want the settings kept", run.state)
						}
						return
					}

					if diags.HasError() {
						t.Fatalf("the operation failed: %v", diags)
					}
					if !reflect.DeepEqual(api.level, op.want) {
						t.Errorf("level = %v, want %v", api.level, op.want)
					}
					if op.name == "destroy" {
						if run.state != nil && run.state.ID != "" {
							t.Errorf("the state still holds the resource: %v", run.state.ID)
						}
						return
					}
					if diff := run.plan(); diff != nil && !diff.Empty() {
						t.Errorf("the plan after the operation is not empty: %#v", diff.Attributes)
					}
				})
			}
		}
	}
}

// TestSettingsWriteIsGivenUpWithItsContext pins that the write of all three operations runs
// under the context of the operation. The API answers the first write with a server error
// and leaves the repeated one without an answer while the context ends: the client gives the
// request up and the operation reports the server error.
func TestSettingsWriteIsGivenUpWithItsContext(t *testing.T) {
	withSettingsRetryWait(t, time.Millisecond)

	for _, v := range featureSettingsVariants() {
		for _, op := range settingsWriteOperations() {
			t.Run(v.typeName+"/"+op.name, func(t *testing.T) {
				t.Parallel()

				api, failing, run := newFailingSettingsRun(t, v)
				op.prepare(run)
				before := maps.Clone(api.level)

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				failing.fail(http.StatusInternalServerError, 1)
				failing.holdNext(cancel)
				diags := op.run(ctx, run)

				if writes := failing.sent(); writes != 2 {
					t.Errorf("writes = %d, want 2", writes)
				}
				if !failing.gaveUp(t) {
					t.Error("the client did not give the write up when the context ended")
				}
				if !diags.HasError() {
					t.Fatal("the operation reported no error")
				}
				if err := diagnosticsError(diags); !strings.Contains(err.Error(), "An internal error occurred.") {
					t.Errorf("error = %v, want the answer of the API that caused the repeat", err)
				}
				if !reflect.DeepEqual(api.level, before) {
					t.Errorf("level = %v, want it unchanged: %v", api.level, before)
				}
			})
		}
	}
}
