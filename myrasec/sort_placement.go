package myrasec

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// The API keeps the sort values of the objects of one sort context apart: the cache
// settings, the redirects and the WAF rules of a subdomain and the WAF rules of a tag. A
// write that asks for a value another object of the context has moves that object and
// every one with a higher value up by one. An object whose configuration sets no sort must
// therefore never ask for a value of its own choice: it would push the object that has it,
// Terraform would set that one back and push the first one in turn, with every apply. Such
// an object is created behind the ones that exist. An update of it sends the value the API
// holds for it at that moment.

// maxSort is the highest sort value the API stores. A write that collides below it moves an
// object with this value up by one like every other, which the API cannot store.
const maxSort = 2147483647

// sortedByID is the order the provider asks a list for when it walks through its pages. The
// API promises no order without it, so a walk could miss an object.
const sortedByID = "id:asc"

// sortConfigured reports whether the configuration sets sort. The configuration as it is
// written decides: the SDK reports 0 for a sort that is not set and for one that is set to
// 0 alike. Without a configuration there is none set.
func sortConfigured(d *schema.ResourceData) bool {
	config := d.GetRawConfig()

	return !config.IsNull() && !config.GetAttr("sort").IsNull()
}

// sortBehind returns the sort value that places a new object behind its siblings: one more
// than the highest value among them. Without a sibling it gets first, the value the schema
// had as the default of sort. It fails when the new object would get the highest value the
// API stores or would have to share it: the next write that collides in the context could
// not be stored then.
func sortBehind[T any](siblings []T, sort func(T) int, first int) (int, error) {
	if len(siblings) == 0 {
		return first, nil
	}

	highest := sort(siblings[0])
	for _, sibling := range siblings[1:] {
		highest = max(highest, sort(sibling))
	}
	if highest >= maxSort-1 {
		return 0, fmt.Errorf("the highest sort value in use is %d and the provider places no object behind a value of %d or more", highest, maxSort-1)
	}

	return highest + 1, nil
}

// sortBehindSiblings reads the siblings of a new object through all pages of their list and
// returns the sort value behind them, see sortBehind. The params select the sort context.
func sortBehindSiblings[T any](params map[string]string, id func(T) int, sort func(T) int, first int, list func(map[string]string) ([]T, error)) (int, error) {
	params["sort"] = sortedByID

	siblings, err := listPages(params, id, list)
	if err != nil {
		return 0, fmt.Errorf("the existing ones could not be read: %w", err)
	}

	return sortBehind(siblings, sort, first)
}

// operationEnded returns the error of the context when err is the error of a step that the
// end of the context stopped: the timeout of the resource or a cancelled run. The client
// also gives up before the deadline when its rate limiter would hold the request beyond it.
// It returns nil for every other error, a single request that timed out included.
func operationEnded(ctx context.Context, err error) error {
	if ended := ctx.Err(); ended != nil {
		return ended
	}
	if errors.Is(err, context.DeadlineExceeded) && strings.Contains(err.Error(), myrasec.ErrorMsgRateLimitReached) {
		return context.DeadlineExceeded
	}

	return nil
}

// timeoutHint returns the sentence that helps a user whose write was stopped by the timeout
// of the resource. It is empty for a cancelled run.
func timeoutHint(ended error) string {
	if !errors.Is(ended, context.DeadlineExceeded) {
		return ""
	}

	return ". A higher timeout in the timeouts block of the resource gives it more time"
}

// sortPlacementError reports that a new object without a configured sort could not be
// placed behind its siblings: they could not be read or their values are too high. The
// create is not sent, with a guessed value it could move the others.
func sortPlacementError(ctx context.Context, what string, err error) diag.Diagnostics {
	hint := ". Set sort in the configuration to create it without this step"
	if ended := operationEnded(ctx, err); ended != nil {
		hint = timeoutHint(ended)
	}

	return diag.Diagnostics{{
		Severity: diag.Error,
		Summary:  fmt.Sprintf("Error placing the new %s behind the existing ones", what),
		Detail:   formatError(fmt.Errorf("the configuration sets no sort, so the new %s gets the value behind the highest one in use: %w%s", what, err, hint)),
	}}
}

// sortReadError reports that the sort value the API holds for an object without a
// configured sort could not be read. The update is not sent: with the value of the state it
// could move the object back to a place the API moved it away from.
func sortReadError(ctx context.Context, what string, id int, err error) diag.Diagnostics {
	return diag.Diagnostics{{
		Severity: diag.Error,
		Summary:  fmt.Sprintf("Error reading the sort value of the %s", what),
		Detail:   formatError(fmt.Errorf("the configuration sets no sort, so the update of the %s %d sends the value the API holds for it, which could not be read: %w%s", what, id, err, timeoutHint(operationEnded(ctx, err)))),
	}}
}

// sortContexts holds a lock for every sort context this provider process wrote to.
var sortContexts = struct {
	mu    sync.Mutex
	locks map[string]chan struct{}
}{locks: map[string]chan struct{}{}}

// subdomainSortContext names the sort context of the objects of one kind of a subdomain.
// The API tells subdomains apart by their name in lower case without the trailing dot.
// Every notation of the general level of a domain names the same context.
func subdomainSortContext(kind string, domainID int, subDomainName string) string {
	name := normalizeDomainName(subDomainName)
	if myrasec.IsGeneralDomainName(subDomainName) {
		name = "ALL"
	}

	return kind + "/domain/" + strconv.Itoa(domainID) + "/" + name
}

// tagSortContext names the sort context of the objects of one kind of a tag.
func tagSortContext(kind string, tagID int) string {
	return kind + "/tag/" + strconv.Itoa(tagID)
}

// lockSortContext waits until no other create or update of the sort context runs in this
// provider process and returns the function that lets the next one in. That function may be
// called more than once.
//
// A create without a configured sort reads the highest value of its siblings and an update
// without one reads the value the API holds for its object. Either has to send its request
// before another write to the context arrives. A second create that read the same highest
// value would ask for the same one. A create or an update with a configured sort could land
// on the value that was just read. That is why every create and every update of the context
// takes the lock, with or without a configured sort.
//
// The lock holds inside one provider process. It does not reach another configuration of
// the provider (an alias), another Terraform run or a write made elsewhere.
//
// The wait ends with the context: the timeout of the resource or a cancelled run.
func lockSortContext(ctx context.Context, name string, what string) (func(), diag.Diagnostics) {
	sortContexts.mu.Lock()
	lock, ok := sortContexts.locks[name]
	if !ok {
		lock = make(chan struct{}, 1)
		sortContexts.locks[name] = lock
	}
	sortContexts.mu.Unlock()

	select {
	case lock <- struct{}{}:
		// A free lock and a context that has ended are both ready: the lock can be taken
		// although the write must not start any more.
		if ctx.Err() == nil {
			var once sync.Once
			return func() { once.Do(func() { <-lock }) }, nil
		}
		<-lock
	case <-ctx.Done():
	}

	return nil, diag.Diagnostics{{
		Severity: diag.Error,
		Summary:  fmt.Sprintf("Error waiting for the other writes to the %ss", what),
		Detail:   formatError(fmt.Errorf("the creates and updates of %ss that are sorted among each other reach the API one after the other and this one was still waiting for its turn: %w%s", what, ctx.Err(), timeoutHint(ctx.Err()))),
	}}
}
