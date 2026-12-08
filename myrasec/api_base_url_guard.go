package myrasec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// The API answers a route it does not know like an object that does not exist. With an
// api_base_url whose path the API does not know, every object therefore looks deleted: a
// refresh would drop every resource from the state and a destroy would count every object
// as gone while all of them live on. The guard in this file tells the two apart with one
// request that says nothing about an object: the user of the credentials. That user exists
// as long as the credentials work, so "does not exist" for it can only come from the route.
// The API looks for the route before it looks at the credentials, so a refusal of the
// request comes from a route it knows.

const (
	apiBaseURLUnknownSummary = "The API does not know the configured api_base_url"
	apiBaseURLUnknownDetail  = "The API answers the request for the user of the credentials with \"does not exist\" as well. " +
		"It gives that answer for every path it does not know, so the answer says nothing about the objects of this configuration: " +
		"api_base_url does not lead to the API. " +
		"Nothing was removed from the state and nothing was deleted. Correct api_base_url and run again."
)

// apiBaseURLVerdict is what the answer to the request for the user of the credentials says
// about the base URL of a client.
type apiBaseURLVerdict int

const (
	// apiBaseURLNoStatement stands for every outcome that proves nothing: a server error or
	// no answer at all. It is not remembered and stops no operation.
	apiBaseURLNoStatement apiBaseURLVerdict = iota
	// apiBaseURLKnown: the API answered with the user or refused the request.
	apiBaseURLKnown
	// apiBaseURLUnknown: the API answered that the user does not exist.
	apiBaseURLUnknown
)

// apiBaseURLProbe is the state of the probe of one client.
type apiBaseURLProbe struct {
	mu sync.Mutex
	// verdict is the remembered statement about the base URL, if there is one
	verdict apiBaseURLVerdict
	// running is the probe that is on its way, nil when none is
	running *apiBaseURLRun
}

// apiBaseURLRun is a probe that is on its way. done is closed when it has its verdict.
type apiBaseURLRun struct {
	done    chan struct{}
	verdict apiBaseURLVerdict
	// abandoned is set when the probe brought no statement and the context of the caller
	// that sent it had ended. That says nothing to the callers that waited for it.
	abandoned bool
}

// apiBaseURLGuard holds the probes of the clients of one provider.
type apiBaseURLGuard struct {
	probes sync.Map // *myrasec.API to *apiBaseURLProbe
}

// check asks the API for the user of the credentials unless a statement about the base URL
// of the client is remembered. Callers that arrive while a probe is on its way wait for it
// and share its verdict, so a refresh that drops many resources at once sends one request.
// A caller whose context ends while it waits gets no statement. A probe that ended with the
// context of its own caller is asked again by the callers that waited for it.
func (g *apiBaseURLGuard) check(ctx context.Context, meta any) apiBaseURLVerdict {
	client, _ := meta.(*myrasec.API)
	if client == nil {
		return apiBaseURLNoStatement
	}

	stored, _ := g.probes.LoadOrStore(client, &apiBaseURLProbe{})
	probe := stored.(*apiBaseURLProbe)

	for {
		probe.mu.Lock()
		if probe.verdict != apiBaseURLNoStatement {
			verdict := probe.verdict
			probe.mu.Unlock()
			return verdict
		}
		run := probe.running
		if run == nil {
			run = &apiBaseURLRun{done: make(chan struct{})}
			probe.running = run
			probe.mu.Unlock()
			return probe.ask(ctx, client, run)
		}
		probe.mu.Unlock()

		select {
		case <-run.done:
			if !run.abandoned {
				return run.verdict
			}
		case <-ctx.Done():
			return apiBaseURLNoStatement
		}
	}
}

// ask sends the request for the user of the credentials, remembers a statement about the
// base URL and wakes the callers that wait for the run.
func (p *apiBaseURLProbe) ask(ctx context.Context, client *myrasec.API, run *apiBaseURLRun) apiBaseURLVerdict {
	_, err := client.MeContext(ctx)
	switch {
	case isNotFoundError(err):
		run.verdict = apiBaseURLUnknown
	case err == nil, apiBaseURLRefused(err):
		run.verdict = apiBaseURLKnown
	default:
		run.abandoned = ctx.Err() != nil
	}

	p.mu.Lock()
	p.verdict = run.verdict
	p.running = nil
	p.mu.Unlock()
	close(run.done)

	return run.verdict
}

// apiBaseURLRefused reports whether the API refused the request: HTTP 401 or 403. It is
// asked after isNotFoundError, which takes the 403 of a route the API does not know.
func apiBaseURLRefused(err error) bool {
	var apiErr *myrasec.APIError

	return errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden)
}

// read wraps the read of a resource. A read that drops the resource from the state or fails
// is passed on as it is when the API knows the base URL or says nothing about it. With an
// unknown base URL the resource keeps its ID and the read ends with the error of the guard.
// The diagnostics of a failed read follow that error. The ones of a drop are left out, they
// report a removal that does not take place.
func (g *apiBaseURLGuard) read(read schema.ReadContextFunc) schema.ReadContextFunc {
	return func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		id := d.Id()
		diags := read(ctx, d, meta)
		failed := diags.HasError()
		dropped := id != "" && d.Id() == ""
		if (!failed && !dropped) || g.check(ctx, meta) != apiBaseURLUnknown {
			return diags
		}

		d.SetId(id)
		unknown := diag.Diagnostics{{Severity: diag.Error, Summary: apiBaseURLUnknownSummary, Detail: apiBaseURLUnknownDetail}}
		if failed {
			return append(unknown, diags...)
		}

		return unknown
	}
}

// delete wraps the delete of a resource: with an unknown base URL the delete is not called,
// it would take "does not exist" for an object that is gone already. The question comes
// before every delete until the API has made a statement, so a delete that fails is not
// asked about a second time.
func (g *apiBaseURLGuard) delete(remove schema.DeleteContextFunc) schema.DeleteContextFunc {
	return func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		if g.check(ctx, meta) == apiBaseURLUnknown {
			return diag.Diagnostics{{Severity: diag.Error, Summary: apiBaseURLUnknownSummary, Detail: apiBaseURLUnknownDetail}}
		}

		return remove(ctx, d, meta)
	}
}

// importer wraps the import of a resource. The importers look the object up themselves and
// report one the API does not know as missing. With an unknown base URL that is not the
// reason, so an import that failed asks for the user before its error is passed on. With an
// unknown base URL the error of the guard comes first and the one of the import after it.
func (g *apiBaseURLGuard) importer(state schema.StateContextFunc) schema.StateContextFunc {
	return func(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
		results, err := state(ctx, d, meta)
		if err != nil && g.check(ctx, meta) == apiBaseURLUnknown {
			return nil, fmt.Errorf("%s: %s The import failed with: %w", apiBaseURLUnknownSummary, apiBaseURLUnknownDetail, err)
		}

		return results, err
	}
}

// guardAPIBaseURL puts a guard around the read, the delete and the import of every passed
// resource and returns it. The creates and the updates call the read functions directly and
// stay as they are: an object they just wrote is no drop to protect. Only the functions the
// resources of this provider use are wrapped, the ones that take a context and run under
// the timeout of the resource.
func guardAPIBaseURL(resources map[string]*schema.Resource) *apiBaseURLGuard {
	guard := &apiBaseURLGuard{}

	for _, resource := range resources {
		if resource.ReadContext != nil {
			resource.ReadContext = guard.read(resource.ReadContext)
		}
		if resource.DeleteContext != nil {
			resource.DeleteContext = guard.delete(resource.DeleteContext)
		}
		if resource.Importer != nil && resource.Importer.StateContext != nil {
			resource.Importer.StateContext = guard.importer(resource.Importer.StateContext)
		}
	}

	return guard
}
