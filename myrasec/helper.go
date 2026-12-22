package myrasec

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// findDomainByDomainName ...
func findDomainByDomainName(meta any, domainName string) (domain *myrasec.Domain, diags diag.Diagnostics) {

	client := meta.(*myrasec.API)
	domain, err := rememberedDomain(client, domainLookupByDomainName, domainName, func() (*myrasec.Domain, error) {
		return client.FetchDomain(domainName)
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching domain for given domain name",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return domain, diags
}

// findDomainIDByDomainName ...
func findDomainIDByDomainName(d *schema.ResourceData, meta any, domainName string) (domainID int, diags diag.Diagnostics) {

	stateDomainID, ok := d.GetOk("domain_id")

	if !ok {
		domain, diags := findDomainByDomainName(meta, domainName)
		if diags.HasError() {
			return 0, diags
		}
		domainID = domain.ID
	} else {
		domainID = stateDomainID.(int)
	}

	return domainID, diags
}

// findDomainID ...
func findDomainID(d *schema.ResourceData, meta any) (domainID int, diags diag.Diagnostics) {
	name, _ := d.Get("subdomain_name").(string)

	return domainIDOf(d, meta, name)
}

// findStoredDomainID is findDomainID for a destroy, see storedString
func findStoredDomainID(d *schema.ResourceData, meta any) (domainID int, diags diag.Diagnostics) {
	return domainIDOf(d, meta, storedString(d, "subdomain_name"))
}

func domainIDOf(d *schema.ResourceData, meta any, name string) (domainID int, diags diag.Diagnostics) {
	stateDomainID, ok := d.GetOk("domain_id")

	if !ok {
		if name == "" {
			diags = append(diags, diag.Diagnostic{
				Severity: diag.Error,
				Summary:  "Error parsing resource information",
				Detail:   formatError(fmt.Errorf("[subdomain_name] is not set")),
			})
			return 0, diags
		}

		subDomainName := name

		if myrasec.IsGeneralDomainName(subDomainName) && strings.HasPrefix(subDomainName, "ALL-") {
			var err error
			domainID, err = myrasec.ExtractDomainIdFromGeneralDomainName(subDomainName)
			if err == nil {
				return domainID, diags
			}
		}

		domain, diags := findDomainBySubdomainName(meta, subDomainName)
		if diags.HasError() || domain == nil {
			return 0, diags
		}
		domainID = domain.ID
	} else {
		domainID = stateDomainID.(int)
	}

	return domainID, diags
}

// storedString returns the value of an attribute as the state holds it. The destroy of an
// object that is replaced also gets the private data of the plan of the new object. For an
// attribute with a state function the plugin SDK takes the configured new value from there,
// so d.Get answers with the value of the object that is created next: a destroy that went by
// it would reach the new subdomain or domain instead of the old one.
func storedString(d *schema.ResourceData, key string) string {
	state := d.GetRawState()
	if !state.IsNull() && state.IsKnown() && state.Type().IsObjectType() && state.Type().HasAttribute(key) {
		if value := state.GetAttr(key); value.IsKnown() && !value.IsNull() && value.Type() == cty.String {
			return value.AsString()
		}
	}

	value, _ := d.Get(key).(string)
	return value
}

// storedStrings is storedString for a set or a list of strings
func storedStrings(d *schema.ResourceData, key string) []string {
	state := d.GetRawState()
	if !state.IsNull() && state.IsKnown() && state.Type().IsObjectType() && state.Type().HasAttribute(key) {
		if value := state.GetAttr(key); value.IsKnown() && !value.IsNull() && (value.Type().IsSetType() || value.Type().IsListType()) {
			values := []string{}
			for it := value.ElementIterator(); it.Next(); {
				_, element := it.Element()
				if element.IsKnown() && !element.IsNull() && element.Type() == cty.String {
					values = append(values, element.AsString())
				}
			}
			return values
		}
	}

	return setToStrings(d.Get(key))
}

// findSubdomainNameAndDomainID returns the subdomain name of the configuration and the ID of
// its domain
func findSubdomainNameAndDomainID(d *schema.ResourceData, meta any) (domainID int, subDomainName string, diags diag.Diagnostics) {
	name, _ := d.Get("subdomain_name").(string)

	return subdomainNameAndDomainID(d, meta, name)
}

// findStoredSubdomainNameAndDomainID is findSubdomainNameAndDomainID for a destroy: the name
// is the one the state holds, see storedString
func findStoredSubdomainNameAndDomainID(d *schema.ResourceData, meta any) (domainID int, subDomainName string, diags diag.Diagnostics) {
	return subdomainNameAndDomainID(d, meta, storedString(d, "subdomain_name"))
}

func subdomainNameAndDomainID(d *schema.ResourceData, meta any, subDomainName string) (domainID int, _ string, diags diag.Diagnostics) {
	if subDomainName == "" {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[subdomain_name] is not set")),
		})
		return 0, "", diags
	}

	stateDomainID, ok := d.GetOk("domain_id")
	if ok {
		domainID = stateDomainID.(int)
		return domainID, subDomainName, diags
	}

	if myrasec.IsGeneralDomainName(subDomainName) && strings.HasPrefix(subDomainName, "ALL-") {
		var err error
		domainID, err = myrasec.ExtractDomainIdFromGeneralDomainName(subDomainName)
		if err == nil {
			return domainID, subDomainName, diags
		}
	}

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() || domain == nil {
		return 0, subDomainName, diags
	}
	domainID = domain.ID

	return domainID, subDomainName, diags
}

// findDomainBySubdomainName ...
func findDomainBySubdomainName(meta any, subDomainName string) (*myrasec.Domain, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	domain, err := rememberedDomain(client, domainLookupBySubdomainName, subDomainName, func() (*myrasec.Domain, error) {
		domain, err := client.FetchDomainForSubdomainName(subDomainName)
		if err != nil {
			return nil, err
		}

		// REMOVEME
		// NOTE: This is a temporary "fix"
		time.Sleep(100 * time.Millisecond)

		return domain, nil
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching domain for given subdomain name",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return domain, diags
}

// findDomainByExactName returns the domain with exactly the passed name, nil when the domain
// list of the credentials holds none. The search of the API ignores the letter case. It also
// finds the parent domains of the searched name and the domains below it, so the name is
// compared here.
func findDomainByExactName(ctx context.Context, client *myrasec.API, domainName string) (*myrasec.Domain, error) {
	wanted := myrasec.RemoveTrailingDot(domainName)
	return findInPages(map[string]string{"search": wanted}, func(row myrasec.Domain) int { return row.ID }, func(params map[string]string) ([]myrasec.Domain, error) {
		return client.ListDomainsContext(ctx, params)
	}, func(row myrasec.Domain) bool {
		return strings.EqualFold(row.Name, wanted)
	})
}

// lookupDiagnostics converts the error of a single object lookup into diagnostics. A missing
// object is a warning, the caller drops the resource from the state so the next apply
// recreates it. Every other error (authorization, network, server) is an error: the state is
// kept and the run fails instead of silently planning a recreation.
func lookupDiagnostics(what string, id int, err error) diag.Diagnostics {
	if isNotFoundError(err) {
		return diag.Diagnostics{{
			Severity: diag.Warning,
			Summary:  fmt.Sprintf("Unable to find %s", what),
			Detail:   fmt.Sprintf("Unable to find %s with ID = [%d]", what, id),
		}}
	}

	return diag.Diagnostics{{
		Severity: diag.Error,
		Summary:  fmt.Sprintf("Error loading %s", what),
		Detail:   formatError(err),
	}}
}

// finishImport runs the read function of an imported resource and turns its result into the
// outcome of the import: an error diagnostic fails the import and a read that cleared the ID
// means the object does not exist.
func finishImport(ctx context.Context, d *schema.ResourceData, meta any, read schema.ReadContextFunc) ([]*schema.ResourceData, error) {
	if diags := read(ctx, d, meta); diags.HasError() {
		return nil, diagnosticsError(diags)
	}

	if d.Id() == "" {
		return nil, errors.New("the imported resource does not exist")
	}

	return []*schema.ResourceData{d}, nil
}

// diagnosticsError joins the error diagnostics into a single error
func diagnosticsError(diags diag.Diagnostics) error {
	var errs []error
	for _, dg := range diags {
		if dg.Severity != diag.Error {
			continue
		}
		if dg.Detail == "" {
			errs = append(errs, errors.New(dg.Summary))
			continue
		}
		errs = append(errs, fmt.Errorf("%s: %s", dg.Summary, dg.Detail))
	}

	return errors.Join(errs...)
}

// listPageSize is the number of rows requested per page from the list endpoints
const listPageSize = 250

// secondWalkPageSize is the number of rows per page when a list of more than one page is
// walked a second time. One walk over several pages can miss a row for two reasons:
//   - The pages are cut by position. When a row of an earlier page is deleted while the walk
//     runs, every later row moves up by one and the row at the start of the next page is
//     skipped. Other writes of the same apply do exactly that.
//   - Some endpoints ignore the requested order, see listPageOrder. Their rows can come back
//     in another order with every request.
//
// The size differs from listPageSize on purpose: the client caches the answers by their URL,
// so a walk with the same pages would read the answers of the first one again. It also cuts
// the list at other positions. The second walk makes a miss unlikely, it cannot rule it out
// for an endpoint without a fixed order.
const secondWalkPageSize = 199

// listPageOrder is the order a page walk asks for. Most list endpoints return their rows in
// no fixed order unless one is requested. Without it a row can come back on another page
// with every request, so a walk over several pages can miss it. The endpoints for the
// subdomains, the maintenances, the certificate requests, the SSL providers with their
// certificates and the tag information of a subdomain ignore the parameter and keep no fixed
// order, see secondWalkPageSize.
const listPageOrder = "id:asc"

// walkPages walks the pages of a list endpoint and hands every row to visit until visit
// returns true. The walk ends with a short page, an empty page, a page that brings no new
// row or a page equal to the one before: an endpoint that ignores the page parameter returns
// the same rows for every page and must not loop forever. Rows are told apart by id, a row
// whose id is 0 counts as new, the comparison of whole pages covers rows without an id.
//
// ordered asks for the rows in the order of their id unless the caller set the sort
// parameter, see listPageOrder. A walk that is not ordered sends the parameters as they are
// and gets the order of the endpoint. The map of the caller stays as it is.
//
// It returns the number of pages it got, an empty one at the end included. A full page that
// only repeats rows does not count: the endpoint returns the whole list for every page.
func walkPages[T any](params map[string]string, pageSize int, ordered bool, id func(T) int, fetch func(map[string]string) ([]T, error), visit func(T) bool) (int, error) {
	if params = maps.Clone(params); params == nil {
		params = map[string]string{}
	}
	params["pageSize"] = strconv.Itoa(pageSize)
	if _, set := params["sort"]; ordered && !set {
		params["sort"] = listPageOrder
	}

	seen := map[int]struct{}{}
	var previous []T
	for page := 1; ; page++ {
		params["page"] = strconv.Itoa(page)

		rows, err := fetch(params)
		if err != nil {
			return page, err
		}
		if page > 1 && reflect.DeepEqual(rows, previous) {
			return page - 1, nil
		}
		previous = rows

		added := 0
		for _, row := range rows {
			if key := id(row); key > 0 {
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
			}
			added++

			if visit(row) {
				return page, nil
			}
		}

		if len(rows) < pageSize {
			return page, nil
		}
		if added == 0 {
			return page - 1, nil
		}
	}
}

// listPages collects every row of a list endpoint and asks for the order of their id, see
// walkPages and collectPages
func listPages[T any](params map[string]string, id func(T) int, fetch func(map[string]string) ([]T, error)) ([]T, error) {
	return collectPages(params, true, id, fetch)
}

// listPagesInEndpointOrder collects every row of a list endpoint in the order the endpoint
// has of its own. It is for the lists whose result is meant to show that order. No sort
// parameter is added.
func listPagesInEndpointOrder[T any](params map[string]string, id func(T) int, fetch func(map[string]string) ([]T, error)) ([]T, error) {
	return collectPages(params, false, id, fetch)
}

// collectPages collects every row of a list endpoint. A list that takes more than one page is
// walked a second time to pick up the rows the first walk missed, see secondWalkPageSize. An
// ordered list is then put in the order of the ids, unless the caller asked for another one:
// its order must not depend on whether a row was missed. Otherwise such rows come last.
func collectPages[T any](params map[string]string, ordered bool, id func(T) int, fetch func(map[string]string) ([]T, error)) ([]T, error) {
	var rows []T
	seen := map[int]struct{}{}

	pages, err := walkPages(params, listPageSize, ordered, id, fetch, func(row T) bool {
		rows = append(rows, row)
		seen[id(row)] = struct{}{}
		return false
	})
	if err != nil || pages < 2 {
		return rows, err
	}

	_, err = walkPages(params, secondWalkPageSize, ordered, id, fetch, func(row T) bool {
		// A row without an id cannot be told apart from the ones of the first walk.
		if _, ok := seen[id(row)]; !ok && id(row) > 0 {
			rows = append(rows, row)
		}
		return false
	})
	if err != nil {
		return rows, err
	}

	if _, set := params["sort"]; ordered && !set {
		slices.SortStableFunc(rows, func(a, b T) int { return cmp.Compare(id(a), id(b)) })
	}

	return rows, nil
}

// findInPages returns the first row of a list endpoint that match accepts, nil when there is none.
//
// A list that takes more than one page is walked a second time before the row counts as
// missing, see secondWalkPageSize.
func findInPages[T any](params map[string]string, id func(T) int, fetch func(map[string]string) ([]T, error), match func(T) bool) (*T, error) {
	var found *T

	visit := func(row T) bool {
		if !match(row) {
			return false
		}
		found = &row
		return true
	}

	pages, err := walkPages(params, listPageSize, true, id, fetch, visit)
	if err != nil || found != nil || pages < 2 {
		return found, err
	}

	_, err = walkPages(params, secondWalkPageSize, true, id, fetch, visit)

	return found, err
}

// compactOffsetDateTime is the layout the API uses for dates: RFC3339 with the time zone
// offset written without the colon (+0100).
const compactOffsetDateTime = "2006-01-02T15:04:05Z0700"

// parseDateTime parses a configured date. Besides RFC3339 it accepts the form the API itself
// returns, where the offset has no colon, so a value copied from the API is a valid
// configuration. An empty value is an unset date and returns nil.
func parseDateTime(value string) (*types.DateTime, error) {
	if value == "" {
		return nil, nil
	}

	for _, layout := range []string{time.RFC3339, compactOffsetDateTime} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return &types.DateTime{Time: parsed}, nil
		}
	}

	return nil, fmt.Errorf("invalid date %q: expected RFC3339 like 2027-01-01T12:00:00+01:00, the offset may also be written without the colon (+0100)", value)
}

// validateDateTime is a ValidateFunc for optional date attributes: it rejects a value that
// parseDateTime does not accept at plan time, an empty value is an unset date.
func validateDateTime(i any, k string) ([]string, []error) {
	value, ok := i.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected type of %q to be string", k)}
	}

	if _, err := parseDateTime(value); err != nil {
		return nil, []error{fmt.Errorf("%q: %w", k, err)}
	}

	return nil, nil
}

// suppressEquivalentDateTime is a DiffSuppressFunc for date attributes: the API reports a date
// in its own time zone offset, so a configured value naming the same instant in another offset
// (with or without the colon) is not a change. Dates are sent and read back in whole seconds,
// so a configured fraction of a second is not a change either.
func suppressEquivalentDateTime(_, oldValue, newValue string, _ *schema.ResourceData) bool {
	oldDate, err := parseDateTime(oldValue)
	if err != nil || oldDate == nil {
		return false
	}

	newDate, err := parseDateTime(newValue)
	if err != nil || newDate == nil {
		return false
	}

	return oldDate.Truncate(time.Second).Equal(newDate.Truncate(time.Second))
}

// parseResourceServiceID splits the passed id (format like string:integer) to separate values
func parseResourceServiceID(id string) (string, int, error) {
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", 0, fmt.Errorf("unexpected format of ID (%s), expected name:ID", id)
	}

	recordID, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", 0, fmt.Errorf("second part of ID is not an integer value (%s)", id)
	}

	return parts[0], recordID, nil
}

// StringInSlice checks if the haystack []string slice contains the passed needle string
func StringInSlice(needle string, haystack []string) bool {
	for _, a := range haystack {
		if a == needle {
			return true
		}
	}
	return false
}

// IntInSlice checks if the haystack []int slice contains the passed needle int
func IntInSlice(needle int, haystack []int) bool {
	for _, a := range haystack {
		if a == needle {
			return true
		}
	}
	return false
}

// formatError returns the error message with a timestamp appended to it
func formatError(err error) string {
	return fmt.Sprintf("%s: %s", time.Now().Format(time.RFC3339Nano), err.Error())
}

func createContentHash(content string) string {
	h := sha256.New()
	h.Write([]byte(content))
	return fmt.Sprintf("%x", h.Sum(nil))
}

// createOutcomeUnknown reports whether a failed create can have been carried out by the API
// all the same: the API answered with a server error, the request got no answer or the
// answer could not be read. Not carried out was a create the API refused (4xx) and one the
// client refused to send to an insecure endpoint. Not carried out either was a create that
// never left the provider, see requestNotSent. A create that was sent and ended with its
// context stays unknown.
//
// It only decides on a hint in the error. It is no ground to take an existing object over.
func createOutcomeUnknown(err error) bool {
	if errors.Is(err, myrasec.ErrInsecureEndpoint) || requestNotSent(err) {
		return false
	}

	var apiErr *myrasec.APIError
	if !errors.As(err, &apiErr) {
		return true
	}

	return apiErr.StatusCode >= http.StatusInternalServerError
}

// isNotFoundError reports whether the passed error says that the requested object does not exist.
// The API answers a missing object with HTTP 404 or HTTP 403 carrying a
// "does-not-exist" violation (including localized entity messages). Violations of other status codes refer
// to referenced objects (e.g. a dangling credentials ID in a 400) and are not a not-found.
func isNotFoundError(err error) bool {
	var apiErr *myrasec.APIError
	if !errors.As(err, &apiErr) {
		return false
	}

	if apiErr.StatusCode == http.StatusNotFound {
		return true
	}

	if apiErr.StatusCode != http.StatusForbidden {
		return false
	}

	for _, v := range apiErr.Violations {
		if v == nil {
			continue
		}
		switch strings.TrimSpace(v.Message) {
		case "does-not-exist", "api.error.does-not-exist", "The entity does not exist.", "Die Entität existiert nicht.":
			return true
		}
	}

	return false
}

// isServerError reports whether the API answered with a server error (HTTP 5xx). Such an
// answer says nothing about the object: it may exist, be gone or have been changed.
func isServerError(err error) bool {
	var apiErr *myrasec.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode >= http.StatusInternalServerError
}

// deletedDespiteServerError is the warning of a destroy whose delete the API answered with a
// server error although it no longer holds the object. The destroy counts as done and says
// on which ground.
func deletedDespiteServerError(kind string, object string, err error) diag.Diagnostic {
	return diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  fmt.Sprintf("Unable to find %s", kind),
		Detail:   fmt.Sprintf("The API answered the delete of the %s with a server error and no longer holds it, so it counts as deleted: %s", object, formatError(err)),
	}
}

// isStaleVersionError reports whether the API refused a write because the record changed
// after the version the request carried. The message depends on the API language.
func isStaleVersionError(err error) bool {
	var apiErr *myrasec.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return false
	}

	for _, v := range apiErr.Violations {
		if v == nil {
			continue
		}
		switch strings.TrimSpace(v.Message) {
		case "api.error.already-modified", "The record has been edited in the meantime.", "Der Datensatz wurde zwischenzeitlich bearbeitet.":
			return true
		}
	}

	return false
}

// formatDateTime formats the passed date as RFC3339 and returns an empty string for a nil date
func formatDateTime(dt *types.DateTime) string {
	if dt == nil {
		return ""
	}
	return dt.Format(time.RFC3339)
}

// expandStringSet converts the passed *schema.Set of strings to a []string slice.
// A value of another type is a schema error and panics like every other d.Get assertion.
func expandStringSet(v any) []string {
	set := v.(*schema.Set)

	result := make([]string, 0, set.Len())
	for _, item := range set.List() {
		result = append(result, item.(string))
	}
	return result
}

// normalizeDomainName lowercases the passed name and removes a trailing dot
func normalizeDomainName(name string) string {
	return strings.ToLower(myrasec.RemoveTrailingDot(name))
}

// hashDomainName is a schema.Set hash function for domain names. It hashes the normalized
// name, so that a non-canonical configuration value ("WWW.Example.com.") and the canonical
// value returned by the API land in the same set element and do not produce a permanent diff.
func hashDomainName(v any) int {
	return schema.HashString(normalizeDomainName(v.(string)))
}

// settingsBoolValue converts a boolean setting to the value the settings API expects.
// The API declares ip_lock as a string parameter and only maps the values "yes" and "no"
// to a boolean. A JSON boolean is coerced to "1" or "" there and stored verbatim: the
// platform treats such a value as "lock disabled" and the settings response returns it as
// a string, which does not fit the boolean attribute and leaves the state without a value.
// Every other boolean setting is sent as JSON boolean.
func settingsBoolValue(name string, value bool) any {
	if name != "ip_lock" {
		return value
	}
	if value {
		return "yes"
	}
	return "no"
}

// parseCompositeIntID parses colon-separated positive identifiers.
func parseCompositeIntID(id string, parts int) ([]int, error) {
	tokens := strings.Split(id, ":")
	if parts < 1 || len(tokens) != parts {
		return nil, fmt.Errorf("invalid ID %q: expected %d colon-separated positive integers", id, parts)
	}
	result := make([]int, parts)
	for i, token := range tokens {
		n, err := strconv.Atoi(token)
		if err != nil || n < 1 || strings.IndexFunc(token, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return nil, fmt.Errorf("invalid ID %q: each part must be a positive integer", id)
		}
		result[i] = n
	}
	return result, nil
}

// configuredString returns the value the configuration sets for a string attribute. The second
// result is false when the configuration leaves the attribute out, when its value is not known
// yet or when there is no configuration at all, as on destroy.
func configuredString(config cty.Value, attribute string) (string, bool) {
	if config.IsNull() || !config.IsKnown() || !config.Type().IsObjectType() || !config.Type().HasAttribute(attribute) {
		return "", false
	}

	value := config.GetAttr(attribute)
	if value.IsNull() || !value.IsKnown() || value.Type() != cty.String {
		return "", false
	}

	return value.AsString(), true
}

// planEmptyStrings plans the removal of a value for optional and computed string attributes.
// The SDK reads an empty string in the configuration of such an attribute as "not set" and
// plans no change, so a value the API holds could never be removed through Terraform. The SDK
// has no way to plan an empty string for a computed attribute either: the change is planned
// as a value that is known after the apply. keptString sends the empty string then.
func planEmptyStrings(attributes ...string) schema.CustomizeDiffFunc {
	return func(ctx context.Context, d *schema.ResourceDiff, meta any) error {
		for _, attribute := range attributes {
			value, set := configuredString(d.GetRawConfig(), attribute)
			if !set || value != "" {
				continue
			}
			if old, _ := d.GetChange(attribute); old.(string) == "" {
				continue
			}
			if err := d.SetNewComputed(attribute); err != nil {
				return err
			}
		}

		return nil
	}
}

// plannedStringKnown reports whether the plan of the running apply holds a value for the
// attribute. It is false for a value that is planned as known after the apply and when there
// is no plan at all, as on destroy.
func plannedStringKnown(d *schema.ResourceData, attribute string) bool {
	plan := d.GetRawPlan()
	if plan.IsNull() || !plan.IsKnown() || !plan.Type().IsObjectType() || !plan.Type().HasAttribute(attribute) {
		return false
	}

	return plan.GetAttr(attribute).IsKnown()
}

// keptString returns the value to send for an optional and computed string attribute. That
// is the planned value: the one the configuration sets, otherwise the one the API reported.
// The plan decides and not the configuration, because Terraform plans an attribute listed in
// ignore_changes with its stored value but still passes the written configuration to the
// apply. The configuration is only read for a removal planned by planEmptyStrings: the plan
// holds no value for it and the SDK reports the stored value while it applies. A value
// Terraform does not know while it plans, a reference to another resource for example,
// needs no such step: Terraform plans again during the apply and that plan holds the
// resolved value.
func keptString(d *schema.ResourceData, attribute string) string {
	if !plannedStringKnown(d, attribute) {
		if value, set := configuredString(d.GetRawConfig(), attribute); set {
			return value
		}
	}

	return d.Get(attribute).(string)
}

// stringMaxCharacters validates the length of a string in characters, which is how the API
// counts. validation.StringLenBetween counts bytes and refuses a text with umlauts too early.
func stringMaxCharacters(limit int) func(any, string) ([]string, []error) {
	return func(i any, k string) ([]string, []error) {
		value, ok := i.(string)
		if !ok {
			return nil, []error{fmt.Errorf("expected type of %s to be string", k)}
		}
		if length := utf8.RuneCountInString(value); length > limit {
			return nil, []error{fmt.Errorf("expected %s to hold %d characters at most, got %d", k, limit, length)}
		}

		return nil, nil
	}
}
