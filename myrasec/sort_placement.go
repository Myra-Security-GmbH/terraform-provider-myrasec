package myrasec

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// The API keeps the sort value unique among the cache settings, the redirects and the WAF
// rules of a subdomain and among the WAF rules of a tag. A write that asks for a value
// another of them has moves that one and every one with a higher value up by one. An object
// whose configuration sets no sort must therefore not ask for a fixed value: it would push
// the one that has it, Terraform would set that one back and push the new one in turn, with
// every apply. Such an object is created behind the ones that exist and keeps the value the
// API holds for it from then on.

// maxSort is the highest sort value the API stores.
const maxSort = 2147483647

// sortConfigured reports whether the configuration sets sort. The configuration as it is
// written decides: the SDK reports 0 for a sort that is not set and for one that is set to
// 0 alike. Without a configuration there is none set.
func sortConfigured(d *schema.ResourceData) bool {
	config := d.GetRawConfig()

	return !config.IsNull() && !config.GetAttr("sort").IsNull()
}

// sortBehind returns the sort value that places a new object behind its siblings: one more
// than the highest value among them. Without a sibling it gets first, the value the schema
// had as the default of sort.
func sortBehind[T any](siblings []T, sort func(T) int, first int) int {
	if len(siblings) == 0 {
		return first
	}

	highest := sort(siblings[0])
	for _, sibling := range siblings[1:] {
		highest = max(highest, sort(sibling))
	}
	// The API refuses a higher value and moves nothing for a write that asks for this one,
	// so the new object shares it with the sibling that has it.
	if highest >= maxSort {
		return maxSort
	}

	return highest + 1
}

// sortPlacementError reports that the siblings of a new object without a configured sort
// could not be read. The create is not sent: with a guessed value it could move the others.
func sortPlacementError(what string, err error) diag.Diagnostics {
	return diag.Diagnostics{{
		Severity: diag.Error,
		Summary:  fmt.Sprintf("Error reading the sort values of the existing %ss", what),
		Detail:   formatError(fmt.Errorf("the configuration sets no sort, so the new %s is placed behind the existing ones, which could not be read: %w", what, err)),
	}}
}
