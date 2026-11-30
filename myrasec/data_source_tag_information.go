package myrasec

import (
	"context"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// dataSourceMyrasecInformation ...
func dataSourceMyrasecTagInformation() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceMyrasecTagInformationRead,
		Schema: map[string]*schema.Schema{
			"filter": {
				Type:     schema.TypeList,
				Required: true,
				MaxItems: 1,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"tag_id": {
							Type:          schema.TypeInt,
							Optional:      true,
							ConflictsWith: []string{"filter.0.subdomain_name"},
						},
						"subdomain_name": {
							Description:   "Name of a subdomain or ALL-<domain ID> for a whole domain. The information of the tags that are assigned to it is listed.",
							Type:          schema.TypeString,
							Optional:      true,
							ConflictsWith: []string{"filter.0.tag_id"},
							// The name becomes a segment of the request path as it is. The API
							// takes a number at this place for a tag ID. It reads a name that
							// starts with ALL-<number> and a dot as that whole domain, whatever
							// follows. It does so only with ALL in upper case.
							ValidateFunc: validation.All(
								validation.StringIsNotEmpty,
								validation.StringDoesNotMatch(regexp.MustCompile(`[/?#%\\\s\x00-\x1f\x7f]|^\.+$`), "must be the name of a subdomain"),
								validation.StringDoesNotMatch(regexp.MustCompile(`^[0-9]+$`), "must be a name, for the ID of a tag use tag_id"),
								validation.StringDoesNotMatch(regexp.MustCompile(`^ALL-[0-9]+\..`), "must be ALL-<domain ID> without further labels for a whole domain"),
								validation.StringDoesNotMatch(regexp.MustCompile(`^(?:a[lL][lL]|A(?:l[lL]|Ll))-[0-9]+\.?$`), "must be written as ALL-<domain ID> for a whole domain"),
							),
						},
						"key": {
							Type:     schema.TypeString,
							Optional: true,
						},
					},
				},
			},
			"information": {
				Type:     schema.TypeList,
				Computed: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"modified": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"created": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"tag_id": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"key": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"value": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"comment": {
							Type:     schema.TypeString,
							Computed: true,
						},
					},
				},
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(30 * time.Second),
		},
	}
}

// dataSourceMyrasecTagInformationRead ...
func dataSourceMyrasecTagInformationRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	f := prepareTagInformationFilter(d.Get("filter"))
	if f == nil {
		f = &tagInformationFilter{}
	}

	informationData := make([]any, 0)
	if f.subDomainName != "" {
		information, diags := listTagInformationOfSubdomain(ctx, meta, f.subDomainName)
		if diags.HasError() {
			return diags
		}
		// The API does not say which tag an information of this list belongs to
		informationData = append(informationData, tagInformationData(0, matchTagInformation(information, f.key))...)
	} else if f.tagId > 0 {
		information, diags := createInformationData(ctx, f.tagId, meta, f.key)
		if diags.HasError() {
			return diags
		}
		informationData = append(informationData, information...)
	} else {
		// The key selects information. As a search of the tag list it would select tags by
		// their name and skip every other tag.
		tags, err := listTags(ctx, meta, map[string]string{})
		if err != nil {
			return err
		}

		for _, tag := range tags {
			information, diags := createInformationData(ctx, tag.ID, meta, f.key)
			if diags.HasError() {
				return diags
			}
			informationData = append(informationData, information...)
		}
	}

	if err := d.Set("information", informationData); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(strconv.FormatInt(time.Now().Unix(), 10))

	return nil
}

// createInformationData reads the information of one tag that the key selects
func createInformationData(ctx context.Context, tagId int, meta any, key string) ([]any, diag.Diagnostics) {
	information, diags := listTagInformation(ctx, tagId, meta, tagInformationSearch(key))
	if diags.HasError() {
		return make([]any, 0), diags
	}

	return tagInformationData(tagId, matchTagInformation(information, key)), nil
}

// tagInformationSearch returns the query that narrows the list of one tag to the key. The
// search of the API is a pattern match: it takes % and _ for wildcards, ignores accents and
// skips some values. So it only narrows the list here, matchTagInformation decides which
// information is listed. A backslash would escape the next character of the pattern and
// hide information, a key with one is not sent.
func tagInformationSearch(key string) map[string]string {
	params := map[string]string{}
	if key != "" && !strings.Contains(key, `\`) {
		params["search"] = key
	}

	return params
}

// matchTagInformation keeps the information that has the key in its key or in its value,
// without regard to the letter case. Every lookup selects with it, so the same key gives
// the same information whichever way the tags are found.
func matchTagInformation(information []myrasec.TagInformation, key string) []myrasec.TagInformation {
	wanted := strings.ToLower(key)
	matched := make([]myrasec.TagInformation, 0, len(information))
	for _, i := range information {
		if strings.Contains(strings.ToLower(i.Key), wanted) || strings.Contains(strings.ToLower(i.Value), wanted) {
			matched = append(matched, i)
		}
	}

	return matched
}

// tagInformationData converts tag information to the rows of the data source
func tagInformationData(tagId int, information []myrasec.TagInformation) []any {
	informationData := make([]any, 0, len(information))
	for _, i := range information {
		informationData = append(informationData, map[string]any{
			"id":       i.ID,
			"created":  formatDateTime(i.Created),
			"modified": formatDateTime(i.Modified),
			"tag_id":   tagId,
			"key":      i.Key,
			"value":    i.Value,
			"comment":  i.Comment,
		})
	}

	return informationData
}

// listTagInformationOfSubdomain reads the information of the tags that are assigned to the
// passed subdomain, ordered by ID. The search of this list looks at the names of the tags,
// so no key is sent to it.
//
// The API merges the information of the tags for every request and then cuts the page out
// of it, in no fixed order of the tags. Should that order change between two requests of a
// list longer than one page, an information can be missed. The SDK offers no other way to
// read this list.
func listTagInformationOfSubdomain(ctx context.Context, meta any, subDomainName string) ([]myrasec.TagInformation, diag.Diagnostics) {
	client := meta.(*myrasec.API)

	information, err := listPages(nil, func(row myrasec.TagInformation) int { return row.ID }, func(params map[string]string) ([]myrasec.TagInformation, error) {
		return client.ListTagInformationBySubDomainNameContext(ctx, subDomainName, params)
	})
	if err != nil {
		return nil, diag.Diagnostics{{
			Severity: diag.Error,
			Summary:  "Error fetching tag information",
			Detail:   formatError(err),
		}}
	}

	sort.SliceStable(information, func(a, b int) bool {
		return information[a].ID < information[b].ID
	})

	return information, nil
}

// prepareTagInformationFilter fetches the panic that can happen in parseTagInformationFilter
func prepareTagInformationFilter(d any) *tagInformationFilter {
	defer func() {
		if r := recover(); r != nil {
			log.Println("[DEBUG] recovered in prepareTagInformationFilter", r)
		}
	}()

	return parseTagInformationFilter(d)
}

// parseTagInformationFilter converts the filter data to a tagInformationFilter struct
func parseTagInformationFilter(d any) *tagInformationFilter {
	cfg := d.([]any)
	f := &tagInformationFilter{}

	m := cfg[0].(map[string]any)

	tagId, ok := m["tag_id"]
	if ok {
		f.tagId = tagId.(int)
	}

	subDomainName, ok := m["subdomain_name"]
	if ok {
		f.subDomainName = subDomainName.(string)
	}

	key, ok := m["key"]
	if ok {
		f.key = key.(string)
	}

	return f
}

// listTagInformation ...
func listTagInformation(ctx context.Context, tagId int, meta any, params map[string]string) ([]myrasec.TagInformation, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	information, err := listPages(params, func(row myrasec.TagInformation) int { return row.ID }, func(params map[string]string) ([]myrasec.TagInformation, error) {
		return client.ListTagInformationContext(ctx, tagId, params)
	})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag information",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	return information, diags
}

// tagInformationFilter struct ...
type tagInformationFilter struct {
	tagId         int
	subDomainName string
	key           string
}
