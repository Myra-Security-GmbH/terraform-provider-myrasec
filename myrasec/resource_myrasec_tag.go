package myrasec

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecTag
func resourceMyrasecTag() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecTagCreate,
		ReadContext:   resourceMyrasecTagRead,
		UpdateContext: resourceMyrasecTagUpdate,
		DeleteContext: resourceMyrasecTagDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecTagImport,
		},
		Schema: map[string]*schema.Schema{
			"tag_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the tag",
			},
			"modified": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Date of last modification.",
			},
			"created": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Date of creation.",
			},
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The Name of the tag",
			},
			"type": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				StateFunc: func(i any) string {
					return strings.ToUpper(i.(string))
				},
				ValidateFunc: validation.StringInSlice([]string{"CACHE", "CONFIG", "WAF", "INFORMATION"}, false),
				Description:  "The Type of the tag",
			},
			"sort": {
				Type:        schema.TypeInt,
				Description: "Order in which `WAF` tags are processed",
				Optional:    true,
				Computed:    true,
			},
			"global": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Identifies global tags",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "A comment to describe this tag. Without the attribute the tag keeps the comment it has, an empty string removes it.",
			},
			"assignments": {
				Type:     schema.TypeSet,
				Optional: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the tag assignment",
						},
						"modified": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Date of last modification.",
						},
						"created": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Date of creation.",
						},
						"type": {
							Type:     schema.TypeString,
							Required: true,
							StateFunc: func(i any) string {
								return strings.ToUpper(i.(string))
							},
							ValidateFunc: validation.StringInSlice([]string{"DOMAIN", "SUBDOMAIN"}, true),
							Description:  "The Type of the tag assignment",
						},
						"title": {
							Type:     schema.TypeString,
							Optional: true,
							Computed: true,
							DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
								if new != "" && old == "" {
									return false
								} else {
									return true
								}
							},
							Description: "The Title of the tag assignment",
						},
						"subdomain_name": {
							Type:     schema.TypeString,
							Required: true,
							StateFunc: func(i any) string {
								return myrasec.RemoveTrailingDot(i.(string))
							},
							DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
								return myrasec.RemoveTrailingDot(old) == myrasec.RemoveTrailingDot(new)
							},
							Description: "The subdomain of the tag assignment",
						},
					},
				},
				Set: func(a any) int {
					obj := a.(map[string]any)

					assignmentType := strings.ToUpper(obj["type"].(string))
					name := myrasec.RemoveTrailingDot(obj["subdomain_name"].(string))

					h := sha256.New()
					h.Write([]byte(assignmentType))
					h.Write([]byte(name))

					hash := int(binary.BigEndian.Uint64(h.Sum(nil)))
					return hash
				},
			},
		},
		CustomizeDiff: planEmptyStrings("comment"),
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecTagCreate ...
func resourceMyrasecTagCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	tag, err := buildTag(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building Tag",
			Detail:   formatError(err),
		})
		return diags
	}

	resp, err := client.CreateTagContext(untiedWrite(ctx), tag)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating tag",
			Detail:   formatError(err),
		})
		return diags
	}

	if resp.ID <= 0 {
		return diag.Errorf("API returned a tag without a positive ID")
	}

	d.SetId(fmt.Sprintf("%d", resp.ID))
	diags = resourceMyrasecTagRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		// The request created the tag although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created tag %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecTagRead
func resourceMyrasecTagRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	tagId, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag ID",
			Detail:   formatError(err),
		})
		return diags
	}

	tag, diags := findTag(tagId, meta)
	if diags.HasError() {
		return diags
	}

	if tag == nil {
		d.SetId("")
		return nil
	}

	setTagData(d, tag)

	return diags
}

// resourceMyrasecTagUpdate ...
func resourceMyrasecTagUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	tag, err := buildTag(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building Tag",
			Detail:   formatError(err),
		})
		return diags
	}

	resp, err := client.UpdateTagContext(untiedWrite(ctx), tag)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating tag",
			Detail:   formatError(err),
		})
		return diags
	}

	setTagData(d, resp)

	return resourceMyrasecTagRead(ctx, d, meta)
}

// resourceMyrasecTagDelete ...
func resourceMyrasecTagDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	tagID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag ID",
			Detail:   formatError(err),
		})
		return diags
	}

	// The API takes the tag from the route. The stored values are not needed, so one of them
	// that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteTagContext(untiedWrite(ctx), &myrasec.Tag{ID: tagID})
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting tag",
			Detail:   formatError(err),
		})
		return diags
	}

	return diags
}

// resourceMyrasecTagImport
func resourceMyrasecTagImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	_, tagID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing tag id with id: [%s]", err.Error())
	}

	tag, diags := findTag(tagID, meta)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if tag == nil {
		return nil, fmt.Errorf("unable to find tag with id [%d]", tagID)
	}
	d.SetId(strconv.Itoa(tagID))
	d.Set("tag_id", tag.ID)

	return finishImport(ctx, d, meta, resourceMyrasecTagRead)
}

// findTag
func findTag(tagId int, meta any) (*myrasec.Tag, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	t, err := client.GetTag(tagId)
	if err != nil {
		return nil, lookupDiagnostics("tag", tagId, err)
	}

	if t != nil {
		return t, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find tag",
		Detail:   fmt.Sprintf("Unable to find tag with ID [%d]", tagId),
	})
	return nil, diags
}

// buildTag ...
func buildTag(d *schema.ResourceData) (*myrasec.Tag, error) {
	tag := &myrasec.Tag{
		Name:    d.Get("name").(string),
		Type:    d.Get("type").(string),
		Sort:    d.Get("sort").(int),
		Global:  d.Get("global").(bool),
		Comment: keptString(d, "comment"),
	}

	if d.Get("tag_id").(int) > 0 {
		tag.ID = d.Get("tag_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			tag.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	tag.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	tag.Modified = modified

	tag.Assignments = make([]myrasec.TagAssignment, 0)
	assignments := d.Get("assignments").(*schema.Set)
	for _, assignment := range assignments.List() {
		tagAssignment, err := buildTagAssignments(assignment)
		if err != nil {
			return nil, err
		}
		tag.Assignments = append(tag.Assignments, *tagAssignment)
	}

	return tag, nil
}

// buildTagAssignment
func buildTagAssignments(assignment any) (*myrasec.TagAssignment, error) {
	tagAssignment := &myrasec.TagAssignment{
		// The API only knows the types in upper case.
		Type:          strings.ToUpper(assignment.(map[string]any)["type"].(string)),
		SubDomainName: assignment.(map[string]any)["subdomain_name"].(string),
	}

	if assignment.(map[string]any)["id"].(int) > 0 {
		tagAssignment.ID = assignment.(map[string]any)["id"].(int)
	}

	created, err := types.ParseDate(assignment.(map[string]any)["created"].(string))
	if err != nil {
		return nil, err
	}
	tagAssignment.Created = created

	modified, err := types.ParseDate(assignment.(map[string]any)["modified"].(string))
	if err != nil {
		return nil, err
	}
	tagAssignment.Modified = modified

	tagAssignment.Title = myrasec.RemoveTrailingDot(tagAssignment.SubDomainName)

	return tagAssignment, nil
}

// setTagData
func setTagData(d *schema.ResourceData, tag *myrasec.Tag) {
	d.SetId(strconv.Itoa(tag.ID))
	d.Set("tag_id", tag.ID)
	d.Set("name", tag.Name)
	d.Set("type", tag.Type)
	d.Set("sort", tag.Sort)
	d.Set("global", tag.Global)
	d.Set("comment", tag.Comment)
	d.Set("created", formatDateTime(tag.Created))
	d.Set("modified", formatDateTime(tag.Modified))

	assignments := make([]any, 0)
	for _, a := range tag.Assignments {
		if a.SubDomainName == "" {
			a.SubDomainName = a.Title
		}
		assignment := map[string]any{
			"id":             a.ID,
			"created":        formatDateTime(a.Created),
			"modified":       formatDateTime(a.Modified),
			"type":           a.Type,
			"title":          a.Title,
			"subdomain_name": a.SubDomainName,
		}
		assignments = append(assignments, assignment)
	}
	d.Set("assignments", assignments)
}
