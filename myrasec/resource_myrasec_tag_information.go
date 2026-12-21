package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// tagInformationCreateUnknown is added to the error of a create with an unknown outcome, see
// createOutcomeUnknown.
const tagInformationCreateUnknown = "The API did not confirm the create and may have stored the tag information all the same. " +
	"Check the tag before the next apply: the API accepts a second information with the same key, so another apply can create a duplicate. " +
	"An information that was stored can be imported with its ID (terraform import <address> <tag ID>:<information ID>)."

// resourceMyrasecTagInformation ...
func resourceMyrasecTagInformation() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecTagInformationCreate,
		ReadContext:   resourceMyrasecTagInformationRead,
		UpdateContext: resourceMyrasecTagInformationUpdate,
		DeleteContext: resourceMyrasecTagInformationDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecTagInformationImport,
		},
		Schema: map[string]*schema.Schema{
			"tag_id": {
				Type:        schema.TypeInt,
				Required:    true,
				ForceNew:    true,
				Description: "The Id of the tag for the tag information.",
			},
			"information_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the information.",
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
			"key": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The information Key.",
			},
			"value": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The information Value.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "A comment to describe this information.",
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecTagInformationCreate ...
func resourceMyrasecTagInformationCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)
	var diags diag.Diagnostics

	information, err := buildTagInformation(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building tag information",
			Detail:   formatError(err),
		})
		return diags
	}

	tagID, ok := d.GetOk("tag_id")
	if !ok {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[tag_id] is not set")),
		})
		return diags
	}

	// A failed create is reported as it is and never followed by a lookup of an equal
	// information. The API accepts several information with the same key, value and comment
	// on one tag, so an equal one cannot be told apart from the one this create asked for:
	// it can belong to another resource or be set by hand.
	created, err := client.CreateTagInformationContext(untiedWrite(ctx), information, tagID.(int))
	if err != nil {
		detail := formatError(err)
		if createOutcomeUnknown(err) {
			detail = strings.TrimRight(detail, "\n") + "\n" + tagInformationCreateUnknown
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating tag information",
			Detail:   detail,
		})
		return diags
	}

	if created.ID <= 0 {
		return diag.Errorf("API returned a tag information without a positive ID")
	}

	setTagInformationData(d, created, tagID.(int))

	return diags
}

// resourceMyrasecTagInformationRead ...
func resourceMyrasecTagInformationRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	tagID, ok := d.GetOk("tag_id")
	if !ok {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[tag_id] is not set")),
		})
		return diags
	}

	informationID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag information ID",
			Detail:   formatError(err),
		})
		return diags
	}

	info, diags := findTagInformation(informationID, tagID.(int), meta)
	if diags.HasError() {
		return diags
	}
	if info == nil {
		d.SetId("")
		return nil
	}

	setTagInformationData(d, info, tagID.(int))

	return diags
}

// resourceMyrasecTagInformationUpdate ...
func resourceMyrasecTagInformationUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	informationID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag information ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating tag information: %v", informationID)
	information, err := buildTagInformation(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building tag information",
			Detail:   formatError(err),
		})
		return diags
	}

	tagID, ok := d.GetOk("tag_id")
	if !ok {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[tag_id] is not set")),
		})
		return diags
	}

	information, err = client.UpdateTagInformationContext(untiedWrite(ctx), information, tagID.(int))
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating tag information",
			Detail:   formatError(err),
		})
		return diags
	}

	setTagInformationData(d, information, tagID.(int))

	return diags
}

// resourceMyrasecTagInformationDelete ...
func resourceMyrasecTagInformationDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)
	var diags diag.Diagnostics

	informationID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag information ID",
			Detail:   formatError(err),
		})
		return diags
	}

	tagID, ok := d.GetOk("tag_id")
	if !ok {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[tag_id] is not set")),
		})
		return diags
	}

	// The API takes the information from the route. The other stored values are not needed,
	// so one of them that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteTagInformationContext(untiedWrite(ctx), &myrasec.TagInformation{ID: informationID}, tagID.(int))
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting tag information",
			Detail:   formatError(err),
		})
		return diags
	}

	return diags
}

// resourceMyrasecTagInformationImport ...
func resourceMyrasecTagInformationImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	tag, informationID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing tag information ID: [%s]", err.Error())
	}

	log.Printf("Importing tag information with ID [%d] and tagID [%v]", informationID, tag)

	tagID, err := strconv.Atoi(tag)
	if err != nil {
		return nil, fmt.Errorf("unable to convert tagID to int")
	}

	d.SetId(strconv.Itoa(informationID))
	d.Set("tag_id", tagID)
	return finishImport(ctx, d, meta, resourceMyrasecTagInformationRead)
}

// buildTagInformation ...
func buildTagInformation(d *schema.ResourceData) (*myrasec.TagInformation, error) {
	information := &myrasec.TagInformation{
		Key:     d.Get("key").(string),
		Value:   d.Get("value").(string),
		Comment: d.Get("comment").(string),
	}

	if d.Get("information_id").(int) > 0 {
		information.ID = d.Get("information_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			information.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	information.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	information.Modified = modified

	return information, nil
}

// findTagInformation
func findTagInformation(informationID int, tagID int, meta any) (*myrasec.TagInformation, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.TagInformation) int { return row.ID }, func(params map[string]string) ([]myrasec.TagInformation, error) {
		return client.ListTagInformation(tagID, params)
	}, func(row myrasec.TagInformation) bool { return row.ID == informationID })
	if err != nil {
		return nil, lookupDiagnostics("tag information", informationID, err)
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find tag information",
		Detail:   fmt.Sprintf("Unable to find tag information with ID = [%d]", informationID),
	})

	return nil, diags
}

// setTagInformationData
func setTagInformationData(d *schema.ResourceData, information *myrasec.TagInformation, tagID int) {
	d.SetId(strconv.Itoa(information.ID))
	d.Set("information_id", information.ID)
	d.Set("tag_id", tagID)

	d.Set("created", formatDateTime(information.Created))
	d.Set("modified", formatDateTime(information.Modified))

	d.Set("key", information.Key)
	d.Set("value", information.Value)
	d.Set("comment", information.Comment)
}
