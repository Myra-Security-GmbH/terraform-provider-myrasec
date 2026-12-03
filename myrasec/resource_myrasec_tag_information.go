package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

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
			Create: schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(30 * time.Second),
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

	// The answer of the create gets its own variable: a failed create returns none and the
	// lookup below needs the information that was built from the configuration.
	created, err := client.CreateTagInformation(information, tagID.(int))
	if err == nil {
		setTagInformationData(d, created, tagID.(int))
		return diags
	}

	// The API has no rule against a second information with the same key, so a create it
	// refuses never stands for an information that already exists. The refusal is reported
	// as it is. Only a create with an unknown outcome is followed by the lookup: the API can
	// have stored the information although a server error or no answer came back.
	if !createOutcomeUnknown(err) {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating tag information",
			Detail:   formatError(err),
		})
		return diags
	}

	info, errImport := importExistingTagInformation(information, tagID.(int), meta)
	if errImport != nil {
		log.Printf("[DEBUG] auto-import failed: %s", errImport)
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating tag information",
			Detail:   formatError(fmt.Errorf("%w\nAutomatic import also failed: %v", err, errImport)),
		})
		return diags
	}

	setTagInformationData(d, info, tagID.(int))
	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Existing tag information taken over",
		Detail:   fmt.Sprintf("The create of the tag information failed: %v\nThe tag already has an information with this key, value and comment (ID %d). This resource manages it from now on.", err, info.ID),
	})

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

	information, err = client.UpdateTagInformation(information, tagID.(int))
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

	_, err = client.DeleteTagInformation(information, tagID.(int))
	if err != nil {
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

	if information.Created != nil {
		d.Set("created", information.Created.Format(time.RFC3339))
	}

	if information.Modified != nil {
		d.Set("modified", information.Modified.Format(time.RFC3339))
	}

	d.Set("key", information.Key)
	d.Set("value", information.Value)
	d.Set("comment", information.Comment)
}

// importExistingTagInformation returns the information of the tag that has the key, the value
// and the comment of the passed one. The search of the API matches every key and value that
// holds the searched key, so the lookup reads all pages.
func importExistingTagInformation(info *myrasec.TagInformation, tagID int, meta any) (*myrasec.TagInformation, error) {
	client := meta.(*myrasec.API)

	params := map[string]string{
		"search": info.Key,
	}

	found, err := findInPages(params, func(row myrasec.TagInformation) int { return row.ID }, func(params map[string]string) ([]myrasec.TagInformation, error) {
		return client.ListTagInformation(tagID, params)
	}, func(row myrasec.TagInformation) bool {
		return row.Key == info.Key && row.Value == info.Value && row.Comment == info.Comment
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("unable to find existing tag information for automatic import")
	}

	return found, nil
}
