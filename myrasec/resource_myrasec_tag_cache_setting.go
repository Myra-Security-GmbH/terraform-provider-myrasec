package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecTagCacheSetting ...
func resourceMyrasecTagCacheSetting() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecTagCacheSettingCreate,
		ReadContext:   resourceMyrasecTagCacheSettingRead,
		UpdateContext: resourceMyrasecTagCacheSettingUpdate,
		DeleteContext: resourceMyrasecTagCacheSettingDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecTagCacheSettingImport,
		},
		Schema: map[string]*schema.Schema{
			"tag_id": {
				Type:        schema.TypeInt,
				Required:    true,
				ForceNew:    true,
				Description: "The Id of the tag for the cache setting.",
			},
			"setting_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the cache setting.",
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
				Type:         schema.TypeString,
				Required:     true,
				ValidateFunc: validation.StringInSlice([]string{"exact", "prefix", "suffix"}, false),
				Description:  "Type how path should match.",
			},
			"path": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Path which must match to cache response.",
			},
			"ttl": {
				Type:        schema.TypeInt,
				Required:    true,
				Description: "Time to live.",
			},
			"not_found_ttl": {
				Type:        schema.TypeInt,
				Required:    true,
				Description: "How long an object will be cached. Origin responses with the HTTP codes 404 will be cached.",
			},
			"sort": {
				Type:        schema.TypeInt,
				Required:    true,
				Description: "The order in which the cache rules take action as long as the cache sorting is activated.",
			},
			"enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Define wether this cache setting is enabled or not.",
			},
			"enforce": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Enforce cache TTL allows you to set the cache TTL (Cache Control: max-age) in the backend regardless of the response sent from your Origin.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "A comment to describe this cache setting.",
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecTagCacheSettingCreate ...
func resourceMyrasecTagCacheSettingCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)
	var diags diag.Diagnostics

	setting, err := buildCacheSetting(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building cache setting",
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

	resp, err := client.CreateTagCacheSettingContext(untiedWrite(ctx), setting, tagID.(int))
	if err == nil {
		if resp.ID <= 0 {
			return diag.Errorf("API returned a tag cache setting without a positive ID")
		}

		d.SetId(fmt.Sprintf("%d", resp.ID))
		diags = resourceMyrasecTagCacheSettingRead(ctx, d, meta)
		if !diags.HasError() && d.Id() == "" {
			// The request created the cache setting although the read does not find it. With its ID
			// Terraform keeps the resource as tainted and the next apply replaces it. Without
			// the ID it would be in no state and the next apply would create a second one.
			d.SetId(fmt.Sprintf("%d", resp.ID))
			return diag.Errorf("created tag cache setting %d could not be found during read-back", resp.ID)
		}

		return diags
	}

	// A create that was not sent ends here. It looks for no equal object: an operation
	// that has ended takes nothing over and sends nothing more.
	if requestNotSent(err) {
		return diag.Diagnostics{{Severity: diag.Error, Summary: "Error creating tag cache setting", Detail: formatError(err)}}
	}

	setting, errImport := importExistingTagCacheSetting(setting, tagID.(int), meta)
	if errImport != nil {
		log.Printf("[DEBUG] auto-import failed: %s", errImport)
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating tag cache setting",
			Detail:   formatError(fmt.Errorf("%w\nAutomatic import also failed: %v", err, errImport)),
		})
		return diags
	}

	d.SetId(fmt.Sprintf("%d", setting.ID))
	diags = resourceMyrasecTagCacheSettingRead(ctx, d, meta)

	// This run did not create the setting. A create that ends with an error keeps no ID of
	// it: kept as tainted, the next apply would delete an object that is not its own.
	if diags.HasError() {
		d.SetId("")
		return diags
	}
	if d.Id() == "" {
		return diag.Errorf("existing tag cache setting %d could not be found during read-back", setting.ID)
	}

	return diags
}

// resourceMyrasecTagCacheSettingRead ...
func resourceMyrasecTagCacheSettingRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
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

	settingID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag cache setting ID",
			Detail:   formatError(err),
		})
		return diags
	}

	setting, diags := findTagCacheSetting(settingID, tagID.(int), meta)
	if diags.HasError() {
		return diags
	}
	if setting == nil {
		d.SetId("")
		return diags
	}

	setTagCacheSettingData(d, setting, tagID.(int))

	return diags
}

// resourceMyrasecTagCacheSettingUpdate ...
func resourceMyrasecTagCacheSettingUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settingID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag cache setting ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating tag cache setting: %v", settingID)
	setting, err := buildCacheSetting(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building cache setting",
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

	setting, err = client.UpdateTagCacheSettingContext(untiedWrite(ctx), setting, tagID.(int))
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating tag cache setting",
			Detail:   formatError(err),
		})
		return diags
	}

	setTagCacheSettingData(d, setting, tagID.(int))

	return diags
}

// resourceMyrasecTagCacheSettingDelete ...
func resourceMyrasecTagCacheSettingDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)
	var diags diag.Diagnostics

	settingID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag cache setting ID",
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

	// The API takes the cache setting from the route. The other stored values are not needed,
	// so one of them that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteTagCacheSettingContext(untiedWrite(ctx), &myrasec.CacheSetting{ID: settingID}, tagID.(int))
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting tag cache setting",
			Detail:   formatError(err),
		})
		return diags
	}

	return diags
}

// resourceMyrasecTagCacheSettingImport ...
func resourceMyrasecTagCacheSettingImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	tag, settingID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing tag cache setting ID: [%s]", err.Error())
	}

	log.Printf("Importing tag cache setting with ID [%d] and tagID [%v]", settingID, tag)

	tagID, err := strconv.Atoi(tag)
	if err != nil {
		return nil, fmt.Errorf("unable to convert tagID to int")
	}

	d.SetId(strconv.Itoa(settingID))
	d.Set("tag_id", tagID)
	return finishImport(ctx, d, meta, resourceMyrasecTagCacheSettingRead)
}

// findTagCacheSetting
func findTagCacheSetting(settingID int, tagID int, meta any) (*myrasec.CacheSetting, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.CacheSetting) int { return row.ID }, func(params map[string]string) ([]myrasec.CacheSetting, error) {
		return client.ListTagCacheSettings(tagID, params)
	}, func(row myrasec.CacheSetting) bool { return row.ID == settingID })
	if err != nil {
		// A tag that no longer exists answers its list with "does not exist". The cache
		// setting is gone with it and is reported like one the list does not hold.
		if isNotFoundError(err) {
			return nil, lookupDiagnostics("tag cache setting", settingID, err)
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading tag cache settings",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find tag cache setting",
		Detail:   fmt.Sprintf("Unable to find tag cache setting with ID = [%d]", settingID),
	})

	return nil, diags
}

// setTagCacheSettingData
func setTagCacheSettingData(d *schema.ResourceData, setting *myrasec.CacheSetting, tagID int) {
	d.SetId(strconv.Itoa(setting.ID))
	d.Set("setting_id", setting.ID)
	d.Set("tag_id", tagID)
	d.Set("created", formatDateTime(setting.Created))
	d.Set("modified", formatDateTime(setting.Modified))
	d.Set("enabled", setting.Enabled != nil && *setting.Enabled)
	d.Set("enforce", setting.Enforce)
	d.Set("comment", setting.Comment)
	d.Set("not_found_ttl", setting.NotFoundTTL)
	d.Set("path", setting.Path)
	d.Set("sort", setting.Sort)
	d.Set("ttl", setting.TTL)
	d.Set("type", setting.Type)
}

// importExistingTagCacheSetting returns the cache setting of the tag that has the path and the
// type of the passed one. The search of the API matches every path that holds the searched
// one, so the lookup reads all pages.
func importExistingTagCacheSetting(setting *myrasec.CacheSetting, tagID int, meta any) (*myrasec.CacheSetting, error) {
	client := meta.(*myrasec.API)

	params := map[string]string{
		"search": setting.Path,
	}

	found, err := findInPages(params, func(row myrasec.CacheSetting) int { return row.ID }, func(params map[string]string) ([]myrasec.CacheSetting, error) {
		return client.ListTagCacheSettings(tagID, params)
	}, func(row myrasec.CacheSetting) bool {
		return row.Path == setting.Path && row.Type == setting.Type
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("unable to find existing tag cache setting for automatic import")
	}

	return found, nil
}
