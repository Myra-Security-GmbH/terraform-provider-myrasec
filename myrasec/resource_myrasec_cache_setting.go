package myrasec

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// resourceMyrasecCacheSetting ...
func resourceMyrasecCacheSetting() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecCacheSettingCreate,
		ReadContext:   resourceMyrasecCacheSettingRead,
		UpdateContext: resourceMyrasecCacheSettingUpdate,
		DeleteContext: resourceMyrasecCacheSettingDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecCacheSettingImport,
		},
		Schema: map[string]*schema.Schema{
			"subdomain_name": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				StateFunc: func(i any) string {
					name := i.(string)
					if myrasec.IsGeneralDomainName(name) {
						return name
					}
					return strings.ToLower(name)
				},
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return myrasec.RemoveTrailingDot(old) == myrasec.RemoveTrailingDot(new)
				},
				Description: "The Subdomain for the cache setting.",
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
				Optional:    true,
				Computed:    true,
				Description: "The order in which the cache rules take action as long as the cache sorting is activated. Without it a new cache setting is placed behind the existing ones of the subdomain.",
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
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain ID of the subdomain.",
			},
		},
		// A create and an update wait for the other writes to their sort context, see
		// lockSortContext. The timeout covers that wait and the reads the write needs. A
		// write that is sent is finished.
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(5 * time.Minute),
			Update: schema.DefaultTimeout(5 * time.Minute),
		},
	}
}

func idOfCacheSetting(setting myrasec.CacheSetting) int   { return setting.ID }
func sortOfCacheSetting(setting myrasec.CacheSetting) int { return setting.Sort }

// resourceMyrasecCacheSettingCreate ...
func resourceMyrasecCacheSettingCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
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

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The lock is held from the read of the siblings to the answer to the create, see
	// lockSortContext. The create itself is not tied to the context once it is sent, see
	// untiedWrite: a request the client gives up can still be stored by the API, which would
	// leave an object that is in no state. The time limit of a request bounds it. The timeout
	// of the create covers the wait for the lock and the wait for the turn in the write order.
	unlock, waited := lockSortContext(ctx, subdomainSortContext("cache_setting", domainID, subDomainName), "cache setting")
	if waited != nil {
		return waited
	}
	defer unlock()

	if !sortConfigured(d) {
		sort, err := sortBehindSiblings(map[string]string{}, idOfCacheSetting, sortOfCacheSetting, 0, func(params map[string]string) ([]myrasec.CacheSetting, error) {
			return client.ListCacheSettingsContext(ctx, domainID, subDomainName, params)
		})
		if err != nil {
			return sortPlacementError(ctx, "cache setting", err)
		}
		setting.Sort = sort
	}
	resp, err := client.CreateCacheSettingContext(untiedWrite(ctx), setting, domainID, subDomainName)
	unlock()

	if err == nil {
		if resp.ID <= 0 {
			return diag.Errorf("API returned a cache setting without a positive ID")
		}

		setCacheSettingData(d, resp, subDomainName, domainID)
		return diags
	}

	// A create that was not sent ends here. It looks for no equal object: an operation
	// that has ended takes nothing over and sends nothing more.
	if requestNotSent(err) {
		return diag.Diagnostics{{Severity: diag.Error, Summary: "Error creating cache setting", Detail: formatError(err)}}
	}

	setting, errImport := importExistingCacheSetting(setting, domainID, subDomainName, meta)
	if errImport != nil {
		log.Printf("[DEBUG] auto-import failed: %s", errImport)
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating cache setting",
			Detail:   formatError(fmt.Errorf("%w\nAutomatic import also failed: %v", err, errImport)),
		})
		return diags
	}

	d.SetId(fmt.Sprintf("%d", setting.ID))
	diags = resourceMyrasecCacheSettingRead(ctx, d, meta)

	// This run did not create the setting. A create that ends with an error keeps no ID of
	// it: kept as tainted, the next apply would delete an object that is not its own.
	if diags.HasError() {
		d.SetId("")
		return diags
	}
	if d.Id() == "" {
		return diag.Errorf("existing cache setting %d could not be found during read-back", setting.ID)
	}

	return diags
}

// resourceMyrasecCacheSettingRead ...
func resourceMyrasecCacheSettingRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics
	var setting *myrasec.CacheSetting

	settingID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing cache setting ID",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	setting, diags = findCacheSetting(settingID, meta, subDomainName, domainID)

	if diags.HasError() {
		return diags
	}

	if setting == nil {
		d.SetId("")
		return diags
	}

	setCacheSettingData(d, setting, subDomainName, domainID)

	return diags
}

// resourceMyrasecCacheSettingUpdate ...
func resourceMyrasecCacheSettingUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settingID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing cache setting ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating cache setting: %v", settingID)

	setting, err := buildCacheSetting(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building cache setting",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	unlock, waited := lockSortContext(ctx, subdomainSortContext("cache_setting", domainID, subDomainName), "cache setting")
	if waited != nil {
		return waited
	}
	defer unlock()

	// Without a configured sort the update sends the value the API holds now. The one of the
	// state can be older: the API moves a cache setting when another one asks for its value.
	if !sortConfigured(d) {
		current, err := findInPages(map[string]string{"sort": sortedByID}, idOfCacheSetting, func(params map[string]string) ([]myrasec.CacheSetting, error) {
			return client.ListCacheSettingsContext(ctx, domainID, subDomainName, params)
		}, func(row myrasec.CacheSetting) bool { return row.ID == settingID })
		// A list the API answers with "does not exist" holds no cache setting: the subdomain
		// or its domain is gone and the cache setting with it.
		if isNotFoundError(err) || (err == nil && current == nil) {
			return diag.Errorf("cache setting %d no longer exists, run terraform plan again", settingID)
		}
		if err != nil {
			return sortReadError(ctx, "cache setting", settingID, err)
		}
		setting.Sort = current.Sort
	}

	// Like the create the update is not tied to the context, see there.
	setting, err = client.UpdateCacheSettingContext(untiedWrite(ctx), setting, domainID, subDomainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating cache setting",
			Detail:   formatError(err),
		})
		return diags
	}

	setCacheSettingData(d, setting, subDomainName, domainID)

	return diags
}

// resourceMyrasecCacheSettingDelete ...
func resourceMyrasecCacheSettingDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	settingID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing cache setting ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting cache setting: %v", settingID)

	domainID, subDomainName, diags := findStoredSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	// The API takes the cache setting from the route. The other stored values are not needed,
	// so one of them that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteCacheSettingContext(untiedWrite(ctx), &myrasec.CacheSetting{ID: settingID}, domainID, subDomainName)
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting cache setting",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecCacheSettingImport ...
func resourceMyrasecCacheSettingImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	subDomainName, settingID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing cache setting ID: [%s]", err.Error())
	}

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if domain == nil {
		return nil, fmt.Errorf("unable to find domain for subdomain: [%s]", subDomainName)
	}

	setting, diags := findCacheSetting(settingID, meta, subDomainName, domain.ID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if setting == nil {
		return nil, fmt.Errorf("unable to find cache setting for subdomain [%s] with ID = [%d]", subDomainName, settingID)
	}

	d.SetId(strconv.Itoa(settingID))
	d.Set("setting_id", setting.ID)
	d.Set("subdomain_name", subDomainName)

	return finishImport(ctx, d, meta, resourceMyrasecCacheSettingRead)
}

// buildCacheSetting ...
func buildCacheSetting(d *schema.ResourceData) (*myrasec.CacheSetting, error) {
	setting := &myrasec.CacheSetting{
		Type:        d.Get("type").(string),
		Path:        d.Get("path").(string),
		TTL:         d.Get("ttl").(int),
		NotFoundTTL: d.Get("not_found_ttl").(int),
		Sort:        d.Get("sort").(int),
		Enabled:     myrasec.BoolPtr(d.Get("enabled").(bool)),
		Enforce:     d.Get("enforce").(bool),
		Comment:     d.Get("comment").(string),
	}

	if d.Get("setting_id").(int) > 0 {
		setting.ID = d.Get("setting_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			setting.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	setting.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	setting.Modified = modified

	return setting, nil
}

// findCacheSetting ...
func findCacheSetting(settingID int, meta any, subDomainName string, domainID int) (*myrasec.CacheSetting, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.CacheSetting) int { return row.ID }, func(params map[string]string) ([]myrasec.CacheSetting, error) {
		return client.ListCacheSettings(domainID, subDomainName, params)
	}, func(row myrasec.CacheSetting) bool { return row.ID == settingID })
	if err != nil {
		// A subdomain or a domain that no longer exists answers its list with "does not
		// exist". The cache setting is gone with it and is reported like one the list does
		// not hold.
		if isNotFoundError(err) {
			return nil, lookupDiagnostics("cache setting", settingID, err)
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading cache settings",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find cache setting",
		Detail:   fmt.Sprintf("Unable to find cache setting with ID = [%d]", settingID),
	})
	return nil, diags
}

// setCacheSettingData ...
func setCacheSettingData(d *schema.ResourceData, setting *myrasec.CacheSetting, subDomainName string, domainID int) {
	d.SetId(strconv.Itoa(setting.ID))
	d.Set("setting_id", setting.ID)
	d.Set("created", formatDateTime(setting.Created))
	d.Set("modified", formatDateTime(setting.Modified))
	d.Set("type", setting.Type)
	d.Set("path", setting.Path)
	d.Set("ttl", setting.TTL)
	d.Set("not_found_ttl", setting.NotFoundTTL)
	d.Set("sort", setting.Sort)
	d.Set("enabled", setting.Enabled != nil && *setting.Enabled)
	d.Set("enforce", setting.Enforce)
	d.Set("comment", setting.Comment)
	d.Set("subdomain_name", subDomainName)
	d.Set("domain_id", domainID)
}

// importExistingCacheSetting returns the cache setting of the subdomain that has the path and
// the type of the passed one. The search of the API matches every path that holds the
// searched one, so the lookup reads all pages.
func importExistingCacheSetting(setting *myrasec.CacheSetting, domainId int, subDomainName string, meta any) (*myrasec.CacheSetting, error) {
	client := meta.(*myrasec.API)

	params := map[string]string{
		"search": setting.Path,
	}

	found, err := findInPages(params, func(row myrasec.CacheSetting) int { return row.ID }, func(params map[string]string) ([]myrasec.CacheSetting, error) {
		return client.ListCacheSettings(domainId, subDomainName, params)
	}, func(row myrasec.CacheSetting) bool {
		return row.Path == setting.Path && row.Type == setting.Type
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("unable to find existing cache setting for automatic import")
	}

	return found, nil
}
