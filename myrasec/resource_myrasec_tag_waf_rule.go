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

// resourceMyrasecTagWAFRule ...
func resourceMyrasecTagWAFRule() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecTagWAFRuleCreate,
		ReadContext:   resourceMyrasecTagWAFRuleRead,
		UpdateContext: resourceMyrasecTagWAFRuleUpdate,
		DeleteContext: resourceMyrasecTagWAFRuleDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecTagWAFRuleImport,
		},
		Schema: map[string]*schema.Schema{
			"tag_id": {
				Type:        schema.TypeInt,
				Required:    true,
				ForceNew:    true,
				Description: "The ID of the tag.",
			},
			"rule_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the WAF rule.",
			},
			"uuid": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UUID of the WAF rule, assigned by the API.",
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
			"rule_type": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Type of the rule.",
			},
			"expire_date": {
				Type:             schema.TypeString,
				Optional:         true,
				ValidateFunc:     validateDateTime,
				DiffSuppressFunc: suppressEquivalentDateTime,
				Description:      "Expire date schedules the deactivation of the WAF rule. If none is set, the rule will be active until manual deactivation.",
			},
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The rule name identifies each rule.",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "Your notes on this rule.",
			},
			"log_identifier": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "",
				Description: "A comment to identify the matching rule in the access log.",
			},
			"direction": {
				Type:     schema.TypeString,
				Required: true,
				StateFunc: func(i any) string {
					return strings.ToLower(i.(string))
				},
				ValidateFunc: validation.StringInSlice([]string{"in", "out"}, false),
				Description:  "Phase specifies the condition under which a rule applies. Pre-origin means before your server (request), post-origin is past your server (response).",
			},
			"sort": {
				Type:        schema.TypeInt,
				Optional:    true,
				Computed:    true,
				Description: "The order in which the rules take action. Without it a new rule is placed behind the existing ones of the tag.",
			},
			"sync": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether the rule is synchronized to the edge nodes.",
			},
			"template": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether the rule is a template that is not applied to traffic. Not sent to the API for tag WAF rules.",
			},
			"process_next": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "After a rule has been applied, the rule chain will be executed as determined.",
			},
			"enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Define wether this rule is enabled or not.",
			},
			"conditions": {
				Type:     schema.TypeList,
				Optional: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"condition_id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the WAF rule condition.",
						},
						"available_phases": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"alias": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"category": {
							Type:     schema.TypeString,
							Optional: true,
							Computed: true,
						},
						"matching_type": {
							Type:     schema.TypeString,
							Required: true,
						},
						"name": {
							Type:             schema.TypeString,
							Required:         true,
							DiffSuppressFunc: suppressConditionNameForm,
						},
						"key": {
							Type:             schema.TypeString,
							Optional:         true,
							DiffSuppressFunc: suppressStoredConditionForm,
						},
						"value": {
							Type:             schema.TypeString,
							Required:         true,
							DiffSuppressFunc: suppressStoredConditionForm,
						},
					},
				},
			},
			"actions": {
				Type:     schema.TypeList,
				Required: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"available_phases": {
							Type:     schema.TypeInt,
							Computed: true,
						},
						"name": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"type": {
							Type:     schema.TypeString,
							Required: true,
						},
						"custom_key": {
							Type:     schema.TypeString,
							Optional: true,
						},
						"value": {
							Type:     schema.TypeString,
							Optional: true,
						},
					},
				},
			},
		},
		CustomizeDiff: func(ctx context.Context, rd *schema.ResourceDiff, i any) error {
			err := validateActions(rd)
			if err != nil {
				return err
			}

			err = validateConditions(rd)
			if err != nil {
				return err
			}
			return nil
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

func idOfTagWAFRule(rule myrasec.TagWAFRule) int   { return rule.ID }
func sortOfTagWAFRule(rule myrasec.TagWAFRule) int { return rule.Sort }

// resourceMyrasecTagWAFRuleCreate ...
func resourceMyrasecTagWAFRuleCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	rule, err := buildTagWAFRule(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}

	tagID := d.Get("tag_id").(int)
	tag, err := client.GetTag(tagID)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error fetching tag for given ID",
			Detail:   formatError(err),
		})
		return diags
	}

	// REMOVEME
	// NOTE: This is a temporary "fix"
	time.Sleep(200 * time.Millisecond)

	// The lock is held from the read of the siblings to the answer to the create, see
	// lockSortContext. The create itself is not tied to the context once it is sent, see
	// untiedWrite: a request the client gives up can still be stored by the API, which would
	// leave an object that is in no state. The time limit of a request bounds it. The timeout
	// of the create covers the wait for the lock and the wait for the turn in the write order.
	unlock, waited := lockSortContext(ctx, tagSortContext("tag_waf_rule", tag.ID), "tag WAF rule")
	if waited != nil {
		return waited
	}
	defer unlock()

	if !sortConfigured(d) {
		sort, err := sortBehindSiblings(map[string]string{}, idOfTagWAFRule, sortOfTagWAFRule, 1, func(params map[string]string) ([]myrasec.TagWAFRule, error) {
			return client.ListTagWAFRulesContext(ctx, tag.ID, params)
		})
		if err != nil {
			return sortPlacementError(ctx, "tag WAF rule", err)
		}
		rule.Sort = sort
	}
	resp, err := client.CreateTagWAFRuleContext(untiedWrite(ctx), rule, tag.ID)
	unlock()

	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}

	if resp.ID <= 0 {
		return diag.Errorf("API returned a WAF rule without a positive ID")
	}

	d.SetId(fmt.Sprintf("%d", resp.ID))
	diags = resourceMyrasecTagWAFRuleRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		// The request created the rule although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created tag WAF rule %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecTagWAFRuleRead ...
func resourceMyrasecTagWAFRuleRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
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

	ruleID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing tag WAF rule ID",
			Detail:   formatError(err),
		})
		return diags
	}

	rule, diags := findTagWAFRule(ruleID, tagID.(int), meta)
	if diags.HasError() {
		return diags
	}
	if rule == nil {
		d.SetId("")
		return diags
	}

	setTagWAFRuleData(d, rule)

	return diags
}

// resourceMyrasecTagWAFRuleUpdate ...
func resourceMyrasecTagWAFRuleUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	ruleID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing WAF rule ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating WAF rule: %v", ruleID)

	rule, err := buildTagWAFRule(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}

	// REMOVEME
	// NOTE: This is a temporary "fix"
	time.Sleep(200 * time.Millisecond)

	unlock, waited := lockSortContext(ctx, tagSortContext("tag_waf_rule", rule.TagId), "tag WAF rule")
	if waited != nil {
		return waited
	}
	defer unlock()

	// Without a configured sort the update sends the value the API holds now. The one of the
	// state can be older: the API moves a rule when another one asks for its value.
	if !sortConfigured(d) {
		current, err := client.GetTagWAFRuleContext(ctx, rule.TagId, ruleID)
		if isNotFoundError(err) {
			return diag.Errorf("tag WAF rule %d no longer exists, run terraform plan again", ruleID)
		}
		if err != nil {
			return sortReadError(ctx, "tag WAF rule", ruleID, err)
		}
		rule.Sort = current.Sort
	}

	// Like the create the update is not tied to the context, see there.
	rule, err = client.UpdateTagWAFRuleContext(untiedWrite(ctx), rule)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}

	setTagWAFRuleData(d, rule)

	return diags
}

// resourceMyrasecTagWAFRuleDelete ...
func resourceMyrasecTagWAFRuleDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	ruleID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing WAF rule ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting WAF rule: %v", ruleID)

	// The route of the delete names the tag. For a state without it the API would be asked
	// for the rule under tag 0 and answer that it does not exist, which counts as deleted
	// below: the state would drop a rule the API still holds.
	tagID, ok := d.GetOk("tag_id")
	if !ok {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing resource information",
			Detail:   formatError(fmt.Errorf("[tag_id] is not set")),
		})
		return diags
	}

	// The API takes the rule from the route. The other stored values are not needed, so one
	// of them that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteTagWAFRuleContext(untiedWrite(ctx), &myrasec.TagWAFRule{ID: ruleID, TagId: tagID.(int)})
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecTagWAFRuleImport ...
func resourceMyrasecTagWAFRuleImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	tag, ruleID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing tag WAF rule ID: [%s]", err.Error())
	}

	tagID, err := strconv.Atoi(tag)
	if err != nil {
		return nil, fmt.Errorf("unable to convert tagID to int")
	}

	d.SetId(strconv.Itoa(ruleID))
	d.Set("tag_id", tagID)
	return finishImport(ctx, d, meta, resourceMyrasecTagWAFRuleRead)
}

// buildTagWAFRule ...
func buildTagWAFRule(d *schema.ResourceData) (*myrasec.TagWAFRule, error) {
	rule := &myrasec.TagWAFRule{
		TagId:         d.Get("tag_id").(int),
		Name:          d.Get("name").(string),
		Description:   d.Get("description").(string),
		LogIdentifier: d.Get("log_identifier").(string),
		Direction:     d.Get("direction").(string),
		Sort:          d.Get("sort").(int),
		Sync:          d.Get("sync").(bool),
		ProcessNext:   d.Get("process_next").(bool),
		Enabled:       d.Get("enabled").(bool),
	}

	if d.Get("rule_id").(int) > 0 {
		rule.ID = d.Get("rule_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			rule.ID = id
		}
	}

	date := d.Get("expire_date").(string)
	expireDate, err := parseDateTime(date)
	if err != nil {
		return nil, err
	}
	rule.ExpireDate = expireDate

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	rule.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	rule.Modified = modified

	conditions, ok := d.GetOk("conditions")
	if !ok {
		rule.Conditions = make([]*myrasec.WAFCondition, 0)
	}
	for _, condition := range conditions.([]any) {
		c, err := buildWAFCondition(condition)
		if err != nil {
			return nil, err
		}
		rule.Conditions = append(rule.Conditions, c)
	}

	actions, ok := d.GetOk("actions")
	if !ok {
		return rule, nil
	}

	for _, action := range actions.([]any) {
		a, err := buildWAFAction(action)
		if err != nil {
			return nil, err
		}
		rule.Actions = append(rule.Actions, a)

	}

	return rule, nil
}

// findTagWAFRule ...
func findTagWAFRule(wafRuleID int, tagID int, meta any) (*myrasec.TagWAFRule, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	tag, err := client.GetTag(tagID)
	if err != nil {
		return nil, lookupDiagnostics("tag", tagID, err)
	}

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.TagWAFRule) int { return row.ID }, func(params map[string]string) ([]myrasec.TagWAFRule, error) {
		return client.ListTagWAFRules(tag.ID, params)
	}, func(row myrasec.TagWAFRule) bool { return row.ID == wafRuleID })
	if err != nil {
		// The tag was deleted after it was read: its list answers with "does not exist". The
		// rule is gone with it and is reported like one the list does not hold.
		if isNotFoundError(err) {
			return nil, lookupDiagnostics("tag WAF rule", wafRuleID, err)
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading tag WAF rules",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find tag WAF rule",
		Detail:   fmt.Sprintf("Unable to find tag WAF rule with ID = [%d]", wafRuleID),
	})
	return nil, diags
}

// setTagWAFRuleData ...
func setTagWAFRuleData(d *schema.ResourceData, rule *myrasec.TagWAFRule) {
	d.SetId(strconv.Itoa(rule.ID))
	d.Set("rule_id", rule.ID)
	d.Set("uuid", rule.Uuid)
	d.Set("created", formatDateTime(rule.Created))
	d.Set("modified", formatDateTime(rule.Modified))
	d.Set("tag_id", rule.TagId)
	// The client does not pass the rule type of the answer on. The API calls the type of a
	// rule of a tag "tag".
	d.Set("rule_type", "tag")
	d.Set("name", rule.Name)
	d.Set("description", rule.Description)
	d.Set("log_identifier", rule.LogIdentifier)
	d.Set("direction", rule.Direction)
	d.Set("sort", rule.Sort)
	d.Set("sync", rule.Sync)
	d.Set("process_next", rule.ProcessNext)
	d.Set("enabled", rule.Enabled)
	d.Set("expire_date", formatDateTime(rule.ExpireDate))

	conditions := createConditions(rule.Conditions)
	d.Set("conditions", conditions)

	actions := createActions(rule.Actions)
	d.Set("actions", actions)
}
