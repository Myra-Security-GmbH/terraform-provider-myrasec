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

var requiredActionValue = []string{
	"remove_header",
	"change_upstream",
	"del_qs_param",
}
var requiredActionKeyValue = []string{
	"modify_header",
	"add_header",
	"origin_rate_limit",
	"score",
	"uri_subst",
	"set_http_status",
	"remove_header_value_regex",
}
var requiredConditionKey = []string{
	"custom_header",
	"header",
	"header_custom",
	"cookie",
	"arg",
	"postarg",
}
var requiredConditionValue = []string{
	"score",
}
var notAllowedResponseActions = []string{
	"block",
	"allow",
	"log",
	"verify_human",
	"del_qs_param",
}
var processNextForbiddenActions = []string{
	"block",
	"allow",
}

func resourceMyrasecWAFRule() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecWAFRuleCreate,
		ReadContext:   resourceMyrasecWAFRuleRead,
		UpdateContext: resourceMyrasecWAFRuleUpdate,
		DeleteContext: resourceMyrasecWAFRuleDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecWAFRuleImport,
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
				Description: "The Subdomain for the WAF rule.",
			},
			"domain_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Stores domain Id for subdomain.",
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
				Description: "The order in which the rules take action. Without it a new rule is placed behind the existing ones of the subdomain.",
			},
			"sync": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether the rule is synchronized to the edge nodes.",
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
				// A configuration without the block keeps the conditions the API holds. Without
				// this the first plan after a refresh would remove them all.
				Computed: true,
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
			return refuseMoveWithoutConditions(rd)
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

// validateActions checks the actions in the plan. A value that comes from a resource of the
// same run is not known in the plan and the plugin SDK reads it as an empty string: a check
// that needs such a value waits for the apply, which plans the object again once the value is
// known and runs the checks then. An unknown type or name reads as an empty string as well and
// matches no check.
func validateActions(rd *schema.ResourceDiff) error {
	actions := rd.Get("actions").([]any)
	for i, v := range actions {
		a := v.(map[string]any)
		known := func(attribute string) bool { return rd.NewValueKnown(fmt.Sprintf("actions.%d.%s", i, attribute)) }
		keyKnown, valueKnown := known("custom_key"), known("value")
		key, value := a["custom_key"].(string), a["value"].(string)

		if rd.NewValueKnown("direction") {
			if rd.Get("direction").(string) == "out" {
				for _, r := range notAllowedResponseActions {
					if r == a["type"] {
						return fmt.Errorf("action type `%s` is not allowed on direction `out`", a["type"])
					}
				}
			} else if rd.Get("process_next").(bool) {
				for _, r := range processNextForbiddenActions {
					if r == a["type"] {
						return fmt.Errorf("action type `%s` is not allowed when process_next is true", a["type"])
					}
				}
			}
		}
		for _, r := range requiredActionValue {
			if r == a["type"] && valueKnown && value == "" {
				return fmt.Errorf("value is required for action %s", a["type"])
			}
		}
		for _, r := range requiredActionKeyValue {
			if r == a["type"] && ((keyKnown && key == "") || (valueKnown && value == "")) {
				return fmt.Errorf("custom_key and value are required for action %s", a["type"])
			}
		}
		switch a["type"] {
		case "score":
			if keyKnown && !StringInSlice(key, []string{"+", "-", "*"}) {
				return fmt.Errorf("score key has to one of '+', '-', '*'")
			}
			if _, err := strconv.Atoi(value); valueKnown && err != nil {
				return fmt.Errorf("score values has to be a number")
			}
		case "origin_rate_limit":
			values := []int{1, 2, 5, 10, 15, 30, 45, 60, 120, 180, 300, 600, 1200, 3600, 10800, 21600, 43200, 64800, 86400}
			if keyKnown {
				number, err := strconv.Atoi(key)
				if err != nil {
					return fmt.Errorf("origin_rate_limit custom_key must be a number")
				}
				if !IntInSlice(number, values) {
					return fmt.Errorf("origin_rate_limit customKey must be one of %s", strings.Join(strings.Fields(fmt.Sprint(values)), ", "))
				}
			}
			if _, err := strconv.Atoi(value); valueKnown && err != nil {
				return fmt.Errorf("origin_rate_limit value must be a number")
			}
		case "set_http_status":
			values := []int{301, 302, 404}
			if keyKnown {
				number, err := strconv.Atoi(key)
				if err != nil {
					return fmt.Errorf("set_http_status custom_key must be a number")
				}
				if !IntInSlice(number, values) {
					return fmt.Errorf("set_http_status customKey must be one of %s", strings.Join(strings.Fields(fmt.Sprint(values)), ", "))
				}
			}
		}
	}
	return nil
}

// validateConditions checks the conditions in the plan. Like validateActions it leaves a
// check that needs a value that is not known yet to the plan of the apply.
func validateConditions(rd *schema.ResourceDiff) error {
	conditions := rd.Get("conditions").([]any)
	for i, v := range conditions {
		c := v.(map[string]any)
		known := func(attribute string) bool { return rd.NewValueKnown(fmt.Sprintf("conditions.%d.%s", i, attribute)) }
		for _, r := range requiredConditionKey {
			if r == c["name"] && known("key") && c["key"] == "" {
				return fmt.Errorf("key is required for condition %s", c["name"])
			}
		}
		for _, r := range requiredConditionValue {
			if r == c["name"] && known("value") && c["value"] == "" {
				return fmt.Errorf("value is required for condition %s", c["name"])
			}
		}
		if _, err := strconv.Atoi(c["value"].(string)); c["name"] == "score" && known("value") && err != nil {
			return fmt.Errorf("score value has to be a number")
		}
	}
	return nil
}

// refuseMoveWithoutConditions refuses a plan that moves a rule with conditions to another
// subdomain while the configuration has no conditions block. The move replaces the rule and
// the new rule is created from the configuration alone, so it would lose the conditions the
// API holds for the old rule without a trace in the plan.
func refuseMoveWithoutConditions(rd *schema.ResourceDiff) error {
	if rd.Id() == "" {
		return nil
	}

	// Only the configuration as it is written tells an absent block from one the plan
	// fills with the stored conditions. Without it the plan is not judged.
	config := rd.GetRawConfig()
	if config.IsNull() || !config.IsKnown() {
		return nil
	}
	if configured := config.GetAttr("conditions"); !configured.IsKnown() || (!configured.IsNull() && configured.LengthInt() > 0) {
		return nil
	}

	stored, _ := rd.GetChange("conditions")
	if len(stored.([]any)) == 0 {
		return nil
	}

	// The plan holds subdomain_name only when the schema takes the configured subdomain for
	// another one than the stored, also when it is only known after the plan.
	if len(rd.GetChangedKeysPrefix("subdomain_name")) == 0 {
		return nil
	}

	return fmt.Errorf("the new subdomain_name replaces WAF rule %s. The configuration has no conditions block, so the new rule would be created without the %d conditions the rule has now. Write the conditions into the configuration before the rule is moved", rd.Id(), len(stored.([]any)))
}

const (
	// conditionTrimmed are the characters the API trims from a key or a value: space, tab,
	// line feed, carriage return, NUL and vertical tab.
	conditionTrimmed = " \t\n\r\x00\v"
	// conditionStripped are the characters the API removes from a list of countries or
	// continents: space, tab, line feed, carriage return, form feed and vertical tab.
	conditionStripped = " \t\n\r\f\v"
)

// storedConditionName returns the name of a condition in the form the API stores it. The API
// looks a name up without regard to case and to trailing blanks.
func storedConditionName(name string) string {
	return strings.ToLower(strings.TrimRight(name, " "))
}

// suppressConditionNameForm is a DiffSuppressFunc for the name of a condition: the API
// answers the stored name for a configured one that differs from it in case or in trailing
// blanks only.
func suppressConditionNameForm(_, oldValue, newValue string, _ *schema.ResourceData) bool {
	return storedConditionName(oldValue) == storedConditionName(newValue)
}

// suppressStoredConditionForm is a DiffSuppressFunc for the key and the value of a condition.
// The API removes the characters of conditionStripped from the value of a country or
// continent condition and trims the characters of conditionTrimmed from the value of a
// http_status condition and from the key of a custom_header or header_regex condition. A
// configured value that differs from the stored one only in that is not a change. Other
// white space, a no-break space for example, stays a difference.
func suppressStoredConditionForm(k, oldValue, newValue string, d *schema.ResourceData) bool {
	separator := strings.LastIndex(k, ".")
	configured, _ := d.Get(k[:separator+1] + "name").(string)
	name := storedConditionName(configured)

	switch {
	case k[separator+1:] == "key" && (name == "custom_header" || name == "header_regex"),
		k[separator+1:] == "value" && name == "http_status":
		return strings.Trim(oldValue, conditionTrimmed) == strings.Trim(newValue, conditionTrimmed)
	case k[separator+1:] == "value" && (name == "country" || name == "continent"):
		strip := func(r rune) rune {
			if strings.ContainsRune(conditionStripped, r) {
				return -1
			}
			return r
		}
		return strings.Map(strip, oldValue) == strings.Map(strip, newValue)
	}

	return false
}

func idOfWAFRule(rule myrasec.WAFRule) int   { return rule.ID }
func sortOfWAFRule(rule myrasec.WAFRule) int { return rule.Sort }

// resourceMyrasecWAFRuleCreate ...
func resourceMyrasecWAFRuleCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	rule, err := buildWAFRule(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building WAF rule",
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
	unlock, waited := lockSortContext(ctx, subdomainSortContext("waf_rule", domainID, subDomainName), "WAF rule")
	if waited != nil {
		return waited
	}
	defer unlock()

	if !sortConfigured(d) {
		// The rules are listed on the route of the domain. With subDomain the API lists the
		// rules of that subdomain and no others, which are the siblings. Without a parameter
		// it lists the rules of the general level of the domain only.
		params := map[string]string{"subDomain": myrasec.EnsureTrailingDot(subDomainName)}
		sort, err := sortBehindSiblings(params, idOfWAFRule, sortOfWAFRule, 1, func(params map[string]string) ([]myrasec.WAFRule, error) {
			return client.ListWAFRulesContext(ctx, domainID, params)
		})
		if err != nil {
			return sortPlacementError(ctx, "WAF rule", err)
		}
		rule.Sort = sort
	}
	resp, err := client.CreateWAFRuleContext(untiedWrite(ctx), rule, domainID, subDomainName)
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
	diags = resourceMyrasecWAFRuleRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		// The request created the rule although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created WAF rule %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecWAFRuleRead ...
func resourceMyrasecWAFRuleRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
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

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	rule, diags := findWAFRule(ruleID, meta, subDomainName, domainID)
	if diags.HasError() {
		return diags
	}
	if rule == nil {
		d.SetId("")
		return diags
	}

	setWAFRuleData(d, rule, domainID)

	return diags
}

// resourceMyrasecWAFRuleUpdate ...
func resourceMyrasecWAFRuleUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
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

	rule, err := buildWAFRule(d)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}

	domainID, subDomainName, diags := findSubdomainNameAndDomainID(d, meta)
	if diags.HasError() {
		return diags
	}

	unlock, waited := lockSortContext(ctx, subdomainSortContext("waf_rule", domainID, subDomainName), "WAF rule")
	if waited != nil {
		return waited
	}
	defer unlock()

	// Without a configured sort the update sends the value the API holds now. The one of the
	// state can be older: the API moves a rule when another one asks for its value.
	if !sortConfigured(d) {
		current, err := client.FetchWAFRuleContext(ctx, ruleID, nil)
		if isNotFoundError(err) {
			return diag.Errorf("WAF rule %d no longer exists, run terraform plan again", ruleID)
		}
		if err != nil {
			return sortReadError(ctx, "WAF rule", ruleID, err)
		}
		rule.Sort = current.Sort
	}

	// Like the create the update is not tied to the context, see there.
	rule, err = client.UpdateWAFRuleContext(untiedWrite(ctx), rule, domainID, subDomainName)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating WAF rule",
			Detail:   formatError(err),
		})
		return diags
	}

	setWAFRuleData(d, rule, domainID)

	return diags
}

// resourceMyrasecWAFRuleDelete ...
func resourceMyrasecWAFRuleDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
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

	// The API takes the rule from the route. The delete needs no stored value, so one of them
	// that cannot be read does not stand in the way of the destroy. Only the lookup after a
	// server error reads the subdomain and the domain of the state.
	_, err = client.DeleteWAFRuleContext(untiedWrite(ctx), &myrasec.WAFRule{ID: ruleID})
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		if isServerError(err) && wafRuleGone(ctx, d, meta, ruleID) {
			return append(diags, deletedDespiteServerError("WAF rule", fmt.Sprintf("WAF rule with ID = [%d]", ruleID), err))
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

// wafRuleGone reports whether the API no longer holds the rule. The API answers the delete of
// a rule whose domain was deleted with a server error instead of the answer for an object
// that is gone, so after a server error the destroy asks here before it fails. The rule is
// gone when its domain no longer exists. It is also gone when the list of its subdomain does
// not hold it and the API does not know its ID: the list is read by subdomain and in pages, a
// rule that moved to another subdomain or that a walk through changing pages missed still
// exists. A lookup that fails proves nothing and leaves the error of the delete standing.
func wafRuleGone(ctx context.Context, d *schema.ResourceData, meta any, ruleID int) bool {
	client := meta.(*myrasec.API)

	domainID, subDomainName, diags := findStoredSubdomainNameAndDomainID(d, meta)
	if diags.HasError() || domainID == 0 {
		return false
	}

	rule, err := listedWAFRule(ctx, client, ruleID, subDomainName, domainID)
	if err != nil {
		// A domain that no longer exists answers its list with "does not exist"
		return isNotFoundError(err)
	}
	if rule != nil {
		return false
	}

	_, err = client.FetchWAFRuleContext(ctx, ruleID, nil)
	return isNotFoundError(err)
}

// resourceMyrasecWAFRuleImport ...
func resourceMyrasecWAFRuleImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	subDomainName, ruleID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing WAF rule ID: [%s]", err.Error())
	}

	domain, diags := findDomainBySubdomainName(meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if domain == nil {
		return nil, fmt.Errorf("unable to find domain for subdomain: [%s]", subDomainName)
	}

	rule, diags := findWAFRule(ruleID, meta, subDomainName, domain.ID)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if rule == nil {
		return nil, fmt.Errorf("unable to find WAF rule for subdomain [%s] with ID = [%d]", subDomainName, ruleID)
	}

	d.SetId(strconv.Itoa(ruleID))
	d.Set("rule_id", rule.ID)
	d.Set("subdomain_name", rule.SubDomainName)

	return finishImport(ctx, d, meta, resourceMyrasecWAFRuleRead)
}

// buildWAFRule ...
func buildWAFRule(d *schema.ResourceData) (*myrasec.WAFRule, error) {
	rule := &myrasec.WAFRule{
		SubDomainName: d.Get("subdomain_name").(string),
		Name:          d.Get("name").(string),
		Description:   d.Get("description").(string),
		LogIdentifier: d.Get("log_identifier").(string),
		Direction:     d.Get("direction").(string),
		Sort:          d.Get("sort").(int),
		Sync:          d.Get("sync").(bool),
		ProcessNext:   d.Get("process_next").(bool),
		Enabled:       d.Get("enabled").(bool),
		RuleType:      "domain",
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

// buildWAFCondition ...
func buildWAFCondition(condition any) (*myrasec.WAFCondition, error) {
	c := &myrasec.WAFCondition{}
	for key, val := range condition.(map[string]any) {
		switch key {
		case "condition_id":
			c.ID = val.(int)
		case "alias":
			c.Alias = val.(string)
		case "category":
			c.Category = val.(string)
		case "matching_type":
			c.MatchingType = val.(string)
		case "name":
			c.Name = val.(string)
		case "value":
			c.Value = val.(string)
		case "key":
			c.Key = val.(string)
		}
	}

	return c, nil
}

// buildWAFAction ...
func buildWAFAction(action any) (*myrasec.WAFAction, error) {
	a := &myrasec.WAFAction{}
	for key, val := range action.(map[string]any) {
		switch key {
		case "name":
			a.Name = val.(string)
		case "type":
			a.Type = val.(string)
		case "custom_key":
			a.CustomKey = val.(string)
		case "value":
			a.Value = val.(string)
		}
	}

	return a, nil
}

// findWAFRule ...
func findWAFRule(wafRuleID int, meta any, subDomainName string, domainID int) (*myrasec.WAFRule, diag.Diagnostics) {
	var diags diag.Diagnostics

	// The lookup does not follow the context of the operation: the read after a write that
	// was open when the context ended still has to find the rule.
	found, err := listedWAFRule(context.Background(), meta.(*myrasec.API), wafRuleID, subDomainName, domainID)
	if err != nil {
		// A domain that no longer exists answers its list with "does not exist". The rule is
		// gone with it and is reported like one the list does not hold.
		if isNotFoundError(err) {
			return nil, lookupDiagnostics("WAF rule", wafRuleID, err)
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading WAF rules",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find WAF rule",
		Detail:   fmt.Sprintf("Unable to find WAF rule with ID = [%d]", wafRuleID),
	})
	return nil, diags
}

// listedWAFRule returns the rule from the list of the rules of its subdomain, nil when the
// list does not hold it
func listedWAFRule(ctx context.Context, client *myrasec.API, wafRuleID int, subDomainName string, domainID int) (*myrasec.WAFRule, error) {
	params := map[string]string{
		"subDomain": myrasec.EnsureTrailingDot(subDomainName),
	}

	return findInPages(params, func(row myrasec.WAFRule) int { return row.ID }, func(params map[string]string) ([]myrasec.WAFRule, error) {
		return client.ListWAFRulesContext(ctx, domainID, params)
	}, func(row myrasec.WAFRule) bool { return row.ID == wafRuleID })
}

// setWAFRuleData ...
func setWAFRuleData(d *schema.ResourceData, rule *myrasec.WAFRule, domainID int) {
	d.SetId(strconv.Itoa(rule.ID))
	d.Set("rule_id", rule.ID)
	d.Set("uuid", rule.Uuid)
	d.Set("created", formatDateTime(rule.Created))
	d.Set("modified", formatDateTime(rule.Modified))
	d.Set("subdomain_name", rule.SubDomainName)
	d.Set("name", rule.Name)
	d.Set("description", rule.Description)
	d.Set("log_identifier", rule.LogIdentifier)
	d.Set("direction", rule.Direction)
	d.Set("sort", rule.Sort)
	d.Set("sync", rule.Sync)
	d.Set("process_next", rule.ProcessNext)
	d.Set("enabled", rule.Enabled)
	d.Set("expire_date", formatDateTime(rule.ExpireDate))
	d.Set("domain_id", domainID)
	d.Set("rule_type", rule.RuleType)

	conditions := createConditions(rule.Conditions)
	d.Set("conditions", conditions)

	actions := createActions(rule.Actions)
	d.Set("actions", actions)
}

func createConditions(ruleConditions []*myrasec.WAFCondition) []any {
	conditions := []any{}
	for _, condition := range ruleConditions {
		c := map[string]any{
			"condition_id":     condition.ID,
			"alias":            condition.Alias,
			"category":         condition.Category,
			"matching_type":    condition.MatchingType,
			"name":             condition.Name,
			"key":              condition.Key,
			"value":            condition.Value,
			"available_phases": condition.AvailablePhases,
		}
		conditions = append(conditions, c)
	}
	return conditions
}

func createActions(ruleActions []*myrasec.WAFAction) []any {
	actions := []any{}
	for _, action := range ruleActions {
		a := map[string]any{
			"available_phases": action.AvailablePhases,
			"name":             action.Name,
			"type":             action.Type,
			"value":            action.Value,
			"custom_key":       action.CustomKey,
		}
		actions = append(actions, a)
	}
	return actions
}
