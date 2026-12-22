package myrasec

import (
	"context"
	"errors"
	"fmt"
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

var replicationMethods = []string{
	myrasec.ReplicationMethodAXFR,
	myrasec.ReplicationMethodIXFR,
	myrasec.ReplicationMethodIXFRUDP,
}

var tsigKeyAlgorithms = []string{
	myrasec.TSIGKeyAlgorithmHMACMD5,
	myrasec.TSIGKeyAlgorithmHMACSHA1,
	myrasec.TSIGKeyAlgorithmHMACSHA224,
	myrasec.TSIGKeyAlgorithmHMACSHA256,
	myrasec.TSIGKeyAlgorithmHMACSHA384,
	myrasec.TSIGKeyAlgorithmHMACSHA512,
}

func resourceMyrasecReplicationDNSZone() *schema.Resource {
	return &schema.Resource{
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Read:   schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(writeOperationTimeout),
			Delete: schema.DefaultTimeout(writeOperationTimeout),
		},
		CreateContext: resourceMyrasecReplicationDNSZoneCreate,
		ReadContext:   resourceMyrasecReplicationDNSZoneRead,
		UpdateContext: resourceMyrasecReplicationDNSZoneUpdate,
		DeleteContext: resourceMyrasecReplicationDNSZoneDelete,
		Importer:      &schema.ResourceImporter{StateContext: resourceMyrasecReplicationDNSZoneImport},
		Schema: map[string]*schema.Schema{
			"zone_id": {
				Description: "ID of the replication DNS zone.",
				Type:        schema.TypeInt,
				Computed:    true,
			},
			"created": {
				Description: "Date of creation.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"modified": {
				Description: "Date of last modification.",
				Type:        schema.TypeString,
				Computed:    true,
			},
			"zone_name": {
				Description:  "Fully qualified name of the zone, e.g. example.com: at least two labels of letters, digits and hyphens, the last one of letters only. The name of a zone cannot be changed, a new name replaces the zone.",
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validateReplicationDNSZoneName,
				DiffSuppressFunc: func(k, oldValue, newValue string, d *schema.ResourceData) bool {
					return normalizeDomainName(oldValue) == normalizeDomainName(newValue)
				},
			},
			"replication_method": {
				Description:  "How the zone is transferred from the masters: AXFR (the whole zone), IXFR (the changes only) or IXFR_UDP (the changes only, over UDP).",
				Type:         schema.TypeString,
				Optional:     true,
				Default:      myrasec.ReplicationMethodIXFR,
				ValidateFunc: validation.StringInSlice(replicationMethods, false),
			},
			"masters": {
				Description: "IPv4 or IPv6 addresses of the primary name servers the zone is transferred from.",
				Type:        schema.TypeSet,
				Required:    true,
				MinItems:    1,
				Elem: &schema.Schema{
					Type:         schema.TypeString,
					ValidateFunc: validation.IsIPAddress,
				},
			},
			"tsig_key_name": {
				Description: "Name of the TSIG key that signs the zone transfers. Leave it out for transfers without TSIG.",
				Type:        schema.TypeString,
				Optional:    true,
			},
			"tsig_key_algorithm": {
				Description:  "Algorithm of the TSIG key: hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384 or hmac-sha512. Required with a tsig_key_name.",
				Type:         schema.TypeString,
				Optional:     true,
				ValidateFunc: validation.StringInSlice(tsigKeyAlgorithms, false),
			},
			"tsig_key": {
				Description: "Secret of the TSIG key. The API never returns it. Required when a TSIG key is added and when the zone is replaced, an update without it keeps the stored secret.",
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
			},
		},
		CustomizeDiff: func(ctx context.Context, d *schema.ResourceDiff, meta any) error {
			return validateReplicationDNSZoneDiff(d)
		},
	}
}

// replicationDNSZoneNamePattern follows the name check of the API: at least two labels. The
// labels before the last one hold letters, digits and hyphens, at most 63 characters each and
// no hyphen at either end. The last label holds at least two letters and nothing else. It has
// no limit of its own: only the length of the whole name bounds it.
var replicationDNSZoneNamePattern = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)

// replicationDNSZoneNameLength is the longest zone name the API accepts.
const replicationDNSZoneNameLength = 253

// validateReplicationDNSZoneName checks the name the way it is sent, without trailing dots.
// The API checks it as well, but for a zone that is replaced that is too late: Terraform has
// deleted the old zone before the create of the new one is refused.
func validateReplicationDNSZoneName(value any, key string) ([]string, []error) {
	name, ok := value.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected %s to be a string", key)}
	}

	name = myrasec.RemoveTrailingDot(name)
	if len(name) > replicationDNSZoneNameLength || !replicationDNSZoneNamePattern.MatchString(name) {
		return nil, []error{fmt.Errorf("%s must be a fully qualified domain name like example.com of at most %d characters: the labels before the last one hold letters, digits and hyphens, at most 63 characters each and no hyphen at the start or end, the last label holds at least two letters and nothing else", key, replicationDNSZoneNameLength)}
	}

	return nil, nil
}

// validateReplicationDNSZoneDiff checks that the three parts of the TSIG key fit together.
// The API does not check on update that a key has a secret, so a key without one is refused
// here: the zone would be stored with a key name the transfers cannot be signed with.
func validateReplicationDNSZoneDiff(d *schema.ResourceDiff) error {
	// Another zone_name replaces the zone. A name that is not known yet reads as empty, it
	// replaces the zone as well. The names are compared like the diff of zone_name compares
	// them: HasChange reports another case as a change.
	oldName, newName := d.GetChange("zone_name")
	replaced := d.Id() != "" && normalizeDomainName(oldName.(string)) != normalizeDomainName(newName.(string))

	// A value interpolated from another resource is unknown until apply, where Terraform
	// asks for the plan again. It can turn out set or empty, so the rules are tried with
	// both and the plan is only refused when no outcome passes them.
	//
	// For a zone that is replaced the plan during the apply comes too late: Terraform has
	// deleted the old zone by then. So an unknown value counts as set there, which is what
	// the value of another resource most likely turns out to be. The plan is refused when
	// the key is not valid with it.
	assumed := false
	outcomes := func(attribute string) []string {
		if d.NewValueKnown(attribute) {
			return []string{d.Get(attribute).(string)}
		}
		if replaced {
			assumed = true
			return []string{"unknown"}
		}
		return []string{"unknown", ""}
	}

	// The first outcome takes every unknown value as set. Its refusal is the one reported.
	var refusal error
	for _, name := range outcomes("tsig_key_name") {
		for _, algorithm := range outcomes("tsig_key_algorithm") {
			for _, secret := range outcomes("tsig_key") {
				err := checkReplicationDNSZoneKey(d, replaced, name, algorithm, secret)
				if err == nil {
					return nil
				}
				if refusal == nil {
					refusal = err
				}
			}
		}
	}

	if assumed {
		return fmt.Errorf("%w. Parts of the TSIG key that are not known yet count as set for a zone that is replaced: Terraform deletes the old zone before they are known", refusal)
	}

	return refusal
}

// checkReplicationDNSZoneKey checks one outcome of the three parts of the TSIG key against
// the zone of the plan. replaced tells that the plan gives the zone another zone_name.
func checkReplicationDNSZoneKey(d *schema.ResourceDiff, replaced bool, name string, algorithm string, secret string) error {
	if name == "" {
		if algorithm != "" || secret != "" {
			return errors.New("tsig_key_algorithm and tsig_key need a tsig_key_name")
		}
		return nil
	}

	if algorithm == "" {
		return errors.New("tsig_key_algorithm is required with a tsig_key_name")
	}

	if secret != "" {
		return nil
	}

	// Without a secret the API keeps the stored one. That only works for a zone that
	// already has a key.
	stored, _ := d.GetChange("tsig_key_name")
	if d.Id() == "" || stored.(string) == "" {
		return errors.New("tsig_key is required when a TSIG key is added to the zone")
	}

	// A replaced zone is a new zone, it cannot take over a secret the API never returns.
	// Terraform asks for the plan of the new zone right after this one, without the state
	// of the old zone. That plan is refused like the plan of any new zone with a key and
	// no secret. The refusal here names the reason.
	if replaced {
		return errors.New("tsig_key is required when zone_name changes: the zone is replaced and the new zone cannot take over the stored secret")
	}

	return nil
}

func resourceMyrasecReplicationDNSZoneCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	created, err := client.CreateReplicationDNSZoneContext(ctx, buildReplicationDNSZone(d))
	if err != nil {
		return diag.FromErr(fmt.Errorf("creating replication DNS zone: %w", err))
	}
	if created == nil || created.ID <= 0 {
		return diag.Errorf("API returned a replication DNS zone without a positive ID")
	}

	d.SetId(strconv.Itoa(created.ID))
	return diag.FromErr(setReplicationDNSZoneData(d, created))
}

func resourceMyrasecReplicationDNSZoneRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return diag.FromErr(err)
	}

	zone, err := loadReplicationDNSZone(ctx, meta.(*myrasec.API), ids[0])
	if err != nil {
		diags := lookupDiagnostics("replication DNS zone", ids[0], err)
		if !diags.HasError() {
			d.SetId("")
		}
		return diags
	}

	return diag.FromErr(setReplicationDNSZoneData(d, zone))
}

func resourceMyrasecReplicationDNSZoneUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return diag.FromErr(err)
	}

	// Without d.Partial a failed update would store the planned values as the new state,
	// including a TSIG secret the API never received. The masters are the exception: the
	// SDK takes a set from the plan also when the update failed. The next refresh reads
	// them back.
	d.Partial(true)

	// The API replaces the zone with the request. The zone is read first for what this
	// resource does not manage and has to send back unchanged. A zone cached earlier in the
	// same run may be outdated, so the cache is emptied first.
	client.PruneCache()
	current, err := loadReplicationDNSZone(ctx, client, ids[0])
	if err != nil {
		if isNotFoundError(err) {
			return diag.Errorf("replication DNS zone %d no longer exists", ids[0])
		}
		return diag.FromErr(fmt.Errorf("loading replication DNS zone %d: %w", ids[0], err))
	}

	zone := buildReplicationDNSZone(d)
	zone.ID = ids[0]

	// The plan refuses a key without a secret for a zone that has no key. The key can have
	// been removed since the plan was made (a saved plan, a run without a refresh). The API
	// does not check it and would store the key name without a secret.
	if current.TSIGKeyName == "" && zone.TSIGKeyName != "" && zone.TSIGKey == "" {
		return diag.Errorf("replication DNS zone %d no longer has a TSIG key: tsig_key is required to add one", ids[0])
	}

	// The refresh interval override is managed by Myra. The API resets it for the users it
	// returns it to when an update leaves it out.
	zone.OverrideSOARefresh = current.OverrideSOARefresh

	updated, err := client.UpdateReplicationDNSZoneContext(ctx, zone)
	if err != nil {
		return diag.FromErr(fmt.Errorf("updating replication DNS zone %d: %w", ids[0], err))
	}
	if updated == nil {
		return diag.Errorf("API returned no replication DNS zone for the update of %d", ids[0])
	}

	d.Partial(false)
	return diag.FromErr(setReplicationDNSZoneData(d, updated))
}

func resourceMyrasecReplicationDNSZoneDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return diag.FromErr(err)
	}

	_, err = meta.(*myrasec.API).DeleteReplicationDNSZoneContext(ctx, &myrasec.ReplicationDNSZone{ID: ids[0]})
	if err != nil && !isNotFoundError(err) {
		return diag.FromErr(fmt.Errorf("deleting replication DNS zone %d: %w", ids[0], err))
	}

	d.SetId("")
	return nil
}

// resourceMyrasecReplicationDNSZoneImport accepts the ID or the name of the zone.
func resourceMyrasecReplicationDNSZoneImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	importID := strings.TrimSpace(d.Id())

	if _, err := strconv.Atoi(importID); err != nil {
		zone, err := findReplicationDNSZoneByName(ctx, meta.(*myrasec.API), importID)
		if err != nil {
			return nil, err
		}
		if zone == nil {
			return nil, fmt.Errorf("unable to find a replication DNS zone with the name %q", importID)
		}
		importID = strconv.Itoa(zone.ID)
	}

	d.SetId(importID)
	return finishImport(ctx, d, meta, resourceMyrasecReplicationDNSZoneRead)
}

// buildReplicationDNSZone returns the writable attributes of the configured zone.
func buildReplicationDNSZone(d *schema.ResourceData) *myrasec.ReplicationDNSZone {
	masters := expandStringSet(d.Get("masters"))
	sort.Strings(masters)

	zone := &myrasec.ReplicationDNSZone{
		ZoneName:          myrasec.RemoveTrailingDot(d.Get("zone_name").(string)),
		ReplicationMethod: d.Get("replication_method").(string),
		Masters:           masters,
		TSIGKeyName:       d.Get("tsig_key_name").(string),
	}

	// A configured secret is sent with every update of a zone with a key and not only when
	// it changed: a key that was removed outside of Terraform comes back with its secret. A
	// zone that is managed without the secret, after an import for example, sends none and
	// the API keeps the one it stores.
	if zone.TSIGKeyName != "" {
		zone.TSIGKeyAlgorithm = d.Get("tsig_key_algorithm").(string)
		zone.TSIGKey = d.Get("tsig_key").(string)
	}

	return zone
}

// loadReplicationDNSZone returns the zone with the passed ID.
func loadReplicationDNSZone(ctx context.Context, client *myrasec.API, id int) (*myrasec.ReplicationDNSZone, error) {
	zone, err := client.GetReplicationDNSZoneContext(ctx, id)
	if err != nil {
		return nil, err
	}
	if zone == nil || zone.ID != id {
		return nil, fmt.Errorf("API did not return the replication DNS zone %d", id)
	}

	return zone, nil
}

// listReplicationDNSZones returns the replication DNS zones the filter params match.
func listReplicationDNSZones(ctx context.Context, client *myrasec.API, params map[string]string) ([]myrasec.ReplicationDNSZone, error) {
	zones, err := listAccessPages(ctx, params, client.ListReplicationDNSZonesContext, func(zone myrasec.ReplicationDNSZone) int { return zone.ID })
	if err != nil {
		return nil, fmt.Errorf("loading replication DNS zones: %w", err)
	}

	return zones, nil
}

// findReplicationDNSZoneByName returns the zone with the passed name, nil when there is none.
// The names are compared here and not by the search of the API: the search matches every
// zone whose name contains the term and the API stores a name in the case it was sent in.
func findReplicationDNSZoneByName(ctx context.Context, client *myrasec.API, name string) (*myrasec.ReplicationDNSZone, error) {
	wanted := normalizeDomainName(name)

	zone, err := findAccessRow(ctx, map[string]string{}, client.ListReplicationDNSZonesContext, func(zone myrasec.ReplicationDNSZone) int { return zone.ID }, func(zone myrasec.ReplicationDNSZone) bool {
		return normalizeDomainName(zone.ZoneName) == wanted
	})
	if err != nil {
		return nil, fmt.Errorf("loading replication DNS zones: %w", err)
	}

	return zone, nil
}

// setReplicationDNSZoneData writes the zone to the state. The API never returns the TSIG
// secret, the configured value is kept.
func setReplicationDNSZoneData(d *schema.ResourceData, zone *myrasec.ReplicationDNSZone) error {
	return setAccessData(d, map[string]any{
		"zone_id":            zone.ID,
		"created":            formatDateTime(zone.Created),
		"modified":           formatDateTime(zone.Modified),
		"zone_name":          zone.ZoneName,
		"replication_method": zone.ReplicationMethod,
		"masters":            zone.Masters,
		"tsig_key_name":      zone.TSIGKeyName,
		"tsig_key_algorithm": zone.TSIGKeyAlgorithm,
	})
}
