package myrasec

import (
	"context"
	"errors"
	"fmt"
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
			Create: schema.DefaultTimeout(30 * time.Second),
			Read:   schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(30 * time.Second),
			Delete: schema.DefaultTimeout(30 * time.Second),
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
				Description:  "Fully qualified name of the zone, e.g. example.com. The name of a zone cannot be changed, a new name replaces the zone.",
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.StringIsNotWhiteSpace,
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

// validateReplicationDNSZoneDiff checks that the three parts of the TSIG key fit together.
// The API does not check on update that a key has a secret, so a key without one is refused
// here: the zone would be stored with a key name the transfers cannot be signed with.
func validateReplicationDNSZoneDiff(d *schema.ResourceDiff) error {
	// A value interpolated from another resource is unknown until apply and reads as empty.
	// The check runs again in the apply-time plan, when the values are known.
	for _, attribute := range []string{"tsig_key_name", "tsig_key_algorithm", "tsig_key"} {
		if !d.NewValueKnown(attribute) {
			return nil
		}
	}

	name := d.Get("tsig_key_name").(string)
	algorithm := d.Get("tsig_key_algorithm").(string)
	secret := d.Get("tsig_key").(string)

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

	// Another zone_name replaces the zone. Terraform deletes the zone before it plans the
	// new one. The new one cannot take over a secret the API never returns, so the
	// replacement is refused here, while the zone still exists. A name that is not known
	// yet reads as empty, it replaces the zone as well. The names are compared like the
	// diff of zone_name compares them: HasChange reports another case as a change.
	oldName, newName := d.GetChange("zone_name")
	if normalizeDomainName(oldName.(string)) != normalizeDomainName(newName.(string)) {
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

	// The secret is sent with every update of a zone with a key and not only when it
	// changed: a key that was removed outside of Terraform comes back with its secret.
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

	zones, err := listReplicationDNSZones(ctx, client, map[string]string{})
	if err != nil {
		return nil, err
	}
	for _, zone := range zones {
		if normalizeDomainName(zone.ZoneName) == wanted {
			return &zone, nil
		}
	}

	return nil, nil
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
