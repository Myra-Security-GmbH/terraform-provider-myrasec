package myrasec

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceMyrasecWaitingRoom ...
func resourceMyrasecWaitingRoom() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecWaitingRoomCreate,
		ReadContext:   resourceMyrasecWaitingRoomRead,
		UpdateContext: resourceMyrasecWaitingRoomUpdate,
		DeleteContext: resourceMyrasecWaitingRoomDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecWaitingRoomImport,
		},
		Schema: map[string]*schema.Schema{
			"waitingroom_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the waiting room.",
			},
			"vhost_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the waiting room Vhost.",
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
			"subdomain_name": {
				Type:        schema.TypeString,
				Optional:    false,
				Required:    true,
				ForceNew:    true,
				Description: "The Subdomain for the waiting room.",
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					return myrasec.RemoveTrailingDot(old) == myrasec.RemoveTrailingDot(new)
				},
			},
			"name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Name of the waiting room.",
			},
			"content": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Content of the waiting room.",
				DiffSuppressFunc: func(k, oldValue, newValue string, d *schema.ResourceData) bool {
					oldHash := d.Get("content_hash")
					newHash := createContentHash(newValue)
					return oldHash == newHash
				},
			},
			"content_hash": {
				Type:     schema.TypeString,
				Computed: true,
			},
			"paths": {
				Type:        schema.TypeSet,
				Optional:    false,
				Required:    true,
				Description: "Paths of the waiting room.",
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
			},
			"max_concurrent": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     1000,
				Description: "Maximum amount of concurrent requests.",
			},
			"session_timeout": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     50,
				Description: "Session timeout.",
			},
			"wait_refresh": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     60,
				Description: "The affected timeframe in seconds for the waiting room.",
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(30 * time.Second),
		},
	}
}

// Global lock to enforce sequential execution
var creationLock sync.Mutex

// resourceMyrasecWaitingRoomCreate ...
func resourceMyrasecWaitingRoomCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	waitingroom, err := buildWaitingRoom(d, meta)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building waiting room setting",
			Detail:   formatError(err),
		})
		return diags
	}

	creationLock.Lock() // Ensure only one resource is created at a time
	defer creationLock.Unlock()

	time.Sleep(10 * time.Millisecond) // Delay between creations

	resp, err := client.CreateWaitingRoom(waitingroom)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating waiting room setting",
			Detail:   formatError(err),
		})
		return diags
	}

	if resp.ID <= 0 {
		return diag.Errorf("API returned a waiting room without a positive ID")
	}

	d.SetId(fmt.Sprintf("%d", resp.ID))
	diags = resourceMyrasecWaitingRoomRead(ctx, d, meta)
	if !diags.HasError() && d.Id() == "" {
		// The request created the waiting room although the read does not find it. With its ID
		// Terraform keeps the resource as tainted and the next apply replaces it. Without
		// the ID it would be in no state and the next apply would create a second one.
		d.SetId(fmt.Sprintf("%d", resp.ID))
		return diag.Errorf("created waiting room %d could not be found during read-back", resp.ID)
	}

	return diags
}

// resourceMyrasecWaitingRoomRead ...
func resourceMyrasecWaitingRoomRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	waitingRoomID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing waiting room setting ID",
			Detail:   formatError(err),
		})
		return diags
	}

	waitingRoom, err := client.GetWaitingRoomContext(ctx, waitingRoomID)
	if err != nil {
		if isNotFoundError(err) {
			d.SetId("")
			return nil
		}
		var apiErr *myrasec.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode < http.StatusInternalServerError {
			return append(diags, waitingRoomReadError(err))
		}
		// The API answers the read of a waiting room whose domain was deleted with a server
		// error instead of the answer for an object that is gone. The waiting room counts as
		// gone only when no domain covers its subdomain any more: any other server error
		// stays an error and keeps the state.
		gone, lookupErr := domainOfSubdomainGone(ctx, client, storedString(d, "subdomain_name"))
		if lookupErr != nil || !gone {
			return append(diags, waitingRoomReadError(err))
		}
		d.SetId("")
		return append(diags, diag.Diagnostic{
			Severity: diag.Warning,
			Summary:  "Unable to find waiting room",
			Detail:   fmt.Sprintf("Unable to find waiting room with ID = [%d]: the domain of its subdomain no longer exists", waitingRoomID),
		})
	}

	setWaitingRoomData(d, waitingRoom)

	return diags
}

// resourceMyrasecWaitingRoomUpdate ...
func resourceMyrasecWaitingRoomUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	waitingRoomID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing waiting room ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Updating waiting room setting: %v", waitingRoomID)

	waitingroom, err := buildWaitingRoom(d, meta)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error building waiting room setting",
			Detail:   formatError(err),
		})
		return diags
	}

	// The state holds only the hash of the content, so a change that leaves the content alone
	// has none to send. The API refuses a write without content: send the content it holds.
	if waitingroom.Content == "" {
		current, err := client.GetWaitingRoom(waitingRoomID)
		if isNotFoundError(err) {
			return diag.Errorf("waiting room %d no longer exists, run terraform plan again", waitingRoomID)
		}
		if err != nil {
			diags = append(diags, diag.Diagnostic{
				Severity: diag.Error,
				Summary:  "Error fetching waiting room",
				Detail:   formatError(err),
			})
			return diags
		}
		waitingroom.Content = current.Content
	}
	content := waitingroom.Content

	creationLock.Lock() // Ensure only one resource is created at a time
	defer creationLock.Unlock()

	time.Sleep(10 * time.Millisecond) // Delay between creations

	waitingroom, err = client.UpdateWaitingRoom(waitingroom)
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error updating waiting room setting",
			Detail:   formatError(err),
		})
		return diags
	}

	// The answer to an update carries no content. The waiting room holds the one that was sent.
	waitingroom.Content = content
	setWaitingRoomData(d, waitingroom)

	return diags
}

// resourceMyrasecWaitingRoomDelete ...
func resourceMyrasecWaitingRoomDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	waitingRoomID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing waiting room ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting waiting room setting: %v", waitingRoomID)

	// The API takes the waiting room from the route. The stored values are not needed, so
	// one of them that cannot be read does not stand in the way of the destroy.
	_, err = client.DeleteWaitingRoom(&myrasec.WaitingRoom{ID: waitingRoomID})
	if err != nil {
		if isNotFoundError(err) {
			return diags
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error deleting waiting room setting",
			Detail:   formatError(err),
		})
		return diags
	}
	return diags
}

// resourceMyrasecWaitingRoomImport ...
func resourceMyrasecWaitingRoomImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {

	subDomainName, waitingRoomID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing waiting room ID: [%s]", err.Error())
	}

	waitingRoom, diags := findWaitingRoomForSubDomain(waitingRoomID, meta, subDomainName)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if waitingRoom == nil {
		return nil, fmt.Errorf("unable to find waiting room for subdomain [%s] with ID = [%d]", subDomainName, waitingRoomID)
	}

	d.SetId(strconv.Itoa(waitingRoomID))
	d.Set("waitingroom_id", waitingRoom.ID)
	d.Set("subdomain_name", waitingRoom.SubDomainName)

	return finishImport(ctx, d, meta, resourceMyrasecWaitingRoomRead)
}

// buildWaitingRoom ...
func buildWaitingRoom(d *schema.ResourceData, meta any) (*myrasec.WaitingRoom, error) {

	waitingroom := &myrasec.WaitingRoom{
		Name:           d.Get("name").(string),
		SubDomainName:  d.Get("subdomain_name").(string),
		VhostId:        d.Get("vhost_id").(int),
		MaxConcurrent:  d.Get("max_concurrent").(int),
		SessionTimeout: d.Get("session_timeout").(int),
		WaitRefresh:    d.Get("wait_refresh").(int),
		Content:        d.Get("content").(string),
	}

	if waitingroom.VhostId == 0 {
		client := meta.(*myrasec.API)

		params := map[string]string{
			"search":     waitingroom.SubDomainName,
			"filterType": "exact",
		}

		vhosts, err := client.ListAllSubdomains(params)
		if err != nil {
			return nil, fmt.Errorf("error fetching vhosts: %w", err)
		}

		if len(vhosts) == 1 {
			waitingroom.VhostId = vhosts[0].ID
		} else {
			return nil, errors.New("expected exactly one vhost, but got a different number")
		}
	}

	rawPaths := d.Get("paths").(*schema.Set)
	for _, sd := range rawPaths.List() {
		waitingroom.Paths = append(waitingroom.Paths, sd.(string))
	}

	if d.Get("waitingroom_id").(int) > 0 {
		waitingroom.ID = d.Get("waitingroom_id").(int)
	} else {
		id, err := strconv.Atoi(d.Id())
		if err == nil && id > 0 {
			waitingroom.ID = id
		}
	}

	created, err := types.ParseDate(d.Get("created").(string))
	if err != nil {
		return nil, err
	}
	waitingroom.Created = created

	modified, err := types.ParseDate(d.Get("modified").(string))
	if err != nil {
		return nil, err
	}
	waitingroom.Modified = modified

	return waitingroom, nil
}

// findWaitingRoomForSubDomain ...
func findWaitingRoomForSubDomain(waitingRoomID int, meta any, subDomainName string) (*myrasec.WaitingRoom, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{
		"subDomainName": subDomainName,
	}

	found, err := findInPages(params, func(row myrasec.WaitingRoom) int { return row.ID }, func(params map[string]string) ([]myrasec.WaitingRoom, error) {
		return client.ListWaitingRoomsForSubDomain(subDomainName, params)
	}, func(row myrasec.WaitingRoom) bool { return row.ID == waitingRoomID })
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading waiting rooms",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find waiting room",
		Detail:   fmt.Sprintf("Unable to find waiting room with ID = [%d]", waitingRoomID),
	})
	return nil, diags
}

// setWaitingRoomData ...
func setWaitingRoomData(d *schema.ResourceData, waitingRoom *myrasec.WaitingRoom) {
	d.SetId(strconv.Itoa(waitingRoom.ID))
	d.Set("waitingroom_id", waitingRoom.ID)
	d.Set("created", formatDateTime(waitingRoom.Created))
	d.Set("modified", formatDateTime(waitingRoom.Modified))
	d.Set("name", waitingRoom.Name)
	d.Set("vhost_id", waitingRoom.VhostId)
	d.Set("subdomain_name", waitingRoom.SubDomainName)
	d.Set("max_concurrent", waitingRoom.MaxConcurrent)
	d.Set("session_timeout", waitingRoom.SessionTimeout)
	d.Set("wait_refresh", waitingRoom.WaitRefresh)
	d.Set("paths", waitingRoom.Paths)
	d.Set("content", "")
	d.Set("content_hash", createContentHash(waitingRoom.Content))
}

func waitingRoomReadError(err error) diag.Diagnostic {
	return diag.Diagnostic{
		Severity: diag.Error,
		Summary:  "Error fetching waiting room",
		Detail:   formatError(err),
	}
}

// domainOfSubdomainGone reports whether no domain of the credentials covers the passed
// subdomain any more: neither the name itself nor one of its parent names is a domain. The
// domain list leaves deleted domains out. It does not depend on the DNS records of the
// subdomain, unlike the subdomain list, which only holds subdomains with an address record.
// A general domain name or an empty name never counts as gone.
func domainOfSubdomainGone(ctx context.Context, client *myrasec.API, subDomainName string) (bool, error) {
	name := myrasec.RemoveTrailingDot(subDomainName)
	if name == "" || myrasec.IsGeneralDomainName(subDomainName) {
		return false, nil
	}
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-1; i++ {
		domain, err := findDomainByExactName(ctx, client, strings.Join(labels[i:], "."))
		if err != nil {
			return false, err
		}
		if domain != nil {
			return false, nil
		}
	}
	return true, nil
}
