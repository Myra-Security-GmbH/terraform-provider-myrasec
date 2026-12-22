package myrasec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

func resourceMyrasecApiToken() *schema.Resource {
	return &schema.Resource{
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			Read:   schema.DefaultTimeout(30 * time.Second),
			Update: schema.DefaultTimeout(writeOperationTimeout),
			Delete: schema.DefaultTimeout(writeOperationTimeout),
		},
		CreateContext: resourceMyrasecApiTokenCreate,
		ReadContext:   resourceMyrasecApiTokenRead,
		UpdateContext: resourceMyrasecApiTokenUpdate,
		DeleteContext: resourceMyrasecApiTokenDelete,
		Importer:      &schema.ResourceImporter{StateContext: resourceMyrasecApiTokenImport},
		Schema: map[string]*schema.Schema{
			"token_id": {
				Description: "ID of the API token.",
				Type:        schema.TypeInt,
				Computed:    true,
			},
			"user_id": {
				Description: "ID of the user the API token belongs to.",
				Type:        schema.TypeInt,
				Computed:    true,
			},
			"name": {
				Description:  "Name of the API token.",
				Type:         schema.TypeString,
				Required:     true,
				ValidateFunc: validation.StringIsNotWhiteSpace,
			},
			"enabled": {
				Description: "Whether the API token can be used for authentication.",
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
			},
			"expiry_date": {
				Description:      "Point in time after which the API token is rejected. Omit it for a token that does not expire.",
				Type:             schema.TypeString,
				Optional:         true,
				ValidateFunc:     validateDateTime,
				DiffSuppressFunc: suppressEquivalentDateTime,
			},
			"token": {
				Description: "The bearer token. The API returns it only when the token is created.",
				Type:        schema.TypeString,
				Computed:    true,
				Sensitive:   true,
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
		},
	}
}

func resourceMyrasecApiTokenCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	token, err := buildApiToken(d)
	if err != nil {
		return diag.FromErr(err)
	}

	// The token is created for the authenticated user. The owner is loaded first, so a
	// failure leaves no token behind.
	owner, err := currentUserID(ctx, client)
	if err != nil {
		return diag.FromErr(err)
	}

	created, err := client.CreateApiTokenContext(ctx, token)
	if err != nil {
		return diag.FromErr(fmt.Errorf("creating API token: %w", err))
	}
	if created == nil || created.ID <= 0 {
		return diag.Errorf("API returned an API token without a positive ID")
	}

	d.SetId(strconv.Itoa(created.ID))
	if err := d.Set("user_id", owner); err != nil {
		return diag.FromErr(err)
	}
	if err := setApiTokenData(d, created); err != nil {
		return diag.FromErr(err)
	}
	if created.Token == "" {
		// The token string cannot be read later. Failing with the ID set marks the resource as
		// tainted, so the unusable token is replaced on the next apply.
		return diag.Errorf("API created API token %d but did not return the token string", created.ID)
	}
	return nil
}

func resourceMyrasecApiTokenRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return diag.FromErr(err)
	}

	client := meta.(*myrasec.API)

	token, err := findApiToken(ctx, client, ids[0])
	if err != nil {
		return diag.FromErr(err)
	}
	if token == nil {
		if err := requireApiTokenOwner(ctx, client, d, ids[0]); err != nil {
			return diag.FromErr(err)
		}
		d.SetId("")
		return nil
	}
	if d.Get("user_id").(int) == 0 {
		// The list only holds the tokens of the authenticated user, a listed token is theirs.
		owner, err := currentUserID(ctx, client)
		if err != nil {
			return diag.FromErr(err)
		}
		if err := d.Set("user_id", owner); err != nil {
			return diag.FromErr(err)
		}
	}
	return diag.FromErr(setApiTokenData(d, token))
}

// apiTokenUpdateAttempts limits how often an update is repeated for a token that is used
// while it is updated.
const apiTokenUpdateAttempts = 5

func resourceMyrasecApiTokenUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return diag.FromErr(err)
	}

	token, err := buildApiToken(d)
	if err != nil {
		return diag.FromErr(err)
	}

	// Without d.Partial a failed update would store the planned values as the new state.
	d.Partial(true)

	// Every authentication with the token moves its version, so the one from the last
	// refresh is stale for any token in use and the update has to send the current one.
	// With it the API no longer notices a change made since that refresh, so the token is
	// compared with the state here: the update must not undo an edit the plan never saw.
	//
	// The token can be used again between reading the version and the update, which the API
	// answers like an edit. Such an update is repeated with the version and the comparison
	// of that moment.
	//
	// A list cached earlier in the same run holds an outdated version and would cost the
	// first attempt, so the cache is emptied first.
	client.PruneCache()
	for attempt := 1; ; attempt++ {
		current, err := findApiToken(ctx, client, ids[0])
		if err != nil {
			return diag.FromErr(err)
		}
		if current == nil {
			if err := requireApiTokenOwner(ctx, client, d, ids[0]); err != nil {
				return diag.FromErr(err)
			}
			return diag.Errorf("API token %d no longer exists", ids[0])
		}
		if changed := apiTokenChanges(d, current); len(changed) > 0 {
			return diag.Errorf("API token %d was changed outside of Terraform since the last refresh (%s), run terraform plan again", ids[0], strings.Join(changed, ", "))
		}
		token.ID = current.ID
		token.Modified = current.Modified

		_, err = client.UpdateApiTokenContext(ctx, token)
		if err == nil {
			break
		}
		if !isStaleVersionError(err) {
			return diag.FromErr(fmt.Errorf("updating API token %d: %w", ids[0], err))
		}
		if attempt == apiTokenUpdateAttempts {
			return diag.FromErr(fmt.Errorf("updating API token %d: the token changed during each of %d attempts (in use or edited elsewhere), run terraform plan and apply again: %w", ids[0], attempt, err))
		}
	}

	d.Partial(false)
	return resourceMyrasecApiTokenRead(ctx, d, meta)
}

func resourceMyrasecApiTokenDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	ids, err := parseCompositeIntID(d.Id(), 1)
	if err != nil {
		return diag.FromErr(err)
	}

	client := meta.(*myrasec.API)

	_, err = client.DeleteApiTokenContext(ctx, &myrasec.APIToken{ID: ids[0]})
	if err != nil && !isNotFoundError(err) {
		err = fmt.Errorf("deleting API token %d: %w", ids[0], err)

		var apiErr *myrasec.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
			return diag.FromErr(err)
		}

		// A 403 without the not-found violation is the answer for the token of another user.
		// The token only counts as deleted when its owner no longer has it.
		listed, listErr := findApiToken(ctx, client, ids[0])
		if listErr != nil {
			return diag.FromErr(fmt.Errorf("%w\nChecking whether the API token still exists also failed: %v", err, listErr))
		}
		if listed != nil {
			return diag.FromErr(err)
		}
		if err := requireApiTokenOwner(ctx, client, d, ids[0]); err != nil {
			return diag.FromErr(err)
		}
	}
	d.SetId("")
	return nil
}

func resourceMyrasecApiTokenImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	id, err := parseApiTokenImportID(d.Id())
	if err != nil {
		return nil, err
	}

	d.SetId(strconv.Itoa(id))
	return finishImport(ctx, d, meta, resourceMyrasecApiTokenRead)
}

// parseApiTokenImportID returns the token ID of an import ID in the format <name>:<token_id>.
// The name of a token may contain colons, so the ID is the part after the last colon.
func parseApiTokenImportID(importID string) (int, error) {
	separator := strings.LastIndex(importID, ":")
	if separator <= 0 {
		return 0, fmt.Errorf("unexpected format of ID (%s), expected name:ID", importID)
	}

	id, err := strconv.Atoi(importID[separator+1:])
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("the part after the last colon of the ID (%s) is not a positive API token ID", importID)
	}

	return id, nil
}

// buildApiToken returns the writable attributes of the configured API token.
func buildApiToken(d *schema.ResourceData) (*myrasec.APIToken, error) {
	expiryDate, err := parseDateTime(d.Get("expiry_date").(string))
	if err != nil {
		return nil, err
	}

	return &myrasec.APIToken{
		Name:       d.Get("name").(string),
		Enabled:    d.Get("enabled").(bool),
		ExpiryDate: expiryDate,
	}, nil
}

// listApiTokens returns the API tokens of the authenticated user. The API has no route to
// load a single token.
func listApiTokens(ctx context.Context, client *myrasec.API, params map[string]string) ([]myrasec.APIToken, error) {
	tokens, err := listAccessPages(ctx, params, client.ListApiTokensContext, func(t myrasec.APIToken) int { return t.ID })
	if err != nil {
		return nil, fmt.Errorf("loading API tokens: %w", err)
	}
	return tokens, nil
}

// findApiToken returns the API token with the passed ID, nil when the user has none.
func findApiToken(ctx context.Context, client *myrasec.API, id int) (*myrasec.APIToken, error) {
	token, err := findAccessRow(ctx, map[string]string{}, client.ListApiTokensContext, func(t myrasec.APIToken) int { return t.ID }, func(t myrasec.APIToken) bool { return t.ID == id })
	if err != nil {
		return nil, fmt.Errorf("loading API tokens: %w", err)
	}
	return token, nil
}

// currentUserID returns the ID of the user the provider is authenticated as.
func currentUserID(ctx context.Context, client *myrasec.API) (int, error) {
	user, err := client.MeContext(ctx)
	if err != nil {
		return 0, fmt.Errorf("loading the authenticated user: %w", err)
	}
	if user == nil || user.ID <= 0 {
		return 0, errors.New("API returned the authenticated user without a positive ID")
	}
	return user.ID, nil
}

// requireApiTokenOwner fails when the API token in the state belongs to another user than the
// authenticated one. The API lists and changes only the tokens of the calling user, so with
// the credentials of another user a token that still exists looks like a deleted one. A state
// without an owner cannot be checked.
func requireApiTokenOwner(ctx context.Context, client *myrasec.API, d *schema.ResourceData, id int) error {
	owner := d.Get("user_id").(int)
	if owner == 0 {
		return nil
	}

	current, err := currentUserID(ctx, client)
	if err != nil {
		return err
	}
	if current != owner {
		return fmt.Errorf("API token %d belongs to user %d, the provider is authenticated as user %d: an API token can only be managed with the credentials of its owner. Authenticate as the owner or remove the resource from the state when the token is no longer managed here", id, owner, current)
	}
	return nil
}

// apiTokenChanges returns the writable attributes whose value at the API differs from the
// state the plan was made from.
func apiTokenChanges(d *schema.ResourceData, current *myrasec.APIToken) []string {
	var changed []string

	if name, _ := d.GetChange("name"); name.(string) != current.Name {
		changed = append(changed, "name")
	}
	if enabled, _ := d.GetChange("enabled"); enabled.(bool) != current.Enabled {
		changed = append(changed, "enabled")
	}
	expiryDate, _ := d.GetChange("expiry_date")
	if known, now := expiryDate.(string), formatDateTime(current.ExpiryDate); known != now && !suppressEquivalentDateTime("expiry_date", known, now, d) {
		changed = append(changed, "expiry_date")
	}

	return changed
}

func setApiTokenData(d *schema.ResourceData, token *myrasec.APIToken) error {
	values := map[string]any{
		"token_id":    token.ID,
		"name":        token.Name,
		"enabled":     token.Enabled,
		"expiry_date": formatDateTime(token.ExpiryDate),
		"created":     formatDateTime(token.Created),
		"modified":    formatDateTime(token.Modified),
	}
	// The API returns the token string only in the create response, a read must not
	// overwrite the stored value with an empty string.
	if token.Token != "" {
		values["token"] = token.Token
	}
	return setAccessData(d, values)
}
