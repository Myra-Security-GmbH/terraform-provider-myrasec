package myrasec

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceMyrasecApiKey ...
func resourceMyrasecApiKey() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceMyrasecApiKeyCreate,
		ReadContext:   resourceMyrasecApiKeyRead,
		DeleteContext: resourceMyrasecApiKeyDelete,
		Importer: &schema.ResourceImporter{
			StateContext: resourceMyrasecApiKeyImport,
		},
		Schema: map[string]*schema.Schema{
			"key_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the API key.",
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
			// The API has no call that changes an API key, so another name is another key.
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The name of the API key. A change replaces the API key.",
			},
			"key": {
				Type:        schema.TypeString,
				Computed:    true,
				Sensitive:   true,
				Description: "The API key.",
			},
			"secret": {
				Type:        schema.TypeString,
				Computed:    true,
				Sensitive:   true,
				Description: "The secret part of the API key.",
			},
		},
		Timeouts: &schema.ResourceTimeout{
			Create: schema.DefaultTimeout(writeOperationTimeout),
			// No update exists. The timeout stays: without it a configuration that sets it is refused.
			Update: schema.DefaultTimeout(writeOperationTimeout),
		},
	}
}

// resourceMyrasecApiKeyCreate ...
func resourceMyrasecApiKeyCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	key, err := client.CreateApiKeyContext(untiedWrite(ctx), &myrasec.APIKey{Name: d.Get("name").(string)})
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error creating API key",
			Detail:   formatError(err),
		})
		return diags
	}
	if key.ID <= 0 {
		return diag.Errorf("API returned an API key without a positive ID")
	}

	d.SetId(fmt.Sprintf("%d", key.ID))
	setApiKeyData(d, key)
	return diags
}

// resourceMyrasecApiKeyRead ...
func resourceMyrasecApiKeyRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics
	var key *myrasec.APIKey

	keyID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing API key ID",
			Detail:   formatError(err),
		})
		return diags
	}

	key, diags = findApiKey(keyID, meta)

	if diags.HasError() {
		return diags
	}

	if key == nil {
		d.SetId("")
		return diags
	}

	setApiKeyData(d, key)

	return diags
}

// resourceMyrasecApiKeyDelete ...
func resourceMyrasecApiKeyDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*myrasec.API)

	var diags diag.Diagnostics

	keyID, err := strconv.Atoi(d.Id())
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error parsing API key ID",
			Detail:   formatError(err),
		})
		return diags
	}

	log.Printf("[INFO] Deleting API key: %v", keyID)

	// The route of the delete carries the user of the credentials, the client asks for that
	// user inside the call. Asked for here first, an error of that request is reported as
	// what it is and never read as an answer about the key.
	if _, err := client.MeContext(ctx); err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading the user of the API key",
			Detail:   formatError(err),
		})
		return diags
	}

	// The API takes the key from the route. The body carries the ID only, neither the key
	// nor its secret.
	_, err = client.DeleteApiKeyContext(ctx, &myrasec.APIKey{ID: keyID})
	if err == nil {
		return diags
	}

	// The API answers the delete of a key it does not find with a 403, with the "does not
	// exist" message or without a body. It answers a delete it does not allow with a 403 as
	// well. The key only counts as deleted when the list of the keys answers and does not
	// hold it.
	var apiErr *myrasec.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
		listed, listErr := findInPages(map[string]string{}, func(row myrasec.APIKey) int { return row.ID }, func(params map[string]string) ([]myrasec.APIKey, error) {
			return client.ListApiKeysContext(ctx, params)
		}, func(row myrasec.APIKey) bool { return row.ID == keyID })
		if listErr == nil && listed == nil {
			return diags
		}
		if listErr != nil {
			err = fmt.Errorf("%w\nChecking whether the API key still exists also failed: %v", err, listErr)
		}
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Error,
		Summary:  "Error deleting API key",
		Detail:   formatError(err),
	})
	return diags
}

// resourceMyrasecApiKeyImport ...
func resourceMyrasecApiKeyImport(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
	name, keyID, err := parseResourceServiceID(d.Id())
	if err != nil {
		return nil, fmt.Errorf("error parsing API key ID: [%s]", err.Error())
	}

	key, diags := findApiKey(keyID, meta)
	if diags.HasError() {
		return nil, diagnosticsError(diags)
	}
	if key == nil {
		return nil, fmt.Errorf("unable to find API key with ID = [%d]", keyID)
	}

	d.SetId(strconv.Itoa(keyID))
	if err := d.Set("key_id", key.ID); err != nil {
		return nil, err
	}
	if err := d.Set("name", name); err != nil {
		return nil, err
	}
	return finishImport(ctx, d, meta, resourceMyrasecApiKeyRead)
}

// findApiKey ...
func findApiKey(keyID int, meta any) (*myrasec.APIKey, diag.Diagnostics) {
	var diags diag.Diagnostics

	client := meta.(*myrasec.API)

	params := map[string]string{}

	found, err := findInPages(params, func(row myrasec.APIKey) int { return row.ID }, client.ListApiKeys, func(row myrasec.APIKey) bool { return row.ID == keyID })
	if err != nil {
		// The keys are listed for the user of the credentials, who exists as long as the
		// credentials work. "does not exist" is no answer about the key here: it comes from
		// a route the API does not know and stays an error like every other one.
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Error loading API keys",
			Detail:   formatError(err),
		})
		return nil, diags
	}

	if found != nil {
		return found, diags
	}

	diags = append(diags, diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  "Unable to find API key",
		Detail:   fmt.Sprintf("Unable to find API key with ID = [%d]", keyID),
	})
	return nil, diags
}

// setApiKeyData ...
func setApiKeyData(d *schema.ResourceData, key *myrasec.APIKey) {
	d.SetId(strconv.Itoa(key.ID))
	d.Set("key_id", key.ID)
	d.Set("created", formatDateTime(key.Created))
	d.Set("modified", formatDateTime(key.Modified))
	d.Set("name", key.Name)
	d.Set("key", key.Key)
	// The API returns the secret only in the create response, a read must not overwrite
	// the stored value with an empty string.
	if key.Secret != "" {
		d.Set("secret", key.Secret)
	}
}
