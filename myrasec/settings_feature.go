package myrasec

import (
	"fmt"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const settingsKeepImageMetadata = "keep_image_metadata"
const settingsCSPNoncePSK = "csp_nonce_psk"

// featureSettingsNote is the part of the description the feature settings share.
const featureSettingsNote = " Only available when the feature is enabled on the API, otherwise the API refuses the setting as an unknown attribute."

// featureSettingsSchema returns the settings of features that are not enabled on every API
// installation, for both settings resources. Where a feature is off, the API leaves its
// setting out of every answer and refuses a request that names it, also with the value null.
// Every other setting that is not configured is sent as null to restore inheritance. These
// are not: they are only sent when they are configured or when the level stores a value that
// has to be removed (see dropUnstoredFeatureResets and resetStoredFeatureSettings).
func featureSettingsSchema() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"authorization_caching": {
			Type:        schema.TypeBool,
			Required:    false,
			Optional:    true,
			Description: "Cache responses to requests with an Authorization header. The header is not part of the cache key, so a cached response is served to clients with other or no credentials. Enable it only if the response is the same for all users." + featureSettingsNote,
		},
		"csp_nonce": {
			Type:        schema.TypeBool,
			Required:    false,
			Optional:    true,
			Description: "Replace the placeholder (csp_nonce_psk) in the Content-Security-Policy header and in the body of text responses with a new random nonce on every delivery. Requires a csp_nonce_psk on this or an inherited level." + featureSettingsNote,
		},
		settingsCSPNoncePSK: {
			Sensitive:    true,
			Type:         schema.TypeString,
			Required:     false,
			Optional:     true,
			ValidateFunc: validateCSPNoncePSK,
			Description:  "The placeholder the origin sends instead of a nonce: \"!\", 8 to 126 characters of a-z, 0-9, \"_\", \",\" or \"-\", \"!\". Whoever knows it can make the CDN insert a valid nonce. The API returns it on read, so it is stored in the Terraform state." + featureSettingsNote,
		},
		"ignore_jsessionid_cookie": {
			Type:        schema.TypeBool,
			Required:    false,
			Optional:    true,
			Description: "Ignore the JSESSIONID cookie for caching and keep the Cache-Control headers of the origin. By default responses with a JSESSIONID cookie are not cached." + featureSettingsNote,
		},
		settingsKeepImageMetadata: {
			Type:     schema.TypeSet,
			Required: false,
			Optional: true,
			Elem: &schema.Schema{
				Type:         schema.TypeString,
				ValidateFunc: validation.StringInSlice(keepImageMetadataValues, false),
			},
			Description: "Image metadata types that image optimization keeps: exif, icc and xmp. Metadata that is not listed is removed. [] keeps no metadata, also when a parent level keeps some." + featureSettingsNote,
		},
	}
}

var keepImageMetadataValues = []string{"exif", "icc", "xmp"}

// dropUnstoredFeatureResets removes the feature settings the payload would reset although
// the level does not store them. The available_attributes of the prior state list what the
// last read found on the level, so a value that was stored is still reset. A create and an
// update that moves the resource to another level have no prior state of their level and
// are completed by resetStoredFeatureSettings.
func dropUnstoredFeatureResets(d *schema.ResourceData, payload map[string]any) {
	prior, _ := d.GetChange("available_attributes")
	stored, _ := prior.(*schema.Set)
	for name := range featureSettingsSchema() {
		value, sent := payload[name]
		if !sent || value != nil {
			continue
		}
		if stored == nil || !stored.Contains(name) {
			delete(payload, name)
		}
	}
}

// resetStoredFeatureSettings makes the payload reset exactly the feature settings the level
// stores and the configuration does not name. A create and an update that moves the resource
// to another level use it with the level they read before the write, so they replace these
// settings like all others.
func resetStoredFeatureSettings(payload map[string]any, level map[string]any) {
	for name := range featureSettingsSchema() {
		if value, sent := payload[name]; sent && value != nil {
			continue
		}
		if value, stored := level[name]; stored && value != nil {
			payload[name] = nil
		} else {
			delete(payload, name)
		}
	}
}

// settingsLevel returns the settings one level stores out of the answer of a settings read:
// "domain" of the subdomain settings, "settings" of the tag settings.
func settingsLevel(response any, key string) map[string]any {
	all, ok := response.(*map[string]any)
	if !ok || all == nil {
		return nil
	}
	level, _ := (*all)[key].(map[string]any)
	return level
}

// validateCSPNoncePSK checks the format of the placeholder at plan time. An empty string
// stands for no placeholder. The error never contains the value, the placeholder is sensitive.
func validateCSPNoncePSK(value any, key string) ([]string, []error) {
	psk, ok := value.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected %s to be a string", key)}
	}
	if psk == "" {
		return nil, nil
	}
	if err := myrasec.ValidateCSPNoncePSK(psk); err != nil {
		return nil, []error{fmt.Errorf("%s: %w", key, err)}
	}
	return nil, nil
}

// redactedCSPNoncePSK stands for the placeholder in the settings data sources. Their settings
// are a computed list and Terraform does not treat a value nested in one as sensitive.
func redactedCSPNoncePSK(psk *string) string {
	if psk == nil || *psk == "" {
		return ""
	}
	return redactedPrivateKey
}

// malformedSensitiveSetting reports a sensitive string setting the API sends in another
// shape. Such a value must not reach d.Set: the conversion error names the value and is
// written to the log.
func malformedSensitiveSetting(attribute *schema.Schema, value any) bool {
	if attribute == nil || !attribute.Sensitive || attribute.Type != schema.TypeString || value == nil {
		return false
	}
	_, isString := value.(string)
	return !isString
}
