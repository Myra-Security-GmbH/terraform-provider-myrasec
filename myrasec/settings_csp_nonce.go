package myrasec

import (
	"fmt"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

const settingsCSPNonce = "csp_nonce"
const settingsCSPNoncePSK = "csp_nonce_psk"

func isCSPNonceSetting(name string) bool {
	return name == settingsCSPNonce || name == settingsCSPNoncePSK
}

func cspNonceSettingOmitted(d *schema.ResourceData, name string, clean bool) bool {
	if clean {
		return !d.Get("available_attributes").(*schema.Set).Contains(name)
	}
	if !d.GetRawConfig().GetAttr(name).IsNull() {
		return false
	}
	oldAttributes, _ := d.GetChange("available_attributes")
	return !oldAttributes.(*schema.Set).Contains(name)
}

func validateCSPNoncePSK(v any, k string) ([]string, []error) {
	value, ok := v.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected type of %s to be string", k)}
	}
	if err := myrasec.ValidateCSPNoncePSK(value); err != nil {
		return nil, []error{fmt.Errorf("%s: %w", k, err)}
	}
	return nil, nil
}
