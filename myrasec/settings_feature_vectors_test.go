package myrasec

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

type cspNoncePSKVector struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

type cspNoncePSKVectors struct {
	Pattern string              `json:"pattern"`
	Valid   []cspNoncePSKVector `json:"valid"`
	Invalid []cspNoncePSKVector `json:"invalid"`
}

func loadCSPNoncePSKVectors(t *testing.T) cspNoncePSKVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/csp-nonce-psk-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors cspNoncePSKVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Valid) == 0 || len(vectors.Invalid) == 0 {
		t.Fatal("the vectors file has no valid or no invalid placeholders")
	}
	return vectors
}

func TestFeatureSettingsCSPNoncePSKVectors(t *testing.T) {
	vectors := loadCSPNoncePSKVectors(t)
	if vectors.Pattern != myrasec.CSPNoncePSKPattern {
		t.Fatalf("vectors pattern %q differs from the SDK pattern %q", vectors.Pattern, myrasec.CSPNoncePSKPattern)
	}
	for _, v := range featureSettingsVariants() {
		r := v.resource()
		validate := func(psk string) diag.Diagnostics {
			config := map[string]any{"csp_nonce_psk": psk}
			for name, value := range v.base {
				config[name] = value
			}
			return r.Validate(terraform.NewResourceConfigRaw(config))
		}
		for _, vector := range vectors.Valid {
			if diags := validate(vector.Value); len(diags) > 0 {
				t.Errorf("%s: valid placeholder (%s) refused: %v", v.name, vector.Reason, diags)
			}
		}
		for _, vector := range vectors.Invalid {
			diags := validate(vector.Value)
			if vector.Value == "" {
				if len(diags) > 0 {
					t.Errorf("%s: the empty string stands for no placeholder but is refused: %v", v.name, diags)
				}
				continue
			}
			if !diags.HasError() {
				t.Errorf("%s: invalid placeholder (%s) does not fail validation", v.name, vector.Reason)
				continue
			}
			namesAttribute := false
			inner := strings.Trim(vector.Value, "!")
			for _, diagnostic := range diags {
				message := diagnostic.Summary + " " + diagnostic.Detail
				if diagnostic.Severity == diag.Error && strings.Contains(message, "csp_nonce_psk") {
					namesAttribute = true
				}
				if strings.Contains(message, vector.Value) || (inner != "" && strings.Contains(message, inner)) {
					t.Errorf("%s: the error for an invalid placeholder (%s) contains the value", v.name, vector.Reason)
				}
			}
			if !namesAttribute {
				t.Errorf("%s: no error for an invalid placeholder (%s) names csp_nonce_psk: %v", v.name, vector.Reason, diags)
			}
		}
	}
}
