package myrasec

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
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
		validate := func(psk string) []string {
			config := map[string]any{"csp_nonce_psk": psk}
			for name, value := range v.base {
				config[name] = value
			}
			messages := []string{}
			for _, diagnostic := range r.Validate(terraform.NewResourceConfigRaw(config)) {
				messages = append(messages, diagnostic.Summary+" "+diagnostic.Detail)
			}
			return messages
		}
		for _, vector := range vectors.Valid {
			if messages := validate(vector.Value); len(messages) > 0 {
				t.Errorf("%s: valid placeholder (%s) refused: %v", v.name, vector.Reason, messages)
			}
		}
		for _, vector := range vectors.Invalid {
			messages := validate(vector.Value)
			if vector.Value == "" {
				if len(messages) > 0 {
					t.Errorf("%s: the empty string stands for no placeholder but is refused: %v", v.name, messages)
				}
				continue
			}
			if len(messages) == 0 {
				t.Errorf("%s: invalid placeholder (%s) accepted", v.name, vector.Reason)
				continue
			}
			inner := strings.Trim(vector.Value, "!")
			for _, message := range messages {
				if !strings.Contains(message, "csp_nonce_psk") {
					t.Errorf("%s: the error for an invalid placeholder (%s) does not name the attribute: %s", v.name, vector.Reason, message)
				}
				if strings.Contains(message, vector.Value) || (len(inner) >= 8 && strings.Contains(message, inner)) {
					t.Errorf("%s: the error for an invalid placeholder (%s) contains the value", v.name, vector.Reason)
				}
			}
		}
	}
}
