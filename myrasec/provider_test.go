package myrasec

import (
	"context"
	"math/big"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// TestProviderInternalValidate runs the schema validation the SDK performs before the
// first plan. A defect here breaks every user of the provider, so it has to fail in CI.
func TestProviderInternalValidate(t *testing.T) {
	if err := Provider().InternalValidate(); err != nil {
		t.Fatalf("provider schema is invalid: %v", err)
	}
}

// TestGeneratedConfigOmitsReadOnlyAttributes covers the configuration that
// `terraform plan -generate-config-out` writes for an imported resource. Since
// Terraform 1.14 the SDK builds it from the imported state. The validation refuses
// "id" and every read-only attribute in a configuration, so a generated file that
// holds one of them has to be corrected by hand before the next plan.
//
// terraform-plugin-sdk 2.41.1 fails here: it keeps "id" for every resource and
// "parents" for the permission resources.
func TestGeneratedConfigOmitsReadOnlyAttributes(t *testing.T) {
	ctx := context.Background()
	server := schema.NewGRPCProviderServer(Provider())

	schemas, err := server.GetProviderSchema(ctx, &tfprotov5.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("reading the provider schema failed: %v", err)
	}
	if len(schemas.ResourceSchemas) == 0 {
		t.Fatal("the provider schema holds no resources")
	}

	for name, resourceSchema := range schemas.ResourceSchemas {
		t.Run(name, func(t *testing.T) {
			typ := resourceSchema.ValueType()

			// A state with a value in every attribute, as after an import
			state, err := tfprotov5.NewDynamicValue(typ, sampleValue(typ))
			if err != nil {
				t.Fatalf("building the state failed: %v", err)
			}

			resp, err := server.GenerateResourceConfig(ctx, &tfprotov5.GenerateResourceConfigRequest{
				TypeName: name,
				State:    &state,
			})
			if err != nil {
				t.Fatalf("generating the configuration failed: %v", err)
			}
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov5.DiagnosticSeverityError {
					t.Fatalf("generating the configuration failed: %s: %s", d.Summary, d.Detail)
				}
			}

			config, err := resp.Config.Unmarshal(typ)
			if err != nil {
				t.Fatalf("reading the generated configuration failed: %v", err)
			}
			set, checked, err := readOnlyValues(resourceSchema.Block, config, "")
			if err != nil {
				t.Fatalf("reading the generated configuration failed: %v", err)
			}
			if checked == 0 {
				t.Fatal("the resource schema holds neither an id nor a read-only attribute")
			}
			for _, name := range set {
				t.Errorf("the generated configuration sets %q, which the validation refuses", name)
			}
		})
	}
}

// readOnlyValues returns the names of the attributes that hold a value in the given
// configuration although the validation refuses one there: the "id" of the resource
// and every read-only attribute, those of nested blocks included. The second result
// is the number of attributes it looked at.
func readOnlyValues(block *tfprotov5.SchemaBlock, config tftypes.Value, prefix string) ([]string, int, error) {
	if config.IsNull() {
		return nil, 0, nil
	}
	var attributes map[string]tftypes.Value
	if err := config.As(&attributes); err != nil {
		return nil, 0, err
	}

	var set []string
	checked := 0
	for _, attribute := range block.Attributes {
		readOnly := attribute.Computed && !attribute.Optional
		resourceID := prefix == "" && attribute.Name == "id"
		if !readOnly && !resourceID {
			continue
		}
		checked++
		if !attributes[attribute.Name].IsNull() {
			set = append(set, prefix+attribute.Name)
		}
	}

	for _, nested := range block.BlockTypes {
		elements, err := blockElements(attributes[nested.TypeName])
		if err != nil {
			return nil, 0, err
		}
		for _, element := range elements {
			nestedSet, nestedChecked, err := readOnlyValues(nested.Block, element, prefix+nested.TypeName+".")
			if err != nil {
				return nil, 0, err
			}
			set = append(set, nestedSet...)
			checked += nestedChecked
		}
	}

	return set, checked, nil
}

// blockElements returns the objects of a nested block: the elements of a list, set or
// map block, the object itself for a single block.
func blockElements(value tftypes.Value) ([]tftypes.Value, error) {
	if value.IsNull() {
		return nil, nil
	}

	switch value.Type().(type) {
	case tftypes.List, tftypes.Set:
		var elements []tftypes.Value
		if err := value.As(&elements); err != nil {
			return nil, err
		}
		return elements, nil
	case tftypes.Map:
		var entries map[string]tftypes.Value
		if err := value.As(&entries); err != nil {
			return nil, err
		}
		elements := make([]tftypes.Value, 0, len(entries))
		for _, element := range entries {
			elements = append(elements, element)
		}
		return elements, nil
	}

	return []tftypes.Value{value}, nil
}

// sampleValue returns a value of the given type with nothing left null.
func sampleValue(typ tftypes.Type) tftypes.Value {
	switch t := typ.(type) {
	case tftypes.Object:
		attributes := make(map[string]tftypes.Value, len(t.AttributeTypes))
		for name, attributeType := range t.AttributeTypes {
			attributes[name] = sampleValue(attributeType)
		}
		return tftypes.NewValue(t, attributes)
	case tftypes.List:
		return tftypes.NewValue(t, []tftypes.Value{sampleValue(t.ElementType)})
	case tftypes.Set:
		return tftypes.NewValue(t, []tftypes.Value{sampleValue(t.ElementType)})
	case tftypes.Map:
		return tftypes.NewValue(t, map[string]tftypes.Value{"key": sampleValue(t.ElementType)})
	}

	switch {
	case typ.Is(tftypes.String):
		return tftypes.NewValue(typ, "1")
	case typ.Is(tftypes.Number):
		return tftypes.NewValue(typ, big.NewFloat(1))
	case typ.Is(tftypes.Bool):
		return tftypes.NewValue(typ, true)
	}

	return tftypes.NewValue(typ, nil)
}
