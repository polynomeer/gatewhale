package policy

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// schemaJSON is an exact copy of specs/policy.schema.json (ADR013);
// TestEmbeddedSchemaMatchesSpec keeps the two identical.
//
//go:embed policy.schema.json
var schemaJSON []byte

const schemaURL = "https://gatewhale.example/schemas/policy-v1.json"

var policySchema = mustCompileSchema()

// noLoader refuses every schema reference outside the embedded document, so
// validation never reads a file or the network.
type noLoader struct{}

func (noLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("policy schema: loading %s is disabled", url)
}

func mustCompileSchema() *jsonschema.Schema {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaJSON))
	if err != nil {
		panic("policy schema: " + err.Error())
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(noLoader{})
	c.AssertFormat()
	if err := c.AddResource(schemaURL, doc); err != nil {
		panic("policy schema: " + err.Error())
	}
	s, err := c.Compile(schemaURL)
	if err != nil {
		panic("policy schema: " + err.Error())
	}
	return s
}

// validateSchema checks b against specs/policy.schema.json.
func validateSchema(b []byte) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if err := policySchema.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			return fmt.Errorf("schema: %s", violations(ve))
		}
		return errors.New("schema: invalid document")
	}
	return nil
}

// violations names where and which keyword failed, never the value: the
// library's messages quote values (a path with a query string, for
// example), and these errors reach API responses and audit records.
func violations(ve *jsonschema.ValidationError) string {
	var out []string
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			out = append(out, "/"+strings.Join(e.InstanceLocation, "/")+" fails "+strings.Join(e.ErrorKind.KeywordPath(), "/"))
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	if len(out) > 5 {
		out = append(out[:5], fmt.Sprintf("and %d more", len(out)-5))
	}
	return strings.Join(out, "; ")
}
