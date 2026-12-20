package schema

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func decodeJSONUseNumber(data []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, false
	}
	return v, true
}

func FuzzSchemaValidate(f *testing.F) {
	seeds := [][2]string{
		{`{"type":"object","required":["a"],"properties":{"a":{"type":"integer","minimum":1,"maximum":10}},"additionalProperties":false}`, `{"a":5}`},
		{`{"type":"array","items":{"type":"string","minLength":1},"uniqueItems":true}`, `["x","y","x"]`},
		{`{"anyOf":[{"type":"string","format":"email"},{"type":"number","multipleOf":0.1}]}`, `1e999999999`},
		{`{"oneOf":[{"const":1},{"const":2}],"not":{"const":3}}`, `1`},
		{`{"if":{"properties":{"k":{"const":"a"}}},"then":{"required":["x"]},"else":{"required":["y"]}}`, `{"k":"a","x":1}`},
		{`{"$defs":{"node":{"type":"object","properties":{"next":{"$ref":"#/$defs/node"}}}},"$ref":"#/$defs/node"}`, `{"next":{"next":{}}}`},
		{`{"patternProperties":{"^x-":{"type":"string"}},"propertyNames":{"minLength":2},"dependentRequired":{"a":["b"]}}`, `{"x-ok":"v","a":1}`},
		{`{"enum":[null,true,1,"s",{"a":[1,2]}]}`, `{"a":[1,2]}`},
		{strings.Repeat(`{"properties":{"a":`, 80) + `{"type":"string"}` + strings.Repeat(`}}`, 80), `{"a":{}}`},
		{`{"type":"string","format":"uri"}`, `"https://example.com/a?b=1"`},
		{`true`, `{"anything":1}`},
		{`false`, `{"anything":1}`},
	}
	for _, s := range seeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}

	formats := []string{"email", "uri", "date-time", "date", "time", "ipv4", "ipv6", "uuid", "hostname"}

	f.Fuzz(func(t *testing.T, schemaJSON []byte, instanceJSON []byte) {
		if len(schemaJSON) > 32*1024 || len(instanceJSON) > 32*1024 {
			return
		}
		start := time.Now()

		if len(instanceJSON) <= 512 {
			s := string(instanceJSON)
			_ = isSafeJSONNumberForBigRat(s)
			for _, fn := range formats {
				_ = validateFormat(fn, s)
			}
		}

		rawSchema, okS := decodeJSONUseNumber(schemaJSON)
		rawInst, okI := decodeJSONUseNumber(instanceJSON)
		if okS {
			if sc, err := Compile(rawSchema); err == nil && okI {
				errs := sc.Validate(rawInst)
				_ = FormatErrors(errs)
			}
		}

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("FuzzSchemaValidate exceeded time budget (%v) on lens=%d,%d", elapsed, len(schemaJSON), len(instanceJSON))
		}
	})
}
