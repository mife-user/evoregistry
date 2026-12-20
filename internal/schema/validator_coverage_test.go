package schema

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidatorKeywordsAndFormatsCoverage(t *testing.T) {
	// Boolean schemas
	if errs, err := Validate(true, map[string]any{"any": 1}); err != nil || len(errs) != 0 {
		t.Fatalf("bool true schema failed: errs=%v err=%v", errs, err)
	}
	if errs, err := Validate(false, 123); err != nil || len(errs) == 0 {
		t.Fatalf("bool false schema expected error: errs=%v err=%v", errs, err)
	}

	// Comprehensive Draft 2020-12 schema
	raw := map[string]any{
		"$defs": map[string]any{
			"tag": map[string]any{"type": "string", "minLength": 1, "maxLength": 10, "pattern": `^[a-z]+$`},
		},
		"type":                 "object",
		"required":             []any{"name", "count"},
		"minProperties":        2,
		"maxProperties":        12,
		"propertyNames":        map[string]any{"pattern": `^[a-zA-Z_][a-zA-Z0-9_]*$`},
		"additionalProperties": false,
		"dependentRequired": map[string]any{
			"city": []any{"zip"},
		},
		"patternProperties": map[string]any{
			"^x_": map[string]any{"type": "string"},
		},
		"properties": map[string]any{
			"name":  map[string]any{"type": []any{"string", "null"}, "minLength": 2, "maxLength": 20},
			"count": map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "exclusiveMinimum": -1, "exclusiveMaximum": 101, "multipleOf": 2},
			"ratio": map[string]any{"type": "number", "multipleOf": 0.25},
			"kind":  map[string]any{"const": "widget"},
			"mode":  map[string]any{"enum": []any{"a", "b", "c"}},
			"city":  map[string]any{"type": "string"},
			"zip":   map[string]any{"type": "string"},
			"tags": map[string]any{
				"type":        "array",
				"items":       map[string]any{"$ref": "#/$defs/tag"},
				"minItems":    1,
				"maxItems":    4,
				"uniqueItems": true,
				"contains":    map[string]any{"const": "core"},
				"minContains": 1,
				"maxContains": 2,
			},
			"tuple": map[string]any{
				"type":        "array",
				"prefixItems": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}},
				"items":       false,
			},
		},
		"allOf": []any{map[string]any{"type": "object"}},
		"anyOf": []any{map[string]any{"required": []any{"name"}}, map[string]any{"required": []any{"city"}}},
		"oneOf": []any{map[string]any{"properties": map[string]any{"count": map[string]any{"minimum": 0}}}, map[string]any{"properties": map[string]any{"count": map[string]any{"maximum": -5}}}},
		"not":   map[string]any{"required": []any{"forbidden"}},
		"if":    map[string]any{"properties": map[string]any{"mode": map[string]any{"const": "b"}}},
		"then":  map[string]any{"required": []any{"ratio"}},
		"else":  map[string]any{"properties": map[string]any{"count": map[string]any{"maximum": 50}}},
	}

	valid := map[string]any{
		"name":  "alpha",
		"count": 4,
		"ratio": 0.75,
		"kind":  "widget",
		"mode":  "b",
		"city":  "NY",
		"zip":   "10001",
		"tags":  []any{"core", "fast"},
		"tuple": []any{"k", 1},
		"x_ext": "ok",
	}
	sc, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if errs := sc.Validate(valid); len(errs) != 0 {
		t.Fatalf("expected valid instance, got: %s", FormatErrors(errs))
	}

	// Trigger violations across keywords
	invalid := map[string]any{
		"name":      "a",
		"count":     3,
		"ratio":     0.3,
		"kind":      "other",
		"mode":      "z",
		"city":      "NY",
		"tags":      []any{"dup", "dup", "BAD"},
		"tuple":     []any{123, "nope", "extra"},
		"x_ext":     42,
		"extraKey":  true,
		"bad-name!": 1,
		"forbidden": 1,
	}
	errs := sc.Validate(invalid)
	if len(errs) < 5 {
		t.Fatalf("expected many validation errors, got %d: %s", len(errs), FormatErrors(errs))
	}
	formatted := FormatErrors(errs)
	if !strings.Contains(formatted, "schema validation failed") {
		t.Fatalf("unexpected FormatErrors output: %s", formatted)
	}
	if FormatErrors(nil) != "" {
		t.Fatal("expected empty string for nil errors")
	}

	// Else branch failure
	elseBad := map[string]any{"name": "ok", "count": 60, "mode": "a"}
	if e := sc.Validate(elseBad); len(e) == 0 {
		t.Fatal("expected else branch validation failure")
	}

	// Formats coverage
	formats := map[string]struct {
		good string
		bad  string
	}{
		"email":     {"alice@example.com", "not-an-email"},
		"uri":       {"https://example.com/a?b=1", "://bad"},
		"date":      {"2026-12-20", "2026-99-99"},
		"date-time": {"2026-12-20T08:00:00Z", "not-a-datetime"},
		"uuid":      {"550e8400-e29b-41d4-a716-446655440000", "not-a-uuid"},
		"ipv4":      {"192.0.2.1", "999.999.1.1"},
		"ipv6":      {"2001:db8::1", "not-ipv6"},
		"hostname":  {"api.example.com", "-bad-.host"},
	}
	for fmtName, tc := range formats {
		s := map[string]any{"type": "string", "format": fmtName}
		if errs, err := Validate(s, tc.good); err != nil || len(errs) != 0 {
			t.Errorf("format %q good=%q failed: errs=%v err=%v", fmtName, tc.good, errs, err)
		}
		if errs, err := Validate(s, tc.bad); err != nil || len(errs) == 0 {
			t.Errorf("format %q bad=%q expected error, got errs=%v err=%v", fmtName, tc.bad, errs, err)
		}
	}

	// Cache eviction & invalid schema errors
	cache := NewCache(2)
	for i := 0; i < 4; i++ {
		if _, err := cache.Validate(fmt.Sprintf("k%d", i), map[string]any{"type": "string"}, "hi"); err != nil {
			t.Fatalf("cache.Validate failed: %v", err)
		}
	}
	if _, err := cache.Validate("bad_ref", map[string]any{"$ref": "#/$defs/nope"}, "hi"); err == nil {
		t.Fatal("expected unresolvable $ref error")
	}
	if _, err := Compile(map[string]any{"type": "string", "pattern": "["}); err == nil {
		t.Fatal("expected invalid regex error")
	}
	if _, err := Compile(map[string]any{"type": "bogus_type"}); err == nil {
		t.Fatal("expected invalid type error")
	}
	if _, err := Compile(map[string]any{"multipleOf": -1}); err == nil {
		t.Fatal("expected negative multipleOf error")
	}
}

func TestValidatorNumericSliceEqualityAndCloneHelpersCoverage(t *testing.T) {
	// isStrictArrayIndex
	for _, tc := range []struct {
		s   string
		idx int
		ok  bool
	}{
		{"0", 0, true},
		{"12", 12, true},
		{"", 0, false},
		{"01", 0, false},
		{"-1", 0, false},
		{"abc", 0, false},
	} {
		if got := isStrictArrayIndex(tc.s); got != tc.ok {
			t.Errorf("isStrictArrayIndex(%q) = %v, want %v", tc.s, got, tc.ok)
		}
	}

	// toFloat64 & toBigRat across all Go numeric types
	nums := []any{int(1), int8(2), int16(3), int32(4), int64(5), uint(6), uint8(7), uint16(8), uint32(9), uint64(10), float32(1.5), float64(2.5), "bad", nil}
	for _, n := range nums {
		_, _ = toFloat64(n)
		_, _ = toBigRat(n)
	}

	// asObjectMap & normalizeSlice
	if _, ok := asObjectMap(map[string]string{"a": "b"}); !ok {
		t.Error("expected map[string]string accepted by asObjectMap")
	}
	if _, ok := asObjectMap(nil); ok {
		t.Error("expected nil rejected by asObjectMap")
	}
	if _, ok := asObjectMap(123); ok {
		t.Error("expected int rejected by asObjectMap")
	}
	for _, sl := range []any{[]any{1}, []string{"a"}, []int{1, 2}, []float64{1.5}, []map[string]any{{"k": 1}}, []int64{3, 4}} {
		if out, ok := normalizeSlice(sl); !ok || len(out) == 0 {
			t.Errorf("normalizeSlice(%T) failed", sl)
		}
	}
	if _, ok := normalizeSlice("not-slice"); ok {
		t.Error("expected string rejected by normalizeSlice")
	}

	// jsonEqual & reflectEqualBounded across primitives, maps, slices, structs, pointers
	type s1 struct {
		A int
		B string
	}
	eqCases := []struct {
		a, b any
		want bool
	}{
		{1, 1.0, true},
		{"hi", "hi", true},
		{"hi", "bye", false},
		{[]int{1, 2}, []any{1.0, 2.0}, true},
		{[]string{"a", "b"}, []string{"a", "c"}, false},
		{map[string]any{"x": 1}, map[string]any{"x": 1.0}, true},
		{map[string]any{"x": 1}, map[string]any{"x": 2}, false},
		{s1{1, "a"}, s1{1, "a"}, true},
		{s1{1, "a"}, s1{2, "a"}, false},
		{&s1{1, "a"}, &s1{1, "a"}, false},
		{nil, nil, true},
		{[]bool{true}, []bool{true}, true},
		{[]bool{true}, []bool{false}, false},
		{[]float64{1.5}, []float64{1.5}, true},
		{map[string]string{"k": "v"}, map[string]string{"k": "v"}, true},
		{map[string]string{"k": "v"}, map[string]string{"k": "w"}, false},
		{[2]int{1, 2}, [2]int{1, 2}, true},
		{[2]int{1, 2}, [2]int{1, 3}, false},
	}
	for i, tc := range eqCases {
		if got := jsonEqual(tc.a, tc.b); got != tc.want {
			t.Errorf("case %d jsonEqual(%#v, %#v) = %v, want %v", i, tc.a, tc.b, got, tc.want)
		}
	}

	// cloneSchemaAnyValue across typed slices/maps
	steps := 0
	cloned, err := cloneSchemaAnyValue(map[string]any{
		"m":   map[string]string{"a": "b"},
		"sa":  []any{1, "x"},
		"ss":  []string{"a"},
		"si":  []int{1},
		"sf":  []float64{1.5},
		"sma": []map[string]any{{"k": "v"}},
		"nil": nil,
	}, 0, &steps, make(map[uintptr]bool))
	if err != nil || cloned == nil {
		t.Fatalf("expected non-nil cloned schema value, err=%v", err)
	}

	// NewCache with <= 0 uses default size
	c := NewCache(0)
	if c == nil || c.maxSize <= 0 {
		t.Fatal("expected positive default maxSize in NewCache(0)")
	}
}
