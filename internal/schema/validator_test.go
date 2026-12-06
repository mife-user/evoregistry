package schema

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestDraft202012CoreKeywordsRefsFormatsAndGoTypes(t *testing.T) {
	rawSchema := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$defs": map[string]any{
			"PositiveInt": map[string]any{
				"type":             "integer",
				"minimum":          1,
				"exclusiveMaximum": 1000,
			},
			"Tag": map[string]any{
				"type":      "string",
				"minLength": 2,
				"maxLength": 12,
				"pattern":   `^[a-z0-9_-]+$`,
			},
			"Node": map[string]any{
				"type":     "object",
				"required": []string{"label"},
				"properties": map[string]any{
					"label": map[string]any{"type": "string"},
					"child": map[string]any{"$ref": "#/$defs/Node"},
				},
				"additionalProperties": false,
			},
		},
		"type":                 "object",
		"required":             []string{"id", "count", "ratio", "email", "tags", "tuple", "tree", "meta"},
		"minProperties":        8,
		"maxProperties":        12,
		"additionalProperties": false,
		"propertyNames": map[string]any{
			"pattern": `^[a-z_][a-z0-9_]*$`,
		},
		"dependentRequired": map[string]any{
			"callback_url": []string{"auth_token"},
		},
		"properties": map[string]any{
			"id":    map[string]any{"type": "string", "format": "uuid"},
			"count": map[string]any{"$ref": "#/$defs/PositiveInt"},
			"ratio": map[string]any{"type": "number", "multipleOf": 0.1, "minimum": 0.0, "maximum": 1.0},
			"email": map[string]any{"type": "string", "format": "email"},
			"tags": map[string]any{
				"type":        "array",
				"items":       map[string]any{"$ref": "#/$defs/Tag"},
				"minItems":    1,
				"maxItems":    4,
				"uniqueItems": true,
				"contains":    map[string]any{"const": "core"},
				"minContains": 1,
				"maxContains": 2,
			},
			"tuple": map[string]any{
				"type": "array",
				"prefixItems": []any{
					map[string]any{"type": "string", "format": "ipv4"},
					map[string]any{"type": "integer"},
				},
				"items": map[string]any{"type": "boolean"},
			},
			"tree": map[string]any{"$ref": "#/$defs/Node"},
			"meta": map[string]any{
				"type": "object",
				"patternProperties": map[string]any{
					`^x_`: map[string]any{"type": []string{"string", "integer"}},
				},
				"additionalProperties": false,
			},
			"callback_url": map[string]any{"type": "string", "format": "uri"},
			"auth_token":   map[string]any{"type": "string", "minLength": 4},
			"mode": map[string]any{
				"enum": []any{"fast", 1},
			},
		},
	}

	compiled, err := Compile(rawSchema)
	if err != nil {
		t.Fatalf("Compile valid schema failed: %v", err)
	}

	validInstance := map[string]any{
		"id":    "550e8400-e29b-41d4-a716-446655440000",
		"count": float64(42), // json.Unmarshal 解出的整浮点数必须通过 integer 校验
		"ratio": 0.3,         // 0.3 % 0.1 IEEE-754 精度容差
		"email": "dev@evoregistry.io",
		"tags":  []string{"core", "mit"}, // 原生 Go []string
		"tuple": []any{"127.0.0.1", json.Number("7"), true, false},
		"tree": map[string]any{
			"label": "root",
			"child": map[string]any{"label": "leaf"},
		},
		"meta": map[string]any{
			"x_env": "prod",
			"x_ver": 2,
		},
		"mode": float64(1), // 1.0 == int(1)
	}
	if errs := compiled.Validate(validInstance); len(errs) != 0 {
		t.Fatalf("expected valid instance to pass, got: %s", FormatErrors(errs))
	}

	// 验证各类失败分支
	invalidInstance := map[string]any{
		"id":    "not-a-uuid",
		"count": 1000, // violates exclusiveMaximum
		"ratio": 0.35, // violates multipleOf 0.1
		"email": "bad email",
		"tags":  []any{"alpha", "alpha"}, // violates uniqueItems + contains("core")
		"tuple": []any{"999.0.0.1", 1.5, "not-bool"},
		"tree":  map[string]any{"label": "r", "extra": 1},
		"meta":  map[string]any{"bad_key": 1},
		"callback_url": "https://hook.example/cb", // triggers dependentRequired auth_token
		"unknown":      123,                       // violates additionalProperties: false
	}
	errs := compiled.Validate(invalidInstance)
	if len(errs) < 8 {
		t.Fatalf("expected >=8 detailed validation errors, got %d: %s", len(errs), FormatErrors(errs))
	}
	joined := FormatErrors(errs)
	for _, mustContain := range []string{"format", "exclusiveMaximum", "multipleOf", "uniqueItems", "contains", "integer", "additionalProperties", "dependentRequired"} {
		if !strings.Contains(joined, mustContain) {
			t.Errorf("expected error summary to contain keyword %q, got %s", mustContain, joined)
		}
	}
}

func TestDraft202012CombinatorsUnicodeFormatsAndBooleanSchemas(t *testing.T) {
	// Boolean schemas
	if errs, err := Validate(false, "anything"); err != nil || len(errs) == 0 {
		t.Fatalf("expected false schema to reject, errs=%+v err=%v", errs, err)
	}
	if errs, err := Validate(true, 123); err != nil || len(errs) != 0 {
		t.Fatalf("expected true schema to accept, errs=%+v err=%v", errs, err)
	}
	if errs, err := Validate(nil, map[string]any{"k": "v"}); err != nil || len(errs) != 0 {
		t.Fatalf("expected nil schema to accept, errs=%+v err=%v", errs, err)
	}

	// if / then / else + allOf + anyOf + oneOf + not + unicode rune length
	condSchema := map[string]any{
		"type": "object",
		"if": map[string]any{
			"properties": map[string]any{"country": map[string]any{"const": "CN"}},
			"required":   []any{"country"},
		},
		"then": map[string]any{
			"properties": map[string]any{"code": map[string]any{"type": "string", "minLength": 2, "maxLength": 3}},
		},
		"else": map[string]any{
			"properties": map[string]any{"code": map[string]any{"type": "string", "minLength": 5}},
		},
		"allOf": []any{
			map[string]any{"anyOf": []any{
				map[string]any{"required": []string{"a"}},
				map[string]any{"required": []string{"b"}},
			}},
			map[string]any{"oneOf": []any{
				map[string]any{"required": []string{"x"}},
				map[string]any{"required": []string{"y"}},
			}},
			map[string]any{"not": map[string]any{"required": []string{"forbidden"}}},
		},
	}
	sc, err := Compile(condSchema)
	if err != nil {
		t.Fatal(err)
	}
	// 中文字符按 Unicode 码点计数（"中国"=2 个 rune，虽为 6 字节，必须满足 minLength:2, maxLength:3）
	if errs := sc.Validate(map[string]any{"country": "CN", "code": "中国", "a": 1, "x": 1}); len(errs) != 0 {
		t.Fatalf("expected Unicode rune count to pass maxLength=3, got: %s", FormatErrors(errs))
	}
	// oneOf 同时满足 x 和 y 必须报错；not 出现 forbidden 必须报错
	if errs := sc.Validate(map[string]any{"country": "US", "code": "12", "x": 1, "y": 2, "forbidden": true}); len(errs) < 4 {
		t.Fatalf("expected else/anyOf/oneOf/not errors, got: %s", FormatErrors(errs))
	}

	// 校验所有内置 format：date / date-time / time / ipv6 / hostname
	fmtSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"d":  map[string]any{"type": "string", "format": "date"},
			"dt": map[string]any{"type": "string", "format": "date-time"},
			"tm": map[string]any{"type": "string", "format": "time"},
			"ip": map[string]any{"type": "string", "format": "ipv6"},
			"hn": map[string]any{"type": "string", "format": "hostname"},
		},
	}
	if errs, err := Validate(fmtSchema, map[string]any{
		"d":  "2026-12-06",
		"dt": "2026-12-06T15:30:00+08:00",
		"tm": "15:30:00Z",
		"ip": "2001:db8::1",
		"hn": "api.evoregistry.internal",
	}); err != nil || len(errs) != 0 {
		t.Fatalf("expected all valid formats to pass, err=%v errs=%+v", err, errs)
	}
	if errs, _ := Validate(fmtSchema, map[string]any{
		"d":  "2026-02-30",
		"dt": "not-rfc3339",
		"tm": "25:00:00Z",
		"ip": "127.0.0.1",
		"hn": "-bad-.host",
	}); len(errs) != 5 {
		t.Fatalf("expected 5 format failures, got %d: %s", len(errs), FormatErrors(errs))
	}
}

func TestSchemaCompileRejectionsCyclicRefAndConcurrentRace(t *testing.T) {
	badSchemas := []any{
		"not-object-or-bool",
		map[string]any{"type": "decimal"},
		map[string]any{"pattern": "[unclosed"},
		map[string]any{"$ref": "#/$defs/Missing"},
		map[string]any{"$ref": "https://example.com/remote.json"},
		map[string]any{"minLength": -1},
		map[string]any{"multipleOf": 0},
	}
	for i, s := range badSchemas {
		if _, err := Compile(s); err == nil {
			t.Errorf("case %d: expected Compile error for %#v", i, s)
		}
	}

	// URI fragment %2F + JSON Pointer ~1/~0 转义 + 自环 $ref 深度保护
	escapedPtrSchema := map[string]any{
		"$defs": map[string]any{
			"a/b~c": map[string]any{"type": "integer"},
		},
		"$ref": "#/$defs/a~1b~0c",
	}
	if errs, err := Validate(escapedPtrSchema, 99); err != nil || len(errs) != 0 {
		t.Fatalf("expected escaped $ref pointer to succeed, err=%v errs=%+v", err, errs)
	}

	cyclicSchema := map[string]any{"$ref": "#"}
	cs, err := Compile(cyclicSchema)
	if err != nil {
		t.Fatal(err)
	}
	if errs := cs.Validate("x"); len(errs) == 0 || errs[0].Keyword != "$ref" {
		t.Fatalf("expected max recursion depth guard error on direct cyclic $ref, got %+v", errs)
	}

	// 并发安全压力校验（-race）
	sc, err := Compile(map[string]any{
		"type":     "object",
		"required": []string{"ticker", "year"},
		"properties": map[string]any{
			"ticker": map[string]any{"type": "string", "pattern": `^[A-Z]+$`},
			"year":   map[string]any{"type": "integer", "minimum": 2000},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if errs := sc.Validate(map[string]any{"ticker": "NVDA", "year": 2020 + idx}); len(errs) != 0 {
				t.Errorf("unexpected error in goroutine %d: %s", idx, FormatErrors(errs))
			}
			if errs := sc.Validate(map[string]any{"ticker": "bad", "year": 1990}); len(errs) != 2 {
				t.Errorf("expected 2 errors in goroutine %d, got %+v", idx, errs)
			}
		}(i)
	}
	wg.Wait()
}
