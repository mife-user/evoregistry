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

func TestSchemaSecurityBoundariesPrecisionAndDraft202012EdgeCases(t *testing.T) {
	// 1. 指数级 $ref 放大 DoS（allOf 双分支自引用）必须在预算内毫秒级截断而非 2^64 挂死
	expSchema := map[string]any{
		"allOf": []any{
			map[string]any{"$ref": "#"},
			map[string]any{"$ref": "#"},
		},
	}
	csExp, err := Compile(expSchema)
	if err != nil {
		t.Fatalf("Compile exponential schema failed: %v", err)
	}
	expErrs := csExp.Validate("x")
	if len(expErrs) == 0 || !strings.Contains(FormatErrors(expErrs), "budget") {
		t.Fatalf("expected evaluation budget error on exponential $ref fanout, got %+v", expErrs)
	}

	// 2. multipleOf 大商值高精度有理数校验
	if errs, err := Validate(map[string]any{"type": "number", "multipleOf": 1}, 500000001.5); err != nil || len(errs) == 0 {
		t.Fatalf("expected multipleOf:1 to reject 500000001.5, err=%v errs=%+v", err, errs)
	}
	if errs, err := Validate(map[string]any{"type": "number", "multipleOf": 0.001}, 1000000.0005); err != nil || len(errs) == 0 {
		t.Fatalf("expected multipleOf:0.001 to reject 1000000.0005, err=%v errs=%+v", err, errs)
	}

	// 3. 嵌套 null 子 Schema、重复 type/required 与畸形指针必须在 Compile 阶段失败
	for i, bad := range []any{
		map[string]any{"properties": map[string]any{"a": nil}},
		map[string]any{"items": nil},
		map[string]any{"additionalProperties": nil},
		map[string]any{"allOf": []any{nil}},
		map[string]any{"$defs": map[string]any{"X": nil}},
		map[string]any{"type": []string{"string", "string"}},
		map[string]any{"required": []string{"a", "a"}},
		map[string]any{"$defs": map[string]any{"a": map[string]any{"type": "string"}}, "$ref": "#/$defs/%ZZ"},
		map[string]any{"allOf": []any{map[string]any{"type": "string"}}, "$ref": "#/allOf/+0"},
	} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("case %d: expected Compile error for invalid subschema %#v", i, bad)
		}
	}

	// 4. typed-nil map/slice 作为 null 处理，以及大整数 64 位精度比较与 -0.0 == 0
	var nilMap map[string]any
	var nilSlice []string
	if errs, err := Validate(map[string]any{"type": "null", "const": nil}, nilMap); err != nil || len(errs) != 0 {
		t.Fatalf("expected typed-nil map to match type:null & const:null, err=%v errs=%+v", err, errs)
	}
	if errs, err := Validate(map[string]any{"type": "null"}, nilSlice); err != nil || len(errs) != 0 {
		t.Fatalf("expected typed-nil slice to match type:null, err=%v errs=%+v", err, errs)
	}
	if errs, err := Validate(map[string]any{"type": "array"}, nilSlice); err != nil || len(errs) == 0 {
		t.Fatalf("expected typed-nil slice to be rejected by type:array, err=%v errs=%+v", err, errs)
	}
	if errs, err := Validate(map[string]any{"const": int64(9007199254740993)}, float64(9007199254740992)); err != nil || len(errs) == 0 {
		t.Fatalf("expected 64-bit integer comparison not to alias with float64, err=%v errs=%+v", err, errs)
	}
	if errs, err := Validate(map[string]any{"const": 0}, mathNegZero()); err != nil || len(errs) != 0 {
		t.Fatalf("expected -0.0 == 0 in JSON const equality, err=%v errs=%+v", err, errs)
	}

	// 5. Draft 2020-12 细节：$ref+同级关键词、指向布尔与嵌套路径、minContains:0、无 if 忽略 then/else、propertyNames:false 对 {}、patternProperties+subschema additionalProperties
	draftDetails := map[string]any{
		"$defs": map[string]any{
			"PosInt": map[string]any{"type": "integer", "minimum": 1},
			"Deny":   false,
		},
		"type": "object",
		"properties": map[string]any{
			"small":  map[string]any{"$ref": "#/$defs/PosInt", "maximum": 10},
			"clone":  map[string]any{"$ref": "#/properties/small"},
			"never":  map[string]any{"$ref": "#/$defs/Deny"},
			"optArr": map[string]any{"type": "array", "contains": map[string]any{"type": "integer"}, "minContains": 0},
			"orphan": map[string]any{"then": false, "else": false},
			"empty":  map[string]any{"type": "object", "propertyNames": false},
			"dyn": map[string]any{
				"type": "object",
				"patternProperties": map[string]any{
					`^n_`: map[string]any{"type": "integer"},
				},
				"additionalProperties": map[string]any{"type": "string"},
			},
			"ip6": map[string]any{"type": "string", "format": "ipv6"},
		},
	}
	csD, err := Compile(draftDetails)
	if err != nil {
		t.Fatalf("Compile draftDetails failed: %v", err)
	}
	if errs := csD.Validate(map[string]any{
		"small":  5,
		"clone":  8,
		"optArr": []string{"no-ints"},
		"orphan": "ignored-without-if",
		"empty":  map[string]any{},
		"dyn":    map[string]any{"n_1": 10, "s_1": "ok"},
		"ip6":    "2001:db8::1",
	}); len(errs) != 0 {
		t.Fatalf("expected valid Draft 2020-12 edge case instance to pass, got: %s", FormatErrors(errs))
	}
	if errs := csD.Validate(map[string]any{
		"small": 15,               // $ref 同级 maximum:10 拦截
		"never": "x",              // $ref 指向 false 布尔 schema 拦截
		"ip6":   "fe80::1%eth0",   // IPv6 Zone ID 拒绝
		"dyn":   map[string]any{"n_1": "wrong", "extra": 99},
	}); len(errs) != 5 {
		t.Fatalf("expected 5 errors ($ref sibling, false ref, ipv6 zone, patternProperties, additionalProperties), got %d: %s", len(errs), FormatErrors(errs))
	}

	// 6. Schema Cache 并发复用与有界容量淘汰
	cache := NewCache(2)
	var cwg sync.WaitGroup
	for i := 0; i < 12; i++ {
		cwg.Add(1)
		go func(idx int) {
			defer cwg.Done()
			key := "k-" + string(rune('a'+(idx%3)))
			if vErrs, err := cache.Validate(key, map[string]any{"type": "integer"}, idx); err != nil || len(vErrs) != 0 {
				t.Errorf("cache.Validate failed: err=%v vErrs=%+v", err, vErrs)
			}
		}(i)
	}
	cwg.Wait()
}

func mathNegZero() float64 {
	var z float64
	return -z
}
