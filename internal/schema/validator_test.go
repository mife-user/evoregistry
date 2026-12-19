package schema

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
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
	expMsg := FormatErrors(expErrs)
	if len(expErrs) == 0 || (!strings.Contains(expMsg, "budget") && !strings.Contains(expMsg, "depth")) {
		t.Fatalf("expected evaluation budget/depth limit error on exponential $ref fanout, got %+v", expErrs)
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

func TestH304SchemaAntiDoSBigRatDepthCycleAndBudget(t *testing.T) {
	// 1. toBigRat / multipleOf 严禁 1e999999999 OOM 与分数语法绕过
	for _, badNum := range []json.Number{
		"1e999999999",
		"1e-999999999",
		"9e308",
		"1e309",
		"1/2",
		"+1.5",
		"1.",
		".5",
		"NaN",
		"Inf",
	} {
		if _, ok := toBigRat(badNum); ok {
			t.Fatalf("expected toBigRat to reject %q", badNum)
		}
	}
	if r, ok := toBigRat(json.Number("0.125")); !ok || r.RatString() != "1/8" {
		t.Fatalf("expected toBigRat to accept 0.125, got r=%v ok=%v", r, ok)
	}
	if _, err := Compile(map[string]any{"type": "number", "multipleOf": json.Number("1e999999999")}); err == nil {
		t.Fatal("expected Compile to reject multipleOf=1e999999999")
	}

	// 2. 深嵌套 Schema（properties / allOf / items 链 > 64 层）必须在 Compile 阶段拒绝
	deepProps := map[string]any{"type": "string"}
	for i := 0; i < 80; i++ {
		deepProps = map[string]any{"type": "object", "properties": map[string]any{"a": deepProps}}
	}
	if _, err := Compile(deepProps); err == nil {
		t.Fatal("expected Compile to reject 80-level nested properties schema")
	}
	deepAllOf := map[string]any{"type": "string"}
	for i := 0; i < 80; i++ {
		deepAllOf = map[string]any{"allOf": []any{deepAllOf}}
	}
	if _, err := Compile(deepAllOf); err == nil {
		t.Fatal("expected Compile to reject 80-level nested allOf schema")
	}
	deepItems := map[string]any{"type": "string"}
	for i := 0; i < 80; i++ {
		deepItems = map[string]any{"type": "array", "items": deepItems}
	}
	if _, err := Compile(deepItems); err == nil {
		t.Fatal("expected Compile to reject 80-level nested items schema")
	}

	// 3. 原生 Go 循环 Schema 与循环 const/enum 必须在 Compile 阶段拒绝
	cyclicSchema := map[string]any{"type": "object"}
	cyclicSchema["properties"] = map[string]any{"self": cyclicSchema}
	if _, err := Compile(cyclicSchema); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected Compile to reject cyclic Go schema map, got %v", err)
	}
	cyclicConst := map[string]any{}
	cyclicConst["self"] = cyclicConst
	if _, err := Compile(map[string]any{"const": cyclicConst}); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected Compile to reject cyclic const value, got %v", err)
	}
	cyclicEnum := make([]any, 1)
	cyclicEnum[0] = cyclicEnum
	if _, err := Compile(map[string]any{"enum": cyclicEnum}); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected Compile to reject cyclic enum value, got %v", err)
	}

	// 4. 合法递归 $ref Schema + 100 层嵌套实例必须在 Validate 阶段触发深度保护
	listSchema, err := Compile(map[string]any{
		"$defs": map[string]any{
			"Node": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"next": map[string]any{"$ref": "#/$defs/Node"},
				},
			},
		},
		"$ref": "#/$defs/Node",
	})
	if err != nil {
		t.Fatal(err)
	}
	deepInstance := map[string]any{}
	for i := 0; i < 100; i++ {
		deepInstance = map[string]any{"next": deepInstance}
	}
	errs := listSchema.Validate(deepInstance)
	if len(errs) == 0 || (errs[0].Keyword != "depth" && errs[0].Keyword != "$ref") {
		t.Fatalf("expected depth/$ref guard error on 100-level instance, got %+v", errs)
	}

	// 5. 原生 Go 循环实例 + const / enum / uniqueItems 必须触发 cycle 检测而非栈溢出
	constSc, err := Compile(map[string]any{"const": map[string]any{"self": map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	cyclicInst := map[string]any{}
	cyclicInst["self"] = cyclicInst
	cErrs := constSc.Validate(cyclicInst)
	if len(cErrs) == 0 || cErrs[0].Keyword != "cycle" {
		t.Fatalf("expected cycle error for cyclic instance against const, got %+v", cErrs)
	}

	uniqSc, err := Compile(map[string]any{"type": "array", "uniqueItems": true})
	if err != nil {
		t.Fatal(err)
	}
	cyclicSlice := make([]any, 1)
	cyclicSlice[0] = cyclicSlice
	uCycleErrs := uniqSc.Validate([]any{cyclicSlice, cyclicSlice})
	if len(uCycleErrs) == 0 || uCycleErrs[0].Keyword != "cycle" {
		t.Fatalf("expected cycle error for cyclic slice in uniqueItems, got %+v", uCycleErrs)
	}

	// 6. uniqueItems 与大 enum 必须受 evalBudget 限制，毫秒级截断
	largeArr := make([]any, 2000)
	for i := range largeArr {
		largeArr[i] = i
	}
	start := time.Now()
	uBudgetErrs := uniqSc.Validate(largeArr)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("uniqueItems took too long (%s); evalBudget not enforced", elapsed)
	}
	if len(uBudgetErrs) == 0 || uBudgetErrs[0].Keyword != "budget" {
		t.Fatalf("expected budget error on 2000-item uniqueItems array, got %+v", uBudgetErrs)
	}

	// 超大 enum（超过 maxCloneNodes）必须在 Compile 阶段拒绝
	oversizedEnum := make([]any, 12000)
	for i := range oversizedEnum {
		oversizedEnum[i] = i
	}
	if _, err := Compile(map[string]any{"enum": oversizedEnum}); err == nil {
		t.Fatal("expected Compile to reject oversized enum exceeding clone node budget")
	}
	// 中等嵌套 enum（低于 maxCloneNodes）在 Validate 阶段必须触发 evalBudget（切片保证确定顺序比较至末项）
	nestedEnum := make([]any, 1100)
	for i := range nestedEnum {
		nestedEnum[i] = []any{0, 0, 0, 0, 0, 0, 0, i}
	}
	enumSc, err := Compile(map[string]any{"enum": nestedEnum})
	if err != nil {
		t.Fatal(err)
	}
	eBudgetErrs := enumSc.Validate([]any{0, 0, 0, 0, 0, 0, 0, -1})
	if len(eBudgetErrs) == 0 || eBudgetErrs[0].Keyword != "budget" {
		t.Fatalf("expected budget error on nested enum exhausting evalBudget, got %+v", eBudgetErrs)
	}

	// 7. 审查回归：not / if / anyOf 不得吞掉 cycle / depth 限制错误（防校验绕过）
	notSc, err := Compile(map[string]any{"not": map[string]any{"const": map[string]any{"self": map[string]any{}}}})
	if err != nil {
		t.Fatal(err)
	}
	notErrs := notSc.Validate(cyclicInst)
	if len(notErrs) == 0 || notErrs[0].Keyword != "cycle" {
		t.Fatalf("expected not clause to propagate cycle limit error instead of passing, got %+v", notErrs)
	}
	ifSc, err := Compile(map[string]any{
		"if":   map[string]any{"const": map[string]any{"self": map[string]any{}}},
		"else": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ifErrs := ifSc.Validate(cyclicInst)
	if len(ifErrs) == 0 || ifErrs[0].Keyword != "cycle" {
		t.Fatalf("expected if clause to propagate cycle limit error instead of taking else branch, got %+v", ifErrs)
	}

	// 8. 审查回归：非环共享 map DAG 在 Compile 阶段必须被节点预算截断（防 2^30 CPU DoS）
	dag := map[string]any{"type": "string"}
	for i := 0; i < 30; i++ {
		dag = map[string]any{"properties": map[string]any{"a": dag, "b": dag}}
	}
	if _, err := Compile(dag); err == nil || !strings.Contains(err.Error(), "node count") {
		t.Fatalf("expected Compile to reject exponential DAG schema, got %v", err)
	}

	// 9. 审查回归：[]map[string]any 自环与 map[int]any 自环均不得绕过环检测
	msMap := map[string]any{}
	msSlice := []map[string]any{msMap}
	msMap["self"] = msSlice
	if _, err := Compile(map[string]any{"const": msSlice}); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected Compile to reject cyclic []map[string]any in const, got %v", err)
	}
	mi := map[int]any{}
	mi[1] = mi
	eq, limitKind := jsonEqualBounded(mi, mi, 0, nil, make(map[uintptr]bool), make(map[uintptr]bool))
	if eq || limitKind != "cycle" {
		t.Fatalf("expected jsonEqualBounded to detect cycle in map[int]any, got eq=%v limit=%q", eq, limitKind)
	}

	// 10. 审查回归：propertyNames 耗尽预算时不得误报为 additionalProperties 错误
	pnProps := map[string]any{}
	for i := 0; i < 60; i++ {
		pnProps[string(rune('a'+i%26))+string(rune('0'+i/26))] = 1
	}
	pnSc, err := Compile(map[string]any{
		"type":                 "object",
		"propertyNames":        map[string]any{"allOf": []any{map[string]any{"$ref": "#/$defs/Boom"}}},
		"additionalProperties": false,
		"$defs": map[string]any{
			"Boom": map[string]any{"allOf": []any{map[string]any{"$ref": "#/$defs/Boom"}, map[string]any{"$ref": "#/$defs/Boom"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pnErrs := pnSc.Validate(map[string]any{"x": 1})
	if len(pnErrs) == 0 || strings.Contains(FormatErrors(pnErrs), "additionalProperties") {
		t.Fatalf("expected budget error without false additionalProperties error, got %+v", pnErrs)
	}
}
