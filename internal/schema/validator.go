package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	maxSchemaDepth     = 64
	maxRefDepth        = maxSchemaDepth
	maxValidationSteps = 10000
	maxCompileNodes    = 10000
	maxCloneNodes      = 10000
	maxBigRatInputLen  = 256
	minBigRatExponent  = -324
	maxBigRatExponent  = 308
)

// ValidationError 描述 JSON Schema 校验失败的精确 JSON Pointer 路径、触发关键字与人类可读错误。
type ValidationError struct {
	Path    string `json:"path"`
	Keyword string `json:"keyword"`
	Message string `json:"message"`
}

func (e ValidationError) Error() string {
	loc := e.Path
	if loc == "" {
		loc = "/"
	}
	return fmt.Sprintf("schema validation failed at %s (%s): %s", loc, e.Keyword, e.Message)
}

// FormatErrors 将多条 ValidationError 格式化为紧凑单行诊断信息。
func FormatErrors(errs []ValidationError) string {
	if len(errs) == 0 {
		return ""
	}
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

type patternPropRule struct {
	raw    string
	re     *regexp.Regexp
	schema *Schema
}

type depReqRule struct {
	key  string
	reqs []string
}

type evalBudget struct {
	steps    int
	exceeded bool
	limitErr *ValidationError
}

func (b *evalBudget) step() bool {
	if b.exceeded {
		return false
	}
	b.steps++
	if b.steps > maxValidationSteps {
		b.exceeded = true
		return false
	}
	return true
}

func (b *evalBudget) abort(err ValidationError) {
	b.exceeded = true
	if b.limitErr == nil {
		cp := err
		b.limitErr = &cp
	}
}

func (b *evalBudget) abortError(path, fallbackKind string) ValidationError {
	if b.limitErr != nil {
		return *b.limitErr
	}
	return limitValidationError(path, fallbackKind)
}

// Schema 是已编译且并发只读安全的纯 Go MIT JSON Schema Draft 2020-12 校验器。
type Schema struct {
	isBool   bool
	boolVal  bool
	hasRef   bool
	refStr   string
	refNode  *Schema
	types    []string
	hasEnum  bool
	enumVals []any
	hasConst bool
	constVal any

	hasMinimum     bool
	minimum        float64
	hasMaximum     bool
	maximum        float64
	hasExclMinimum bool
	exclMinimum    float64
	hasExclMaximum bool
	exclMaximum    float64
	hasMultipleOf  bool
	multipleOf     float64
	multipleOfRat  *big.Rat

	hasMinLength bool
	minLength    int
	hasMaxLength bool
	maxLength    int
	patternRaw   string
	pattern      *regexp.Regexp
	hasFormat    bool
	format       string

	required          []string
	properties        map[string]*Schema
	patternProperties []patternPropRule
	additionalProps   *Schema
	hasMinProps       bool
	minProps          int
	hasMaxProps       bool
	maxProps          int
	propertyNames     *Schema
	depRequired       []depReqRule

	prefixItems    []*Schema
	items          *Schema
	hasMinItems    bool
	minItems       int
	hasMaxItems    bool
	maxItems       int
	uniqueItems    bool
	contains       *Schema
	hasMinContains bool
	minContains    int
	hasMaxContains bool
	maxContains    int

	allOf    []*Schema
	anyOf    []*Schema
	oneOf    []*Schema
	not      *Schema
	ifNode   *Schema
	thenNode *Schema
	elseNode *Schema
}

// Cache 为不可变制品的 Schema 编译提供并发安全、有界容量的热路径缓存。
type Cache struct {
	mu      sync.RWMutex
	maxSize int
	entries map[string]*Schema
}

// NewCache 创建并发安全、有界容量的 Schema 编译缓存。
func NewCache(maxSize int) *Cache {
	if maxSize <= 0 {
		maxSize = 1024
	}
	return &Cache{
		maxSize: maxSize,
		entries: make(map[string]*Schema),
	}
}

// CompileOrGet 优先读取缓存，未命中则编译并在有界容量内缓存不可变 *Schema。
func (c *Cache) CompileOrGet(key string, raw any) (*Schema, error) {
	if c == nil || key == "" {
		return Compile(raw)
	}
	c.mu.RLock()
	cached, ok := c.entries[key]
	c.mu.RUnlock()
	if ok {
		return cached, nil
	}
	compiled, err := Compile(raw)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		c.entries = make(map[string]*Schema)
	}
	c.entries[key] = compiled
	c.mu.Unlock()
	return compiled, nil
}

// Validate 使用有界编译缓存执行 Schema 校验，避免热路径重复编译正则与结构树。
func (c *Cache) Validate(key string, raw any, instance any) ([]ValidationError, error) {
	sc, err := c.CompileOrGet(key, raw)
	if err != nil {
		return nil, err
	}
	return sc.Validate(instance), nil
}

type compileContext struct {
	rawRoot    any
	byPtr      map[string]*Schema
	activeMaps map[uintptr]bool
	nodeCount  int
}

// Compile 编译并预校验 JSON Schema（支持 Draft 2020-12 布尔/对象模式、$defs/$ref、正则表达式与数值约束）。
func Compile(raw any) (*Schema, error) {
	ctx := &compileContext{
		rawRoot:    raw,
		byPtr:      make(map[string]*Schema),
		activeMaps: make(map[uintptr]bool),
	}
	return compileNode(ctx, raw, "#", 0)
}

// Validate 编译并校验单个实例；若 Schema 本身非法则返回 compile error。
func Validate(rawSchema any, instance any) ([]ValidationError, error) {
	s, err := Compile(rawSchema)
	if err != nil {
		return nil, err
	}
	return s.Validate(instance), nil
}

// Validate 对实例执行 JSON Schema Draft 2020-12 校验，并发安全且只读无副作用。
func (s *Schema) Validate(instance any) []ValidationError {
	if s == nil {
		return nil
	}
	budget := &evalBudget{}
	return s.validate(instance, "", 0, budget)
}

func compileNode(ctx *compileContext, raw any, ptr string, depth int) (*Schema, error) {
	if existing, ok := ctx.byPtr[ptr]; ok {
		return existing, nil
	}
	ctx.nodeCount++
	if ctx.nodeCount > maxCompileNodes {
		return nil, fmt.Errorf("schema exceeds maximum compiled node count %d", maxCompileNodes)
	}
	if depth > maxSchemaDepth {
		return nil, fmt.Errorf("schema at %s exceeds maximum nesting depth %d", ptr, maxSchemaDepth)
	}
	if raw == nil {
		// 仅允许根级 nil ContractSchema 代表“未配置约束，默认放行”；嵌套子 Schema 为 null 违反 Draft 2020-12
		if ptr == "#" {
			return &Schema{}, nil
		}
		return nil, fmt.Errorf("subschema at %s cannot be null (must be object or boolean)", ptr)
	}
	switch tv := raw.(type) {
	case bool:
		sc := &Schema{isBool: true, boolVal: tv}
		ctx.byPtr[ptr] = sc
		return sc, nil
	case map[string]any:
		if ptrID, ok := containerPtr(tv); ok {
			if ctx.activeMaps[ptrID] {
				return nil, fmt.Errorf("schema at %s contains a cyclic object reference", ptr)
			}
			ctx.activeMaps[ptrID] = true
			defer delete(ctx.activeMaps, ptrID)
		}
		sc := &Schema{}
		ctx.byPtr[ptr] = sc
		if err := compileObjectSchema(ctx, sc, tv, ptr, depth); err != nil {
			delete(ctx.byPtr, ptr)
			return nil, err
		}
		return sc, nil
	default:
		return nil, fmt.Errorf("schema at %s must be object or boolean, got %T", ptr, raw)
	}
}

func compileObjectSchema(ctx *compileContext, sc *Schema, m map[string]any, ptr string, depth int) error {
	// 先预编译 $defs 与 Draft-07 兼容 definitions
	for _, defKey := range []string{"$defs", "definitions"} {
		if rawDefs, exists := m[defKey]; exists {
			defsMap, ok := rawDefs.(map[string]any)
			if !ok {
				return fmt.Errorf("%s/%s must be an object", ptr, defKey)
			}
			keys := sortedMapKeys(defsMap)
			for _, k := range keys {
				defPtr := ptr + "/" + escapeJSONPointer(defKey) + "/" + escapeJSONPointer(k)
				if _, err := compileNode(ctx, defsMap[k], defPtr, depth+1); err != nil {
					return err
				}
			}
		}
	}

	if rawRef, exists := m["$ref"]; exists {
		refStr, ok := rawRef.(string)
		if !ok || refStr == "" {
			return fmt.Errorf("%s/$ref must be a non-empty string", ptr)
		}
		normRef, targetRaw, err := resolveJSONPointer(ctx.rawRoot, refStr)
		if err != nil {
			return fmt.Errorf("%s/$ref %q: %w", ptr, refStr, err)
		}
		refNode, err := compileNode(ctx, targetRaw, normRef, depth+1)
		if err != nil {
			return fmt.Errorf("%s/$ref target %q: %w", ptr, refStr, err)
		}
		sc.hasRef = true
		sc.refStr = refStr
		sc.refNode = refNode
	}

	if rawType, exists := m["type"]; exists {
		types, err := parseTypeConstraint(rawType)
		if err != nil {
			return fmt.Errorf("%s/type: %w", ptr, err)
		}
		sc.types = types
	}

	if rawEnum, exists := m["enum"]; exists {
		vals, ok := normalizeSlice(rawEnum)
		if !ok || len(vals) == 0 {
			return fmt.Errorf("%s/enum must be a non-empty array", ptr)
		}
		steps := 0
		cloned, err := cloneSchemaAnySlice(vals, depth+1, &steps, make(map[uintptr]bool))
		if err != nil {
			return fmt.Errorf("%s/enum: %w", ptr, err)
		}
		sc.hasEnum = true
		sc.enumVals = cloned
	}
	if constVal, exists := m["const"]; exists {
		steps := 0
		cloned, err := cloneSchemaAnyValue(constVal, depth+1, &steps, make(map[uintptr]bool))
		if err != nil {
			return fmt.Errorf("%s/const: %w", ptr, err)
		}
		sc.hasConst = true
		sc.constVal = cloned
	}

	if v, ok, err := parseFloatKeyword(m, "minimum"); err != nil {
		return fmt.Errorf("%s/minimum: %w", ptr, err)
	} else if ok {
		sc.hasMinimum = true
		sc.minimum = v
	}
	if v, ok, err := parseFloatKeyword(m, "maximum"); err != nil {
		return fmt.Errorf("%s/maximum: %w", ptr, err)
	} else if ok {
		sc.hasMaximum = true
		sc.maximum = v
	}
	if v, ok, err := parseFloatKeyword(m, "exclusiveMinimum"); err != nil {
		return fmt.Errorf("%s/exclusiveMinimum: %w", ptr, err)
	} else if ok {
		sc.hasExclMinimum = true
		sc.exclMinimum = v
	}
	if v, ok, err := parseFloatKeyword(m, "exclusiveMaximum"); err != nil {
		return fmt.Errorf("%s/exclusiveMaximum: %w", ptr, err)
	} else if ok {
		sc.hasExclMaximum = true
		sc.exclMaximum = v
	}
	if rawMult, exists := m["multipleOf"]; exists {
		v, ok := toFloat64(rawMult)
		if !ok || v <= 0 {
			return fmt.Errorf("%s/multipleOf must be > 0, got %v", ptr, rawMult)
		}
		rat, okRat := toBigRat(rawMult)
		if !okRat || rat.Sign() <= 0 {
			return fmt.Errorf("%s/multipleOf invalid rational %v", ptr, rawMult)
		}
		sc.hasMultipleOf = true
		sc.multipleOf = v
		sc.multipleOfRat = rat
	}

	if v, ok, err := parseNonNegIntKeyword(m, "minLength"); err != nil {
		return fmt.Errorf("%s/minLength: %w", ptr, err)
	} else if ok {
		sc.hasMinLength = true
		sc.minLength = v
	}
	if v, ok, err := parseNonNegIntKeyword(m, "maxLength"); err != nil {
		return fmt.Errorf("%s/maxLength: %w", ptr, err)
	} else if ok {
		sc.hasMaxLength = true
		sc.maxLength = v
	}
	if rawPat, exists := m["pattern"]; exists {
		pat, ok := rawPat.(string)
		if !ok {
			return fmt.Errorf("%s/pattern must be a string", ptr)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("%s/pattern invalid regexp %q: %w", ptr, pat, err)
		}
		sc.patternRaw = pat
		sc.pattern = re
	}
	if rawFmt, exists := m["format"]; exists {
		fmtStr, ok := rawFmt.(string)
		if !ok {
			return fmt.Errorf("%s/format must be a string", ptr)
		}
		sc.hasFormat = true
		sc.format = fmtStr
	}

	if rawReq, exists := m["required"]; exists {
		reqList, err := parseUniqueStringList(rawReq)
		if err != nil {
			return fmt.Errorf("%s/required: %w", ptr, err)
		}
		sc.required = reqList
	}
	if rawProps, exists := m["properties"]; exists {
		propsMap, ok := rawProps.(map[string]any)
		if !ok {
			return fmt.Errorf("%s/properties must be an object", ptr)
		}
		sc.properties = make(map[string]*Schema, len(propsMap))
		for _, k := range sortedMapKeys(propsMap) {
			sub, err := compileNode(ctx, propsMap[k], ptr+"/properties/"+escapeJSONPointer(k), depth+1)
			if err != nil {
				return err
			}
			sc.properties[k] = sub
		}
	}
	if rawPatProps, exists := m["patternProperties"]; exists {
		ppMap, ok := rawPatProps.(map[string]any)
		if !ok {
			return fmt.Errorf("%s/patternProperties must be an object", ptr)
		}
		for _, pat := range sortedMapKeys(ppMap) {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("%s/patternProperties[%q] invalid regexp: %w", ptr, pat, err)
			}
			sub, err := compileNode(ctx, ppMap[pat], ptr+"/patternProperties/"+escapeJSONPointer(pat), depth+1)
			if err != nil {
				return err
			}
			sc.patternProperties = append(sc.patternProperties, patternPropRule{raw: pat, re: re, schema: sub})
		}
	}
	if rawAddProps, exists := m["additionalProperties"]; exists {
		sub, err := compileNode(ctx, rawAddProps, ptr+"/additionalProperties", depth+1)
		if err != nil {
			return err
		}
		sc.additionalProps = sub
	}
	if v, ok, err := parseNonNegIntKeyword(m, "minProperties"); err != nil {
		return fmt.Errorf("%s/minProperties: %w", ptr, err)
	} else if ok {
		sc.hasMinProps = true
		sc.minProps = v
	}
	if v, ok, err := parseNonNegIntKeyword(m, "maxProperties"); err != nil {
		return fmt.Errorf("%s/maxProperties: %w", ptr, err)
	} else if ok {
		sc.hasMaxProps = true
		sc.maxProps = v
	}
	if rawPropNames, exists := m["propertyNames"]; exists {
		sub, err := compileNode(ctx, rawPropNames, ptr+"/propertyNames", depth+1)
		if err != nil {
			return err
		}
		sc.propertyNames = sub
	}
	if rawDepReq, exists := m["dependentRequired"]; exists {
		drMap, ok := rawDepReq.(map[string]any)
		if !ok {
			return fmt.Errorf("%s/dependentRequired must be an object", ptr)
		}
		keys := sortedMapKeys(drMap)
		sc.depRequired = make([]depReqRule, 0, len(keys))
		for _, k := range keys {
			list, err := parseUniqueStringList(drMap[k])
			if err != nil {
				return fmt.Errorf("%s/dependentRequired[%q]: %w", ptr, k, err)
			}
			sc.depRequired = append(sc.depRequired, depReqRule{key: k, reqs: list})
		}
	}

	if rawPrefix, exists := m["prefixItems"]; exists {
		arr, ok := normalizeSlice(rawPrefix)
		if !ok || len(arr) == 0 {
			return fmt.Errorf("%s/prefixItems must be a non-empty array", ptr)
		}
		sc.prefixItems = make([]*Schema, len(arr))
		for i, item := range arr {
			sub, err := compileNode(ctx, item, fmt.Sprintf("%s/prefixItems/%d", ptr, i), depth+1)
			if err != nil {
				return err
			}
			sc.prefixItems[i] = sub
		}
	}
	if rawItems, exists := m["items"]; exists {
		sub, err := compileNode(ctx, rawItems, ptr+"/items", depth+1)
		if err != nil {
			return err
		}
		sc.items = sub
	}
	if v, ok, err := parseNonNegIntKeyword(m, "minItems"); err != nil {
		return fmt.Errorf("%s/minItems: %w", ptr, err)
	} else if ok {
		sc.hasMinItems = true
		sc.minItems = v
	}
	if v, ok, err := parseNonNegIntKeyword(m, "maxItems"); err != nil {
		return fmt.Errorf("%s/maxItems: %w", ptr, err)
	} else if ok {
		sc.hasMaxItems = true
		sc.maxItems = v
	}
	if rawUnique, exists := m["uniqueItems"]; exists {
		b, ok := rawUnique.(bool)
		if !ok {
			return fmt.Errorf("%s/uniqueItems must be a boolean", ptr)
		}
		sc.uniqueItems = b
	}
	if rawContains, exists := m["contains"]; exists {
		sub, err := compileNode(ctx, rawContains, ptr+"/contains", depth+1)
		if err != nil {
			return err
		}
		sc.contains = sub
	}
	if v, ok, err := parseNonNegIntKeyword(m, "minContains"); err != nil {
		return fmt.Errorf("%s/minContains: %w", ptr, err)
	} else if ok {
		sc.hasMinContains = true
		sc.minContains = v
	}
	if v, ok, err := parseNonNegIntKeyword(m, "maxContains"); err != nil {
		return fmt.Errorf("%s/maxContains: %w", ptr, err)
	} else if ok {
		sc.hasMaxContains = true
		sc.maxContains = v
	}

	if subs, err := compileSchemaArray(ctx, m, "allOf", ptr, depth+1); err != nil {
		return err
	} else {
		sc.allOf = subs
	}
	if subs, err := compileSchemaArray(ctx, m, "anyOf", ptr, depth+1); err != nil {
		return err
	} else {
		sc.anyOf = subs
	}
	if subs, err := compileSchemaArray(ctx, m, "oneOf", ptr, depth+1); err != nil {
		return err
	} else {
		sc.oneOf = subs
	}
	if rawNot, exists := m["not"]; exists {
		sub, err := compileNode(ctx, rawNot, ptr+"/not", depth+1)
		if err != nil {
			return err
		}
		sc.not = sub
	}
	if rawIf, exists := m["if"]; exists {
		sub, err := compileNode(ctx, rawIf, ptr+"/if", depth+1)
		if err != nil {
			return err
		}
		sc.ifNode = sub
	}
	if rawThen, exists := m["then"]; exists {
		sub, err := compileNode(ctx, rawThen, ptr+"/then", depth+1)
		if err != nil {
			return err
		}
		sc.thenNode = sub
	}
	if rawElse, exists := m["else"]; exists {
		sub, err := compileNode(ctx, rawElse, ptr+"/else", depth+1)
		if err != nil {
			return err
		}
		sc.elseNode = sub
	}
	return nil
}

func compileSchemaArray(ctx *compileContext, m map[string]any, key, ptr string, depth int) ([]*Schema, error) {
	rawArr, exists := m[key]
	if !exists {
		return nil, nil
	}
	arr, ok := normalizeSlice(rawArr)
	if !ok || len(arr) == 0 {
		return nil, fmt.Errorf("%s/%s must be a non-empty array", ptr, key)
	}
	out := make([]*Schema, len(arr))
	for i, item := range arr {
		sub, err := compileNode(ctx, item, fmt.Sprintf("%s/%s/%d", ptr, key, i), depth)
		if err != nil {
			return nil, err
		}
		out[i] = sub
	}
	return out, nil
}

func limitValidationError(path, kind string) ValidationError {
	switch kind {
	case "budget":
		return ValidationError{
			Path:    path,
			Keyword: "budget",
			Message: fmt.Sprintf("max schema evaluation budget (%d steps) exceeded", maxValidationSteps),
		}
	case "depth":
		return ValidationError{
			Path:    path,
			Keyword: "depth",
			Message: fmt.Sprintf("maximum validation depth (%d) exceeded", maxSchemaDepth),
		}
	case "cycle":
		return ValidationError{
			Path:    path,
			Keyword: "cycle",
			Message: "cyclic reference detected in value",
		}
	default:
		return ValidationError{Path: path, Keyword: kind, Message: "validation limit exceeded"}
	}
}

func (s *Schema) validate(instance any, path string, depth int, budget *evalBudget) []ValidationError {
	if !budget.step() {
		err := budget.abortError(path, "budget")
		budget.abort(err)
		return []ValidationError{err}
	}
	if depth > maxSchemaDepth {
		err := limitValidationError(path, "depth")
		budget.abort(err)
		return []ValidationError{err}
	}
	if s.isBool {
		if !s.boolVal {
			return []ValidationError{{Path: path, Keyword: "false", Message: "value disallowed by false schema"}}
		}
		return nil
	}

	var errs []ValidationError

	if s.hasRef && s.refNode != nil {
		if depth >= maxRefDepth {
			err := ValidationError{Path: path, Keyword: "$ref", Message: fmt.Sprintf("max reference recursion depth (%d) exceeded at %s", maxRefDepth, s.refStr)}
			budget.abort(err)
			return []ValidationError{err}
		}
		errs = append(errs, s.refNode.validate(instance, path, depth+1, budget)...)
		if budget.exceeded {
			return errs
		}
	}

	if len(s.types) > 0 && !matchesAnyType(instance, s.types) {
		errs = append(errs, ValidationError{
			Path:    path,
			Keyword: "type",
			Message: fmt.Sprintf("expected type %s, got %s", strings.Join(s.types, " | "), describeType(instance)),
		})
	}

	if s.hasEnum {
		matched := false
		activeA := make(map[uintptr]bool)
		activeB := make(map[uintptr]bool)
		for _, candidate := range s.enumVals {
			if !budget.step() {
				err := budget.abortError(path, "budget")
				budget.abort(err)
				return append(errs, err)
			}
			eq, limitKind := jsonEqualBounded(instance, candidate, depth+1, budget, activeA, activeB)
			if limitKind != "" {
				err := limitValidationError(path, limitKind)
				budget.abort(err)
				return append(errs, err)
			}
			if eq {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, ValidationError{Path: path, Keyword: "enum", Message: "value is not one of allowed enum values"})
		}
	}

	if s.hasConst {
		eq, limitKind := jsonEqualBounded(instance, s.constVal, depth+1, budget, make(map[uintptr]bool), make(map[uintptr]bool))
		if limitKind != "" {
			err := limitValidationError(path, limitKind)
			budget.abort(err)
			return append(errs, err)
		}
		if !eq {
			errs = append(errs, ValidationError{Path: path, Keyword: "const", Message: "value does not match const constraint"})
		}
	}

	// 数值约束仅在实例为数字时生效
	if numVal, isNum := toFloat64(instance); isNum {
		if s.hasMinimum && numVal < s.minimum {
			errs = append(errs, ValidationError{Path: path, Keyword: "minimum", Message: fmt.Sprintf("%v < minimum %v", numVal, s.minimum)})
		}
		if s.hasMaximum && numVal > s.maximum {
			errs = append(errs, ValidationError{Path: path, Keyword: "maximum", Message: fmt.Sprintf("%v > maximum %v", numVal, s.maximum)})
		}
		if s.hasExclMinimum && numVal <= s.exclMinimum {
			errs = append(errs, ValidationError{Path: path, Keyword: "exclusiveMinimum", Message: fmt.Sprintf("%v <= exclusiveMinimum %v", numVal, s.exclMinimum)})
		}
		if s.hasExclMaximum && numVal >= s.exclMaximum {
			errs = append(errs, ValidationError{Path: path, Keyword: "exclusiveMaximum", Message: fmt.Sprintf("%v >= exclusiveMaximum %v", numVal, s.exclMaximum)})
		}
		if s.hasMultipleOf && s.multipleOfRat != nil {
			valRat, okRat := toBigRat(instance)
			if !okRat {
				errs = append(errs, ValidationError{Path: path, Keyword: "multipleOf", Message: fmt.Sprintf("%v is not a valid finite multiple of %v", numVal, s.multipleOf)})
			} else {
				quo := new(big.Rat).Quo(valRat, s.multipleOfRat)
				if !quo.IsInt() {
					errs = append(errs, ValidationError{Path: path, Keyword: "multipleOf", Message: fmt.Sprintf("%v is not a multiple of %v", numVal, s.multipleOf)})
				}
			}
		}
	}

	// 字符串约束仅在实例为 string 时生效
	if strVal, isStr := instance.(string); isStr {
		runeLen := utf8.RuneCountInString(strVal)
		if s.hasMinLength && runeLen < s.minLength {
			errs = append(errs, ValidationError{Path: path, Keyword: "minLength", Message: fmt.Sprintf("string length %d < minLength %d", runeLen, s.minLength)})
		}
		if s.hasMaxLength && runeLen > s.maxLength {
			errs = append(errs, ValidationError{Path: path, Keyword: "maxLength", Message: fmt.Sprintf("string length %d > maxLength %d", runeLen, s.maxLength)})
		}
		if s.pattern != nil && !s.pattern.MatchString(strVal) {
			errs = append(errs, ValidationError{Path: path, Keyword: "pattern", Message: fmt.Sprintf("string %q does not match pattern %q", strVal, s.patternRaw)})
		}
		if s.hasFormat {
			if err := validateFormat(s.format, strVal); err != nil {
				errs = append(errs, ValidationError{Path: path, Keyword: "format", Message: err.Error()})
			}
		}
	}

	// 对象约束仅在实例为非空 object 时生效
	if objMap, isObj := asObjectMap(instance); isObj {
		for _, reqKey := range s.required {
			if !budget.step() {
				err := budget.abortError(path, "budget")
				budget.abort(err)
				return append(errs, err)
			}
			if _, exists := objMap[reqKey]; !exists {
				errs = append(errs, ValidationError{
					Path:    joinPointer(path, reqKey),
					Keyword: "required",
					Message: fmt.Sprintf("missing required property %q", reqKey),
				})
			}
		}
		if s.hasMinProps && len(objMap) < s.minProps {
			errs = append(errs, ValidationError{Path: path, Keyword: "minProperties", Message: fmt.Sprintf("object has %d properties < minProperties %d", len(objMap), s.minProps)})
		}
		if s.hasMaxProps && len(objMap) > s.maxProps {
			errs = append(errs, ValidationError{Path: path, Keyword: "maxProperties", Message: fmt.Sprintf("object has %d properties > maxProperties %d", len(objMap), s.maxProps)})
		}
		for _, dep := range s.depRequired {
			if !budget.step() {
				err := budget.abortError(path, "budget")
				budget.abort(err)
				return append(errs, err)
			}
			if _, present := objMap[dep.key]; present {
				for _, depKey := range dep.reqs {
					if !budget.step() {
						err := budget.abortError(path, "budget")
						budget.abort(err)
						return append(errs, err)
					}
					if _, ok := objMap[depKey]; !ok {
						errs = append(errs, ValidationError{
							Path:    joinPointer(path, depKey),
							Keyword: "dependentRequired",
							Message: fmt.Sprintf("property %q is required when %q is present", depKey, dep.key),
						})
					}
				}
			}
		}

		if len(s.properties) > 0 || len(s.patternProperties) > 0 || s.additionalProps != nil || s.propertyNames != nil {
			for _, k := range sortedMapKeys(objMap) {
				if !budget.step() {
					err := budget.abortError(path, "budget")
					budget.abort(err)
					return append(errs, err)
				}
				v := objMap[k]
				childPath := joinPointer(path, k)

				if s.propertyNames != nil {
					errs = append(errs, s.propertyNames.validate(k, childPath, depth+1, budget)...)
					if budget.exceeded {
						return errs
					}
				}
				matchedPropOrPat := false
				if propSchema, ok := s.properties[k]; ok {
					matchedPropOrPat = true
					errs = append(errs, propSchema.validate(v, childPath, depth+1, budget)...)
					if budget.exceeded {
						return errs
					}
				}
				for _, rule := range s.patternProperties {
					if !budget.step() {
						err := budget.abortError(childPath, "budget")
						budget.abort(err)
						return append(errs, err)
					}
					if rule.re.MatchString(k) {
						matchedPropOrPat = true
						errs = append(errs, rule.schema.validate(v, childPath, depth+1, budget)...)
					}
					if budget.exceeded {
						return errs
					}
				}
				if !matchedPropOrPat && s.additionalProps != nil {
					addErrs := s.additionalProps.validate(v, childPath, depth+1, budget)
					if budget.exceeded {
						return append(errs, addErrs...)
					}
					if len(addErrs) > 0 && s.additionalProps.isBool && !s.additionalProps.boolVal {
						errs = append(errs, ValidationError{
							Path:    childPath,
							Keyword: "additionalProperties",
							Message: fmt.Sprintf("additional property %q is not allowed", k),
						})
					} else {
						errs = append(errs, addErrs...)
					}
				}
				if budget.exceeded {
					return errs
				}
			}
		}
	}

	// 数组约束仅在实例为非空 array 时生效
	if arr, isArr := normalizeSlice(instance); isArr {
		if s.hasMinItems && len(arr) < s.minItems {
			errs = append(errs, ValidationError{Path: path, Keyword: "minItems", Message: fmt.Sprintf("array length %d < minItems %d", len(arr), s.minItems)})
		}
		if s.hasMaxItems && len(arr) > s.maxItems {
			errs = append(errs, ValidationError{Path: path, Keyword: "maxItems", Message: fmt.Sprintf("array length %d > maxItems %d", len(arr), s.maxItems)})
		}
		if s.uniqueItems {
			activeA := make(map[uintptr]bool)
			activeB := make(map[uintptr]bool)
			for i := 0; i < len(arr); i++ {
				if !budget.step() {
					err := budget.abortError(path, "budget")
					budget.abort(err)
					return append(errs, err)
				}
				dupFound := false
				for j := i + 1; j < len(arr); j++ {
					if !budget.step() {
						err := budget.abortError(fmt.Sprintf("%s/%d", path, j), "budget")
						budget.abort(err)
						return append(errs, err)
					}
					eq, limitKind := jsonEqualBounded(arr[i], arr[j], depth+1, budget, activeA, activeB)
					if limitKind != "" {
						err := limitValidationError(fmt.Sprintf("%s/%d", path, j), limitKind)
						budget.abort(err)
						return append(errs, err)
					}
					if eq {
						errs = append(errs, ValidationError{
							Path:    fmt.Sprintf("%s/%d", path, j),
							Keyword: "uniqueItems",
							Message: fmt.Sprintf("array item at index %d duplicates index %d", j, i),
						})
						dupFound = true
						break
					}
				}
				if dupFound {
					break
				}
			}
		}

		// Draft 2020-12: prefixItems 作用于前 N 项，items 仅作用于超出 prefixItems 之后的元素
		itemStart := 0
		if len(s.prefixItems) > 0 {
			limit := len(arr)
			if len(s.prefixItems) < limit {
				limit = len(s.prefixItems)
			}
			for i := 0; i < limit; i++ {
				errs = append(errs, s.prefixItems[i].validate(arr[i], fmt.Sprintf("%s/%d", path, i), depth+1, budget)...)
				if budget.exceeded {
					return errs
				}
			}
			itemStart = len(s.prefixItems)
		}
		if s.items != nil {
			for i := itemStart; i < len(arr); i++ {
				errs = append(errs, s.items.validate(arr[i], fmt.Sprintf("%s/%d", path, i), depth+1, budget)...)
				if budget.exceeded {
					return errs
				}
			}
		}

		if s.contains != nil {
			matches := 0
			for _, elem := range arr {
				if len(s.contains.validate(elem, path, depth+1, budget)) == 0 && !budget.exceeded {
					matches++
				}
				if budget.exceeded {
					return append(errs, budget.abortError(path, "budget"))
				}
			}
			minReq := 1
			kw := "contains"
			if s.hasMinContains {
				minReq = s.minContains
				kw = "minContains"
			}
			if matches < minReq {
				errs = append(errs, ValidationError{Path: path, Keyword: kw, Message: fmt.Sprintf("array matched %d items against contains (minimum %d)", matches, minReq)})
			}
			if s.hasMaxContains && matches > s.maxContains {
				errs = append(errs, ValidationError{Path: path, Keyword: "maxContains", Message: fmt.Sprintf("array matched %d items against contains (maximum %d)", matches, s.maxContains)})
			}
		}
	}

	// 组合子句
	for _, sub := range s.allOf {
		errs = append(errs, sub.validate(instance, path, depth+1, budget)...)
		if budget.exceeded {
			return errs
		}
	}
	if len(s.anyOf) > 0 {
		matched := false
		for _, sub := range s.anyOf {
			if len(sub.validate(instance, path, depth+1, budget)) == 0 && !budget.exceeded {
				matched = true
				break
			}
			if budget.exceeded {
				return append(errs, budget.abortError(path, "budget"))
			}
		}
		if !matched {
			errs = append(errs, ValidationError{Path: path, Keyword: "anyOf", Message: "value does not satisfy any schema in anyOf"})
		}
	}
	if len(s.oneOf) > 0 {
		count := 0
		for _, sub := range s.oneOf {
			if len(sub.validate(instance, path, depth+1, budget)) == 0 && !budget.exceeded {
				count++
			}
			if budget.exceeded {
				return append(errs, budget.abortError(path, "budget"))
			}
		}
		if count != 1 {
			errs = append(errs, ValidationError{Path: path, Keyword: "oneOf", Message: fmt.Sprintf("value matched %d schemas in oneOf (must match exactly 1)", count)})
		}
	}
	if s.not != nil {
		notErrs := s.not.validate(instance, path, depth+1, budget)
		if budget.exceeded {
			return append(errs, budget.abortError(path, "budget"))
		}
		if len(notErrs) == 0 {
			errs = append(errs, ValidationError{Path: path, Keyword: "not", Message: "value must not satisfy schema in not"})
		}
	}
	if s.ifNode != nil {
		ifErrs := s.ifNode.validate(instance, path, depth+1, budget)
		if budget.exceeded {
			return append(errs, budget.abortError(path, "budget"))
		}
		if len(ifErrs) == 0 {
			if s.thenNode != nil {
				errs = append(errs, s.thenNode.validate(instance, path, depth+1, budget)...)
			}
		} else if s.elseNode != nil {
			errs = append(errs, s.elseNode.validate(instance, path, depth+1, budget)...)
		}
	}

	return errs
}

func resolveJSONPointer(root any, ref string) (string, any, error) {
	if ref == "#" {
		return "#", root, nil
	}
	if !strings.HasPrefix(ref, "#/") {
		return "", nil, fmt.Errorf("only local JSON pointer refs (#/...) are supported, got %q", ref)
	}
	cur := root
	parts := strings.Split(ref[2:], "/")
	normParts := make([]string, len(parts))
	for i, rawToken := range parts {
		unescaped, err := url.PathUnescape(rawToken)
		if err != nil {
			return "", nil, fmt.Errorf("malformed URI escape in pointer %q: %w", ref, err)
		}
		token := strings.ReplaceAll(strings.ReplaceAll(unescaped, "~1", "/"), "~0", "~")
		normParts[i] = escapeJSONPointer(token)
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return "", nil, fmt.Errorf("pointer segment %q not found", token)
			}
			cur = next
		default:
			if arr, ok := normalizeSlice(cur); ok {
				if !isStrictArrayIndex(token) {
					return "", nil, fmt.Errorf("invalid RFC 6901 array index %q", token)
				}
				idx, err := strconv.Atoi(token)
				if err != nil || idx < 0 || idx >= len(arr) {
					return "", nil, fmt.Errorf("array pointer index out of bounds %q", token)
				}
				cur = arr[idx]
				continue
			}
			return "", nil, fmt.Errorf("cannot traverse into %T at segment %q", cur, token)
		}
	}
	return "#/" + strings.Join(normParts, "/"), cur, nil
}

func isStrictArrayIndex(token string) bool {
	if token == "0" {
		return true
	}
	if len(token) == 0 || token[0] < '1' || token[0] > '9' {
		return false
	}
	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	return true
}

func escapeJSONPointer(token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	return strings.ReplaceAll(token, "/", "~1")
}

func joinPointer(base, key string) string {
	return base + "/" + escapeJSONPointer(key)
}

func parseTypeConstraint(raw any) ([]string, error) {
	switch tv := raw.(type) {
	case string:
		if !isAllowedJSONType(tv) {
			return nil, fmt.Errorf("unknown JSON schema type %q", tv)
		}
		return []string{tv}, nil
	case []string:
		if len(tv) == 0 {
			return nil, errors.New("type array cannot be empty")
		}
		seen := make(map[string]bool, len(tv))
		for _, t := range tv {
			if !isAllowedJSONType(t) || seen[t] {
				return nil, fmt.Errorf("invalid or duplicate JSON schema type %q", t)
			}
			seen[t] = true
		}
		return append([]string(nil), tv...), nil
	case []any:
		if len(tv) == 0 {
			return nil, errors.New("type array cannot be empty")
		}
		seen := make(map[string]bool, len(tv))
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok || !isAllowedJSONType(s) || seen[s] {
				return nil, fmt.Errorf("invalid or duplicate JSON schema type entry %v", item)
			}
			seen[s] = true
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("type must be string or array of strings, got %T", raw)
	}
}

func isAllowedJSONType(t string) bool {
	switch t {
	case "null", "boolean", "object", "array", "number", "integer", "string":
		return true
	default:
		return false
	}
}

func parseUniqueStringList(raw any) ([]string, error) {
	switch tv := raw.(type) {
	case []string:
		seen := make(map[string]bool, len(tv))
		for _, s := range tv {
			if seen[s] {
				return nil, fmt.Errorf("duplicate string element %q", s)
			}
			seen[s] = true
		}
		return append([]string(nil), tv...), nil
	case []any:
		seen := make(map[string]bool, len(tv))
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("expected string element, got %T", item)
			}
			if seen[s] {
				return nil, fmt.Errorf("duplicate string element %q", s)
			}
			seen[s] = true
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected string array, got %T", raw)
	}
}

func parseFloatKeyword(m map[string]any, key string) (float64, bool, error) {
	raw, exists := m[key]
	if !exists {
		return 0, false, nil
	}
	v, ok := toFloat64(raw)
	if !ok {
		return 0, false, fmt.Errorf("expected finite number, got %T", raw)
	}
	return v, true, nil
}

func parseNonNegIntKeyword(m map[string]any, key string) (int, bool, error) {
	raw, exists := m[key]
	if !exists {
		return 0, false, nil
	}
	v, ok := toFloat64(raw)
	if !ok || v < 0 || math.Trunc(v) != v || v > float64(math.MaxInt32) {
		return 0, false, fmt.Errorf("expected non-negative integer, got %v", raw)
	}
	return int(v), true, nil
}

func isNullValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Ptr, reflect.Interface:
		return rv.IsNil()
	default:
		return false
	}
}

func matchesAnyType(instance any, allowed []string) bool {
	for _, t := range allowed {
		switch t {
		case "null":
			if isNullValue(instance) {
				return true
			}
		case "boolean":
			if _, ok := instance.(bool); ok {
				return true
			}
		case "string":
			if _, ok := instance.(string); ok {
				return true
			}
		case "number":
			if _, ok := toFloat64(instance); ok {
				return true
			}
		case "integer":
			if isIntegerValue(instance) {
				return true
			}
		case "object":
			if isObjectValue(instance) {
				return true
			}
		case "array":
			if isArrayValue(instance) {
				return true
			}
		}
	}
	return false
}

func describeType(v any) string {
	if isNullValue(v) {
		return "null"
	}
	switch v.(type) {
	case bool:
		return "boolean"
	case string:
		return "string"
	default:
		if isIntegerValue(v) {
			return "integer"
		}
		if _, ok := toFloat64(v); ok {
			return "number"
		}
		if isObjectValue(v) {
			return "object"
		}
		if isArrayValue(v) {
			return "array"
		}
		return fmt.Sprintf("%T", v)
	}
}

func isObjectValue(v any) bool {
	if isNullValue(v) {
		return false
	}
	switch v.(type) {
	case map[string]any, map[string]string:
		return true
	default:
		return false
	}
}

func isArrayValue(v any) bool {
	if isNullValue(v) {
		return false
	}
	switch v.(type) {
	case []any, []string, []int, []float64, []map[string]any:
		return true
	default:
		return reflect.ValueOf(v).Kind() == reflect.Slice
	}
}

func isIntegerValue(v any) bool {
	switch tv := v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case json.Number:
		r, ok := toBigRat(tv)
		return ok && r.IsInt()
	case float32:
		f := float64(tv)
		return !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f
	case float64:
		return !math.IsNaN(tv) && !math.IsInf(tv, 0) && math.Trunc(tv) == tv
	default:
		return false
	}
}

func toFloat64(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return tv, true
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(tv), true
	case int8:
		return float64(tv), true
	case int16:
		return float64(tv), true
	case int32:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case uint:
		return float64(tv), true
	case uint8:
		return float64(tv), true
	case uint16:
		return float64(tv), true
	case uint32:
		return float64(tv), true
	case uint64:
		return float64(tv), true
	case json.Number:
		f, err := tv.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func toBigRat(v any) (*big.Rat, bool) {
	switch tv := v.(type) {
	case int:
		return new(big.Rat).SetInt64(int64(tv)), true
	case int8:
		return new(big.Rat).SetInt64(int64(tv)), true
	case int16:
		return new(big.Rat).SetInt64(int64(tv)), true
	case int32:
		return new(big.Rat).SetInt64(int64(tv)), true
	case int64:
		return new(big.Rat).SetInt64(tv), true
	case uint:
		return new(big.Rat).SetUint64(uint64(tv)), true
	case uint8:
		return new(big.Rat).SetUint64(uint64(tv)), true
	case uint16:
		return new(big.Rat).SetUint64(uint64(tv)), true
	case uint32:
		return new(big.Rat).SetUint64(uint64(tv)), true
	case uint64:
		return new(big.Rat).SetUint64(tv), true
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		s := strconv.FormatFloat(f, 'g', -1, 32)
		r, ok := new(big.Rat).SetString(s)
		return r, ok
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, false
		}
		s := strconv.FormatFloat(tv, 'g', -1, 64)
		r, ok := new(big.Rat).SetString(s)
		return r, ok
	case json.Number:
		s := tv.String()
		if !isSafeJSONNumberForBigRat(s) {
			return nil, false
		}
		r, ok := new(big.Rat).SetString(s)
		return r, ok
	default:
		return nil, false
	}
}

func isSafeJSONNumberForBigRat(s string) bool {
	if len(s) == 0 || len(s) > maxBigRatInputLen {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i >= len(s) {
			return false
		}
	}
	intStart := i
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i == intStart {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		fracStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i >= len(s) {
			return false
		}
		neg := false
		if s[i] == '+' || s[i] == '-' {
			neg = s[i] == '-'
			i++
		}
		expStart := i
		exp := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			d := int(s[i] - '0')
			if exp < 100000 {
				exp = exp*10 + d
			}
			i++
		}
		if i == expStart {
			return false
		}
		if neg {
			exp = -exp
		}
		if exp < minBigRatExponent || exp > maxBigRatExponent {
			return false
		}
	}
	if i != len(s) {
		return false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return false
	}
	return true
}

func asObjectMap(v any) (map[string]any, bool) {
	if isNullValue(v) {
		return nil, false
	}
	switch tv := v.(type) {
	case map[string]any:
		return tv, true
	case map[string]string:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func normalizeSlice(v any) ([]any, bool) {
	if isNullValue(v) {
		return nil, false
	}
	switch tv := v.(type) {
	case []any:
		return tv, true
	case []string:
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out, true
	case []int:
		out := make([]any, len(tv))
		for i, n := range tv {
			out[i] = n
		}
		return out, true
	case []float64:
		out := make([]any, len(tv))
		for i, n := range tv {
			out[i] = n
		}
		return out, true
	case []map[string]any:
		out := make([]any, len(tv))
		for i, m := range tv {
			out[i] = m
		}
		return out, true
	default:
		rv := reflect.ValueOf(v)
		if rv.Kind() != reflect.Slice {
			return nil, false
		}
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = rv.Index(i).Interface()
		}
		return out, true
	}
}

func containerPtr(v any) (uintptr, bool) {
	if v == nil {
		return 0, false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Ptr:
		if rv.IsNil() {
			return 0, false
		}
		p := rv.Pointer()
		return p, p != 0
	case reflect.Slice:
		if rv.IsNil() || rv.Len() == 0 {
			return 0, false
		}
		p := rv.Pointer()
		return p, p != 0
	default:
		return 0, false
	}
}

func jsonEqual(a, b any) bool {
	eq, limitKind := jsonEqualBounded(a, b, 0, nil, make(map[uintptr]bool), make(map[uintptr]bool))
	return limitKind == "" && eq
}

func jsonEqualBounded(a, b any, depth int, budget *evalBudget, activeA, activeB map[uintptr]bool) (bool, string) {
	if budget != nil && !budget.step() {
		return false, "budget"
	}
	if depth > maxSchemaDepth {
		return false, "depth"
	}
	if isNullValue(a) || isNullValue(b) {
		return isNullValue(a) && isNullValue(b), ""
	}
	if ra, oka := toBigRat(a); oka {
		if rb, okb := toBigRat(b); okb {
			return ra.Cmp(rb) == 0, ""
		}
		return false, ""
	}
	if ptrA, ok := containerPtr(a); ok {
		if activeA[ptrA] {
			return false, "cycle"
		}
		activeA[ptrA] = true
		defer delete(activeA, ptrA)
	}
	if ptrB, ok := containerPtr(b); ok {
		if activeB[ptrB] {
			return false, "cycle"
		}
		activeB[ptrB] = true
		defer delete(activeB, ptrB)
	}
	if sa, oka := normalizeSlice(a); oka {
		sb, okb := normalizeSlice(b)
		if !okb || len(sa) != len(sb) {
			return false, ""
		}
		for i := range sa {
			eq, limitKind := jsonEqualBounded(sa[i], sb[i], depth+1, budget, activeA, activeB)
			if limitKind != "" {
				return false, limitKind
			}
			if !eq {
				return false, ""
			}
		}
		return true, ""
	}
	if ma, oka := asObjectMap(a); oka {
		mb, okb := asObjectMap(b)
		if !okb || len(ma) != len(mb) {
			return false, ""
		}
		for k, va := range ma {
			vb, exists := mb[k]
			if !exists {
				return false, ""
			}
			eq, limitKind := jsonEqualBounded(va, vb, depth+1, budget, activeA, activeB)
			if limitKind != "" {
				return false, limitKind
			}
			if !eq {
				return false, ""
			}
		}
		return true, ""
	}
	switch va := a.(type) {
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb, ""
	case string:
		vb, ok := b.(string)
		return ok && va == vb, ""
	default:
		return reflectEqualBounded(reflect.ValueOf(a), reflect.ValueOf(b), depth+1, budget, activeA, activeB)
	}
}

func reflectEqualBounded(va, vb reflect.Value, depth int, budget *evalBudget, activeA, activeB map[uintptr]bool) (bool, string) {
	if budget != nil && !budget.step() {
		return false, "budget"
	}
	if depth > maxSchemaDepth {
		return false, "depth"
	}
	if !va.IsValid() || !vb.IsValid() {
		return !va.IsValid() && !vb.IsValid(), ""
	}
	if va.Type() != vb.Type() {
		return false, ""
	}
	switch va.Kind() {
	case reflect.Bool:
		return va.Bool() == vb.Bool(), ""
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return va.Int() == vb.Int(), ""
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return va.Uint() == vb.Uint(), ""
	case reflect.Float32, reflect.Float64:
		return va.Float() == vb.Float(), ""
	case reflect.String:
		return va.String() == vb.String(), ""
	case reflect.Ptr, reflect.Interface:
		if va.IsNil() || vb.IsNil() {
			return va.IsNil() && vb.IsNil(), ""
		}
		if va.Kind() == reflect.Ptr {
			pa, pb := va.Pointer(), vb.Pointer()
			if pa != 0 {
				if activeA[pa] {
					return false, "cycle"
				}
				activeA[pa] = true
				defer delete(activeA, pa)
			}
			if pb != 0 {
				if activeB[pb] {
					return false, "cycle"
				}
				activeB[pb] = true
				defer delete(activeB, pb)
			}
		}
		return reflectEqualBounded(va.Elem(), vb.Elem(), depth+1, budget, activeA, activeB)
	case reflect.Slice:
		if va.IsNil() || vb.IsNil() {
			return va.IsNil() && vb.IsNil(), ""
		}
		if va.Len() != vb.Len() {
			return false, ""
		}
		if va.Len() > 0 {
			pa, pb := va.Pointer(), vb.Pointer()
			if pa != 0 {
				if activeA[pa] {
					return false, "cycle"
				}
				activeA[pa] = true
				defer delete(activeA, pa)
			}
			if pb != 0 {
				if activeB[pb] {
					return false, "cycle"
				}
				activeB[pb] = true
				defer delete(activeB, pb)
			}
		}
		for i := 0; i < va.Len(); i++ {
			eq, limitKind := reflectEqualBounded(va.Index(i), vb.Index(i), depth+1, budget, activeA, activeB)
			if limitKind != "" || !eq {
				return false, limitKind
			}
		}
		return true, ""
	case reflect.Array:
		for i := 0; i < va.Len(); i++ {
			eq, limitKind := reflectEqualBounded(va.Index(i), vb.Index(i), depth+1, budget, activeA, activeB)
			if limitKind != "" || !eq {
				return false, limitKind
			}
		}
		return true, ""
	case reflect.Map:
		if va.IsNil() || vb.IsNil() {
			return va.IsNil() && vb.IsNil(), ""
		}
		if va.Len() != vb.Len() {
			return false, ""
		}
		pa, pb := va.Pointer(), vb.Pointer()
		if pa != 0 {
			if activeA[pa] {
				return false, "cycle"
			}
			activeA[pa] = true
			defer delete(activeA, pa)
		}
		if pb != 0 {
			if activeB[pb] {
				return false, "cycle"
			}
			activeB[pb] = true
			defer delete(activeB, pb)
		}
		iter := va.MapRange()
		for iter.Next() {
			vbVal := vb.MapIndex(iter.Key())
			if !vbVal.IsValid() {
				return false, ""
			}
			eq, limitKind := reflectEqualBounded(iter.Value(), vbVal, depth+1, budget, activeA, activeB)
			if limitKind != "" || !eq {
				return false, limitKind
			}
		}
		return true, ""
	case reflect.Struct:
		for i := 0; i < va.NumField(); i++ {
			if !va.Field(i).CanInterface() {
				continue
			}
			eq, limitKind := reflectEqualBounded(va.Field(i), vb.Field(i), depth+1, budget, activeA, activeB)
			if limitKind != "" || !eq {
				return false, limitKind
			}
		}
		return true, ""
	default:
		return false, ""
	}
}

func cloneSchemaAnyValue(v any, depth int, steps *int, active map[uintptr]bool) (any, error) {
	*steps++
	if *steps > maxCloneNodes {
		return nil, fmt.Errorf("value clone exceeds maximum node budget %d", maxCloneNodes)
	}
	if depth > maxSchemaDepth {
		return nil, fmt.Errorf("value exceeds maximum nesting depth %d", maxSchemaDepth)
	}
	switch tv := v.(type) {
	case map[string]any:
		if ptr, ok := containerPtr(tv); ok {
			if active[ptr] {
				return nil, errors.New("cyclic object reference detected")
			}
			active[ptr] = true
			defer delete(active, ptr)
		}
		if tv == nil {
			return (map[string]any)(nil), nil
		}
		cp := make(map[string]any, len(tv))
		for k, val := range tv {
			cloned, err := cloneSchemaAnyValue(val, depth+1, steps, active)
			if err != nil {
				return nil, err
			}
			cp[k] = cloned
		}
		return cp, nil
	case map[string]string:
		if tv == nil {
			return (map[string]string)(nil), nil
		}
		cp := make(map[string]string, len(tv))
		for k, val := range tv {
			cp[k] = val
		}
		return cp, nil
	case []any:
		*steps-- // cloneSchemaAnySlice 会重新计入当前切片节点
		return cloneSchemaAnySlice(tv, depth, steps, active)
	case []string:
		if tv == nil {
			return ([]string)(nil), nil
		}
		return append([]string(nil), tv...), nil
	case []int:
		if tv == nil {
			return ([]int)(nil), nil
		}
		return append([]int(nil), tv...), nil
	case []float64:
		if tv == nil {
			return ([]float64)(nil), nil
		}
		return append([]float64(nil), tv...), nil
	case []map[string]any:
		if ptr, ok := containerPtr(tv); ok {
			if active[ptr] {
				return nil, errors.New("cyclic array reference detected")
			}
			active[ptr] = true
			defer delete(active, ptr)
		}
		if tv == nil {
			return ([]map[string]any)(nil), nil
		}
		cp := make([]map[string]any, len(tv))
		for i, m := range tv {
			cloned, err := cloneSchemaAnyValue(m, depth+1, steps, active)
			if err != nil {
				return nil, err
			}
			cp[i], _ = cloned.(map[string]any)
		}
		return cp, nil
	default:
		if v == nil {
			return nil, nil
		}
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Map:
			if rv.IsNil() {
				return v, nil
			}
			if ptr, ok := containerPtr(v); ok {
				if active[ptr] {
					return nil, errors.New("cyclic object reference detected")
				}
				active[ptr] = true
				defer delete(active, ptr)
			}
			cp := reflect.MakeMapWithSize(rv.Type(), rv.Len())
			iter := rv.MapRange()
			for iter.Next() {
				cloned, err := cloneSchemaAnyValue(iter.Value().Interface(), depth+1, steps, active)
				if err != nil {
					return nil, err
				}
				if cloned == nil {
					cp.SetMapIndex(iter.Key(), reflect.Zero(rv.Type().Elem()))
				} else {
					cp.SetMapIndex(iter.Key(), reflect.ValueOf(cloned))
				}
			}
			return cp.Interface(), nil
		case reflect.Slice:
			if rv.IsNil() {
				return v, nil
			}
			if ptr, ok := containerPtr(v); ok {
				if active[ptr] {
					return nil, errors.New("cyclic array reference detected")
				}
				active[ptr] = true
				defer delete(active, ptr)
			}
			cp := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
			for i := 0; i < rv.Len(); i++ {
				cloned, err := cloneSchemaAnyValue(rv.Index(i).Interface(), depth+1, steps, active)
				if err != nil {
					return nil, err
				}
				if cloned != nil {
					cp.Index(i).Set(reflect.ValueOf(cloned))
				}
			}
			return cp.Interface(), nil
		default:
			return tv, nil
		}
	}
}

func cloneSchemaAnySlice(s []any, depth int, steps *int, active map[uintptr]bool) ([]any, error) {
	*steps++
	if *steps > maxCloneNodes {
		return nil, fmt.Errorf("value clone exceeds maximum node budget %d", maxCloneNodes)
	}
	if depth > maxSchemaDepth {
		return nil, fmt.Errorf("value exceeds maximum nesting depth %d", maxSchemaDepth)
	}
	if ptr, ok := containerPtr(s); ok {
		if active[ptr] {
			return nil, errors.New("cyclic array reference detected")
		}
		active[ptr] = true
		defer delete(active, ptr)
	}
	if s == nil {
		return nil, nil
	}
	cp := make([]any, len(s))
	for i, v := range s {
		cloned, err := cloneSchemaAnyValue(v, depth+1, steps, active)
		if err != nil {
			return nil, err
		}
		cp[i] = cloned
	}
	return cp, nil
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
