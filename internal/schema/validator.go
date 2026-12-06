package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxRefDepth = 64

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

	hasMinimum       bool
	minimum          float64
	hasMaximum       bool
	maximum          float64
	hasExclMinimum   bool
	exclMinimum      float64
	hasExclMaximum   bool
	exclMaximum      float64
	hasMultipleOf    bool
	multipleOf       float64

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
	dependentRequired map[string][]string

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

	allOf   []*Schema
	anyOf   []*Schema
	oneOf   []*Schema
	not     *Schema
	ifNode  *Schema
	thenNode *Schema
	elseNode *Schema
}

type compileContext struct {
	rawRoot any
	byPtr   map[string]*Schema
}

// Compile 编译并预校验 JSON Schema（支持 Draft 2020-12 布尔/对象模式、$defs/$ref、正则表达式与数值约束）。
func Compile(raw any) (*Schema, error) {
	ctx := &compileContext{
		rawRoot: raw,
		byPtr:   make(map[string]*Schema),
	}
	return compileNode(ctx, raw, "#")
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
	return s.validate(instance, "", 0)
}

func compileNode(ctx *compileContext, raw any, ptr string) (*Schema, error) {
	if existing, ok := ctx.byPtr[ptr]; ok {
		return existing, nil
	}
	if raw == nil {
		// 空 ContractSchema（nil）在 EvoRegistry 中语义为“未配置约束，默认放行”
		return &Schema{}, nil
	}
	switch tv := raw.(type) {
	case bool:
		sc := &Schema{isBool: true, boolVal: tv}
		ctx.byPtr[ptr] = sc
		return sc, nil
	case map[string]any:
		sc := &Schema{}
		ctx.byPtr[ptr] = sc
		if err := compileObjectSchema(ctx, sc, tv, ptr); err != nil {
			delete(ctx.byPtr, ptr)
			return nil, err
		}
		return sc, nil
	default:
		return nil, fmt.Errorf("schema at %s must be object, boolean, or nil, got %T", ptr, raw)
	}
}

func compileObjectSchema(ctx *compileContext, sc *Schema, m map[string]any, ptr string) error {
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
				if _, err := compileNode(ctx, defsMap[k], defPtr); err != nil {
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
		targetRaw, err := resolveJSONPointer(ctx.rawRoot, refStr)
		if err != nil {
			return fmt.Errorf("%s/$ref %q: %w", ptr, refStr, err)
		}
		refNode, err := compileNode(ctx, targetRaw, refStr)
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
		sc.hasEnum = true
		sc.enumVals = vals
	}
	if constVal, exists := m["const"]; exists {
		sc.hasConst = true
		sc.constVal = constVal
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
	if v, ok, err := parseFloatKeyword(m, "multipleOf"); err != nil {
		return fmt.Errorf("%s/multipleOf: %w", ptr, err)
	} else if ok {
		if v <= 0 {
			return fmt.Errorf("%s/multipleOf must be > 0, got %v", ptr, v)
		}
		sc.hasMultipleOf = true
		sc.multipleOf = v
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
		reqList, err := parseStringList(rawReq)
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
			sub, err := compileNode(ctx, propsMap[k], ptr+"/properties/"+escapeJSONPointer(k))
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
			sub, err := compileNode(ctx, ppMap[pat], ptr+"/patternProperties/"+escapeJSONPointer(pat))
			if err != nil {
				return err
			}
			sc.patternProperties = append(sc.patternProperties, patternPropRule{raw: pat, re: re, schema: sub})
		}
	}
	if rawAddProps, exists := m["additionalProperties"]; exists {
		sub, err := compileNode(ctx, rawAddProps, ptr+"/additionalProperties")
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
		sub, err := compileNode(ctx, rawPropNames, ptr+"/propertyNames")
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
		sc.dependentRequired = make(map[string][]string, len(drMap))
		for _, k := range sortedMapKeys(drMap) {
			list, err := parseStringList(drMap[k])
			if err != nil {
				return fmt.Errorf("%s/dependentRequired[%q]: %w", ptr, k, err)
			}
			sc.dependentRequired[k] = list
		}
	}

	if rawPrefix, exists := m["prefixItems"]; exists {
		arr, ok := normalizeSlice(rawPrefix)
		if !ok || len(arr) == 0 {
			return fmt.Errorf("%s/prefixItems must be a non-empty array", ptr)
		}
		sc.prefixItems = make([]*Schema, len(arr))
		for i, item := range arr {
			sub, err := compileNode(ctx, item, fmt.Sprintf("%s/prefixItems/%d", ptr, i))
			if err != nil {
				return err
			}
			sc.prefixItems[i] = sub
		}
	}
	if rawItems, exists := m["items"]; exists {
		sub, err := compileNode(ctx, rawItems, ptr+"/items")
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
		sub, err := compileNode(ctx, rawContains, ptr+"/contains")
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

	if subs, err := compileSchemaArray(ctx, m, "allOf", ptr); err != nil {
		return err
	} else {
		sc.allOf = subs
	}
	if subs, err := compileSchemaArray(ctx, m, "anyOf", ptr); err != nil {
		return err
	} else {
		sc.anyOf = subs
	}
	if subs, err := compileSchemaArray(ctx, m, "oneOf", ptr); err != nil {
		return err
	} else {
		sc.oneOf = subs
	}
	if rawNot, exists := m["not"]; exists {
		sub, err := compileNode(ctx, rawNot, ptr+"/not")
		if err != nil {
			return err
		}
		sc.not = sub
	}
	if rawIf, exists := m["if"]; exists {
		sub, err := compileNode(ctx, rawIf, ptr+"/if")
		if err != nil {
			return err
		}
		sc.ifNode = sub
	}
	if rawThen, exists := m["then"]; exists {
		sub, err := compileNode(ctx, rawThen, ptr+"/then")
		if err != nil {
			return err
		}
		sc.thenNode = sub
	}
	if rawElse, exists := m["else"]; exists {
		sub, err := compileNode(ctx, rawElse, ptr+"/else")
		if err != nil {
			return err
		}
		sc.elseNode = sub
	}
	return nil
}

func compileSchemaArray(ctx *compileContext, m map[string]any, key, ptr string) ([]*Schema, error) {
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
		sub, err := compileNode(ctx, item, fmt.Sprintf("%s/%s/%d", ptr, key, i))
		if err != nil {
			return nil, err
		}
		out[i] = sub
	}
	return out, nil
}

func (s *Schema) validate(instance any, path string, depth int) []ValidationError {
	if s.isBool {
		if !s.boolVal {
			return []ValidationError{{Path: path, Keyword: "false", Message: "value disallowed by false schema"}}
		}
		return nil
	}

	var errs []ValidationError

	if s.hasRef && s.refNode != nil {
		if depth >= maxRefDepth {
			return []ValidationError{{Path: path, Keyword: "$ref", Message: fmt.Sprintf("max reference recursion depth (%d) exceeded at %s", maxRefDepth, s.refStr)}}
		}
		errs = append(errs, s.refNode.validate(instance, path, depth+1)...)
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
		for _, candidate := range s.enumVals {
			if jsonEqual(instance, candidate) {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, ValidationError{Path: path, Keyword: "enum", Message: "value is not one of allowed enum values"})
		}
	}

	if s.hasConst && !jsonEqual(instance, s.constVal) {
		errs = append(errs, ValidationError{Path: path, Keyword: "const", Message: "value does not match const constraint"})
	}

	// 数值约束仅在实例为数字时生效（遵循 JSON Schema 关键词类型无关原则）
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
		if s.hasMultipleOf {
			quot := numVal / s.multipleOf
			if math.IsInf(quot, 0) || math.IsNaN(quot) || math.Abs(quot-math.Round(quot)) > 1e-9*math.Max(1, math.Abs(quot)) {
				errs = append(errs, ValidationError{Path: path, Keyword: "multipleOf", Message: fmt.Sprintf("%v is not a multiple of %v", numVal, s.multipleOf)})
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

	// 对象约束仅在实例为 object (map) 时生效
	if objMap, isObj := asObjectMap(instance); isObj {
		for _, reqKey := range s.required {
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
		if len(s.dependentRequired) > 0 {
			for _, trigKey := range sortedStringListKeys(s.dependentRequired) {
				if _, present := objMap[trigKey]; present {
					for _, depKey := range s.dependentRequired[trigKey] {
						if _, ok := objMap[depKey]; !ok {
							errs = append(errs, ValidationError{
								Path:    joinPointer(path, depKey),
								Keyword: "dependentRequired",
								Message: fmt.Sprintf("property %q is required when %q is present", depKey, trigKey),
							})
						}
					}
				}
			}
		}

		objKeys := sortedMapKeys(objMap)
		for _, k := range objKeys {
			v := objMap[k]
			childPath := joinPointer(path, k)

			if s.propertyNames != nil {
				errs = append(errs, s.propertyNames.validate(k, childPath, depth)...)
			}
			matchedPropOrPat := false
			if propSchema, ok := s.properties[k]; ok {
				matchedPropOrPat = true
				errs = append(errs, propSchema.validate(v, childPath, depth)...)
			}
			for _, rule := range s.patternProperties {
				if rule.re.MatchString(k) {
					matchedPropOrPat = true
					errs = append(errs, rule.schema.validate(v, childPath, depth)...)
				}
			}
			if !matchedPropOrPat && s.additionalProps != nil {
				addErrs := s.additionalProps.validate(v, childPath, depth)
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
		}
	}

	// 数组约束仅在实例为 array 时生效
	if arr, isArr := normalizeSlice(instance); isArr {
		if s.hasMinItems && len(arr) < s.minItems {
			errs = append(errs, ValidationError{Path: path, Keyword: "minItems", Message: fmt.Sprintf("array length %d < minItems %d", len(arr), s.minItems)})
		}
		if s.hasMaxItems && len(arr) > s.maxItems {
			errs = append(errs, ValidationError{Path: path, Keyword: "maxItems", Message: fmt.Sprintf("array length %d > maxItems %d", len(arr), s.maxItems)})
		}
		if s.uniqueItems {
			for i := 0; i < len(arr); i++ {
				dupFound := false
				for j := i + 1; j < len(arr); j++ {
					if jsonEqual(arr[i], arr[j]) {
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
				errs = append(errs, s.prefixItems[i].validate(arr[i], fmt.Sprintf("%s/%d", path, i), depth)...)
			}
			itemStart = len(s.prefixItems)
		}
		if s.items != nil {
			for i := itemStart; i < len(arr); i++ {
				errs = append(errs, s.items.validate(arr[i], fmt.Sprintf("%s/%d", path, i), depth)...)
			}
		}

		if s.contains != nil {
			matches := 0
			for _, elem := range arr {
				if len(s.contains.validate(elem, path, depth)) == 0 {
					matches++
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
		errs = append(errs, sub.validate(instance, path, depth)...)
	}
	if len(s.anyOf) > 0 {
		matched := false
		for _, sub := range s.anyOf {
			if len(sub.validate(instance, path, depth)) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, ValidationError{Path: path, Keyword: "anyOf", Message: "value does not satisfy any schema in anyOf"})
		}
	}
	if len(s.oneOf) > 0 {
		count := 0
		for _, sub := range s.oneOf {
			if len(sub.validate(instance, path, depth)) == 0 {
				count++
			}
		}
		if count != 1 {
			errs = append(errs, ValidationError{Path: path, Keyword: "oneOf", Message: fmt.Sprintf("value matched %d schemas in oneOf (must match exactly 1)", count)})
		}
	}
	if s.not != nil && len(s.not.validate(instance, path, depth)) == 0 {
		errs = append(errs, ValidationError{Path: path, Keyword: "not", Message: "value must not satisfy schema in not"})
	}
	if s.ifNode != nil {
		if len(s.ifNode.validate(instance, path, depth)) == 0 {
			if s.thenNode != nil {
				errs = append(errs, s.thenNode.validate(instance, path, depth)...)
			}
		} else if s.elseNode != nil {
			errs = append(errs, s.elseNode.validate(instance, path, depth)...)
		}
	}

	return errs
}

func resolveJSONPointer(root any, ref string) (any, error) {
	if ref == "#" {
		return root, nil
	}
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("only local JSON pointer refs (#/...) are supported, got %q", ref)
	}
	cur := root
	parts := strings.Split(ref[2:], "/")
	for _, rawToken := range parts {
		unescaped, err := url.PathUnescape(rawToken)
		if err != nil {
			unescaped = rawToken
		}
		token := strings.ReplaceAll(strings.ReplaceAll(unescaped, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, fmt.Errorf("pointer segment %q not found", token)
			}
			cur = next
		default:
			if arr, ok := normalizeSlice(cur); ok {
				idx, err := strconv.Atoi(token)
				if err != nil || idx < 0 || idx >= len(arr) {
					return nil, fmt.Errorf("invalid array pointer index %q", token)
				}
				cur = arr[idx]
				continue
			}
			return nil, fmt.Errorf("cannot traverse into %T at segment %q", cur, token)
		}
	}
	return cur, nil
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
		for _, t := range tv {
			if !isAllowedJSONType(t) {
				return nil, fmt.Errorf("unknown JSON schema type %q", t)
			}
		}
		return append([]string(nil), tv...), nil
	case []any:
		if len(tv) == 0 {
			return nil, errors.New("type array cannot be empty")
		}
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok || !isAllowedJSONType(s) {
				return nil, fmt.Errorf("invalid JSON schema type entry %v", item)
			}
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

func parseStringList(raw any) ([]string, error) {
	switch tv := raw.(type) {
	case []string:
		return append([]string(nil), tv...), nil
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("expected string element, got %T", item)
			}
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

func matchesAnyType(instance any, allowed []string) bool {
	for _, t := range allowed {
		switch t {
		case "null":
			if instance == nil {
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
			if _, ok := asObjectMap(instance); ok {
				return true
			}
		case "array":
			if _, ok := normalizeSlice(instance); ok {
				return true
			}
		}
	}
	return false
}

func describeType(v any) string {
	if v == nil {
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
		if _, ok := asObjectMap(v); ok {
			return "object"
		}
		if _, ok := normalizeSlice(v); ok {
			return "array"
		}
		return fmt.Sprintf("%T", v)
	}
}

func isIntegerValue(v any) bool {
	switch tv := v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case json.Number:
		s := tv.String()
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true
		}
		f, err := strconv.ParseFloat(s, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f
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

func asObjectMap(v any) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil, false
		}
		return tv, true
	case map[string]string:
		if tv == nil {
			return nil, false
		}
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
	if v == nil {
		return nil, false
	}
	switch tv := v.(type) {
	case []any:
		if tv == nil {
			return nil, false
		}
		return tv, true
	case []string:
		if tv == nil {
			return nil, false
		}
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out, true
	case []int:
		if tv == nil {
			return nil, false
		}
		out := make([]any, len(tv))
		for i, n := range tv {
			out[i] = n
		}
		return out, true
	case []float64:
		if tv == nil {
			return nil, false
		}
		out := make([]any, len(tv))
		for i, n := range tv {
			out[i] = n
		}
		return out, true
	case []map[string]any:
		if tv == nil {
			return nil, false
		}
		out := make([]any, len(tv))
		for i, m := range tv {
			out[i] = m
		}
		return out, true
	default:
		rv := reflect.ValueOf(v)
		if rv.Kind() != reflect.Slice || rv.IsNil() {
			return nil, false
		}
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = rv.Index(i).Interface()
		}
		return out, true
	}
}

func jsonEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if na, oka := toFloat64(a); oka {
		if nb, okb := toFloat64(b); okb {
			if ia, okaInt := exactInt64(a); okaInt {
				if ib, okbInt := exactInt64(b); okbInt {
					return ia == ib
				}
			}
			return na == nb
		}
		return false
	}
	if sa, oka := normalizeSlice(a); oka {
		sb, okb := normalizeSlice(b)
		if !okb || len(sa) != len(sb) {
			return false
		}
		for i := range sa {
			if !jsonEqual(sa[i], sb[i]) {
				return false
			}
		}
		return true
	}
	if ma, oka := asObjectMap(a); oka {
		mb, okb := asObjectMap(b)
		if !okb || len(ma) != len(mb) {
			return false
		}
		for k, va := range ma {
			vb, exists := mb[k]
			if !exists || !jsonEqual(va, vb) {
				return false
			}
		}
		return true
	}
	switch va := a.(type) {
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb
	case string:
		vb, ok := b.(string)
		return ok && va == vb
	default:
		return reflect.DeepEqual(a, b)
	}
}

func exactInt64(v any) (int64, bool) {
	switch tv := v.(type) {
	case int:
		return int64(tv), true
	case int8:
		return int64(tv), true
	case int16:
		return int64(tv), true
	case int32:
		return int64(tv), true
	case int64:
		return tv, true
	case json.Number:
		n, err := strconv.ParseInt(tv.String(), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringListKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
