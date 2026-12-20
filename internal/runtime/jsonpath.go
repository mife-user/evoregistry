package runtime

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

type pathStep struct {
	isIndex bool
	key     string
	index   int
}

// EvalJSONPath 执行纯 Go 确定性 JSONPath 求值：
// 支持 `$`、`$.a.b`、`$.items[0].name`、负索引 `$.items[-1]` 与单/双引号键 `$.nodes['n-1'].output["revenue.usd"]`；
// 非 `$` 开头字符串作为字面量透传，`\$` 转义为字面量 `$`；返回值经深拷贝隔离，防止并发 DAG 节点共享内存竞态。
func EvalJSONPath(root any, expr string) (any, error) {
	if strings.HasPrefix(expr, `\$`) {
		return expr[1:], nil
	}
	if !strings.HasPrefix(expr, "$") {
		return expr, nil
	}
	steps, err := parseJSONPath(expr)
	if err != nil {
		return nil, err
	}
	cur := root
	for _, st := range steps {
		if st.isIndex {
			next, err := indexStep(cur, st.index, expr)
			if err != nil {
				return nil, err
			}
			cur = next
		} else {
			next, err := keyStep(cur, st.key, expr)
			if err != nil {
				return nil, err
			}
			cur = next
		}
	}
	return deepCopyValue(cur), nil
}

// ResolveMapping 根据节点输入/输出映射表构造隔离深拷贝的目标 map。
func ResolveMapping(scope map[string]any, mapping map[string]string) (map[string]any, error) {
	out := make(map[string]any, len(mapping))
	for k, expr := range mapping {
		val, err := EvalJSONPath(scope, expr)
		if err != nil {
			return nil, fmt.Errorf("mapping %q (%s): %w", k, expr, err)
		}
		out[k] = val
	}
	return out, nil
}

func parseJSONPath(expr string) ([]pathStep, error) {
	if expr == "$" {
		return nil, nil
	}
	var steps []pathStep
	i := 1 // 跳过 '$'
	n := len(expr)
	for i < n {
		switch expr[i] {
		case '.':
			i++
			if i >= n {
				return nil, fmt.Errorf("invalid jsonpath %q: trailing dot", expr)
			}
			if expr[i] == '[' {
				continue
			}
			start := i
			for i < n && expr[i] != '.' && expr[i] != '[' {
				if !isJSONPathIdentChar(expr[i]) {
					return nil, fmt.Errorf("invalid jsonpath %q: unexpected char %q", expr, expr[i])
				}
				i++
			}
			if start == i {
				return nil, fmt.Errorf("invalid jsonpath %q: empty key", expr)
			}
			steps = append(steps, pathStep{key: expr[start:i]})
		case '[':
			i++
			if i >= n {
				return nil, fmt.Errorf("invalid jsonpath %q: unclosed '['", expr)
			}
			if expr[i] == '\'' || expr[i] == '"' {
				quote := expr[i]
				i++
				var kb strings.Builder
				closed := false
				for i < n {
					ch := expr[i]
					if ch == '\\' && i+1 < n {
						i++
						kb.WriteByte(expr[i])
						i++
						continue
					}
					if ch == quote {
						closed = true
						i++
						break
					}
					kb.WriteByte(ch)
					i++
				}
				if !closed || i >= n || expr[i] != ']' {
					return nil, fmt.Errorf("invalid jsonpath %q: malformed quoted key", expr)
				}
				i++ // 跳过 ']'
				steps = append(steps, pathStep{key: kb.String()})
				continue
			}
			end := strings.IndexByte(expr[i:], ']')
			if end <= 0 {
				return nil, fmt.Errorf("invalid jsonpath %q: invalid array index", expr)
			}
			idxStr := strings.TrimSpace(expr[i : i+end])
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				return nil, fmt.Errorf("invalid jsonpath %q: non-integer index %q", expr, idxStr)
			}
			i += end + 1
			steps = append(steps, pathStep{isIndex: true, index: idx})
		default:
			return nil, fmt.Errorf("invalid jsonpath %q: unexpected token at pos %d", expr, i)
		}
	}
	return steps, nil
}

func isJSONPathIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

func keyStep(cur any, key, expr string) (any, error) {
	if cur == nil {
		return nil, fmt.Errorf("jsonpath %q: cannot read key %q from nil", expr, key)
	}
	if m, ok := cur.(map[string]any); ok {
		v, exists := m[key]
		if !exists {
			return nil, fmt.Errorf("jsonpath %q: missing key %q", expr, key)
		}
		return v, nil
	}
	rv := reflect.ValueOf(cur)
	if rv.Kind() == reflect.Map && rv.Type().Key().Kind() == reflect.String {
		mv := rv.MapIndex(reflect.ValueOf(key))
		if !mv.IsValid() {
			return nil, fmt.Errorf("jsonpath %q: missing key %q", expr, key)
		}
		return mv.Interface(), nil
	}
	return nil, fmt.Errorf("jsonpath %q: value at key %q is not an object (%T)", expr, key, cur)
}

func indexStep(cur any, idx int, expr string) (any, error) {
	if cur == nil {
		return nil, fmt.Errorf("jsonpath %q: cannot index nil", expr)
	}
	if s, ok := cur.([]any); ok {
		pos := idx
		if pos < 0 {
			pos = len(s) + pos
		}
		if pos < 0 || pos >= len(s) {
			return nil, fmt.Errorf("jsonpath %q: index %d out of bounds (len=%d)", expr, idx, len(s))
		}
		return s[pos], nil
	}
	rv := reflect.ValueOf(cur)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		length := rv.Len()
		pos := idx
		if pos < 0 {
			pos = length + pos
		}
		if pos < 0 || pos >= length {
			return nil, fmt.Errorf("jsonpath %q: index %d out of bounds (len=%d)", expr, idx, length)
		}
		return rv.Index(pos).Interface(), nil
	}
	return nil, fmt.Errorf("jsonpath %q: cannot index non-array type %T", expr, cur)
}

const (
	maxDeepCopyDepth = 64
	maxDeepCopyNodes = 10000
)

func deepCopyMap(src map[string]any) map[string]any {
	if src == nil {
		return map[string]any{}
	}
	steps := 0
	out, _ := deepCopyValueBounded(src, 0, &steps, make(map[uintptr]bool)).(map[string]any)
	if out == nil {
		return map[string]any{}
	}
	return out
}

func deepCopyValue(v any) any {
	steps := 0
	return deepCopyValueBounded(v, 0, &steps, make(map[uintptr]bool))
}

func safeEmptyCopy(v any) any {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case bool, string, int, int64, uint64, float64:
		return val
	case map[string]any:
		if val == nil {
			return map[string]any(nil)
		}
		return map[string]any{}
	case []any:
		if val == nil {
			return []any(nil)
		}
		return []any{}
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Map:
			if rv.IsNil() {
				return v
			}
			return reflect.MakeMap(rv.Type()).Interface()
		case reflect.Slice:
			if rv.IsNil() {
				return v
			}
			return reflect.MakeSlice(rv.Type(), 0, 0).Interface()
		case reflect.Ptr, reflect.Array, reflect.Struct:
			return reflect.Zero(rv.Type()).Interface()
		default:
			return nil
		}
	}
}

func deepCopyValueBounded(v any, depth int, steps *int, active map[uintptr]bool) any {
	if v == nil {
		return nil
	}
	if steps != nil {
		if *steps >= maxDeepCopyNodes {
			return safeEmptyCopy(v)
		}
		*steps++
	}
	if depth > maxDeepCopyDepth {
		return safeEmptyCopy(v)
	}
	switch val := v.(type) {
	case bool, string, int, int64, uint64, float64:
		return val
	case map[string]any:
		if val == nil {
			return map[string]any(nil)
		}
		p := reflect.ValueOf(val).Pointer()
		if p != 0 {
			if active[p] {
				return map[string]any{}
			}
			active[p] = true
			defer delete(active, p)
		}
		cp := make(map[string]any, len(val))
		for k, item := range val {
			cp[k] = deepCopyValueBounded(item, depth+1, steps, active)
		}
		return cp
	case []any:
		if val == nil {
			return []any(nil)
		}
		if len(val) > 0 {
			p := reflect.ValueOf(val).Pointer()
			if p != 0 {
				if active[p] {
					return []any{}
				}
				active[p] = true
				defer delete(active, p)
			}
		}
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = deepCopyValueBounded(item, depth+1, steps, active)
		}
		return cp
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Ptr:
			if rv.IsNil() {
				return v
			}
			p := rv.Pointer()
			if p != 0 {
				if active[p] {
					return reflect.Zero(rv.Type()).Interface()
				}
				active[p] = true
				defer delete(active, p)
			}
			elemCopy := deepCopyValueBounded(rv.Elem().Interface(), depth+1, steps, active)
			outPtr := reflect.New(rv.Type().Elem())
			if elemCopy != nil {
				if cv := reflect.ValueOf(elemCopy); cv.Type().AssignableTo(rv.Type().Elem()) {
					outPtr.Elem().Set(cv)
				}
			}
			return outPtr.Interface()
		case reflect.Array:
			out := reflect.New(rv.Type()).Elem()
			for i := 0; i < rv.Len(); i++ {
				copied := deepCopyValueBounded(rv.Index(i).Interface(), depth+1, steps, active)
				if copied == nil {
					out.Index(i).Set(reflect.Zero(rv.Type().Elem()))
				} else if cv := reflect.ValueOf(copied); cv.Type().AssignableTo(rv.Type().Elem()) {
					out.Index(i).Set(cv)
				}
			}
			return out.Interface()
		case reflect.Map:
			if rv.IsNil() {
				return v
			}
			p := rv.Pointer()
			if p != 0 {
				if active[p] {
					return reflect.MakeMap(rv.Type()).Interface()
				}
				active[p] = true
				defer delete(active, p)
			}
			out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
			iter := rv.MapRange()
			for iter.Next() {
				copied := deepCopyValueBounded(iter.Value().Interface(), depth+1, steps, active)
				if copied == nil {
					out.SetMapIndex(iter.Key(), reflect.Zero(rv.Type().Elem()))
				} else if cv := reflect.ValueOf(copied); cv.Type().AssignableTo(rv.Type().Elem()) {
					out.SetMapIndex(iter.Key(), cv)
				}
			}
			return out.Interface()
		case reflect.Slice:
			if rv.IsNil() {
				return v
			}
			if rv.Len() > 0 {
				p := rv.Pointer()
				if p != 0 {
					if active[p] {
						return reflect.MakeSlice(rv.Type(), 0, 0).Interface()
					}
					active[p] = true
					defer delete(active, p)
				}
			}
			out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
			for i := 0; i < rv.Len(); i++ {
				copied := deepCopyValueBounded(rv.Index(i).Interface(), depth+1, steps, active)
				if copied == nil {
					out.Index(i).Set(reflect.Zero(rv.Type().Elem()))
				} else if cv := reflect.ValueOf(copied); cv.Type().AssignableTo(rv.Type().Elem()) {
					out.Index(i).Set(cv)
				}
			}
			return out.Interface()
		case reflect.Struct:
			out := reflect.New(rv.Type()).Elem()
			out.Set(rv)
			for i := 0; i < rv.NumField(); i++ {
				f := out.Field(i)
				if !f.CanSet() {
					continue
				}
				copied := deepCopyValueBounded(rv.Field(i).Interface(), depth+1, steps, active)
				if copied == nil {
					f.Set(reflect.Zero(f.Type()))
				} else if cv := reflect.ValueOf(copied); cv.Type().AssignableTo(f.Type()) {
					f.Set(cv)
				}
			}
			return out.Interface()
		default:
			return v
		}
	}
}
