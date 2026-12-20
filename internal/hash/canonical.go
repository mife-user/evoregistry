package hash

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const maxCanonicalDepth = 128

var (
	jsonRawMessageType = reflect.TypeOf(json.RawMessage(nil))
	jsonMarshalerType  = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType  = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	jsonNumberType     = reflect.TypeOf(json.Number(""))
)

type visitKey struct {
	ptr uintptr
	typ reflect.Type
}

// CanonicalJSON 将任意可序列化对象按 RFC 8785 (JCS) 规整为确定性 JSON 字节流：
// 禁用 HTML 转义、拒绝非法 UTF-8/孤立代理/重复键/循环引用与 NaN/Inf、按 UTF-16 码元排序对象键、按 ES6/RFC 8785 规整数值字面量。
// 注：遵循 RFC 8785 binary64 语义，超过 ±2^53 的整数按 IEEE-754 双精度规整。
func CanonicalJSON(v any) ([]byte, error) {
	active := make(map[visitKey]struct{})
	validated := make(map[visitKey]int)
	if _, err := validateCanonicalInput(reflect.ValueOf(v), 0, active, validated); err != nil {
		return nil, err
	}
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("marshal input: %w", err)
	}
	rawBytes := bytes.TrimSpace(rawBuf.Bytes())
	if err := validateStrictJSONTokens(rawBytes); err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("decode generic: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, generic, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func jsonFieldSkipped(tag string) bool {
	return tag == "-"
}

func validateCanonicalInput(rv reflect.Value, depth int, active map[visitKey]struct{}, validated map[visitKey]int) (int, error) {
	if !rv.IsValid() {
		return 0, nil
	}
	if depth > maxCanonicalDepth {
		return 0, fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
	}
	rt := rv.Type()
	// 检查自定义 json.Marshaler 输出（排除 stdlib 安全类型 json.Number）
	if rt != jsonNumberType {
		if rt.Implements(jsonMarshalerType) {
			if (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface || rv.Kind() == reflect.Slice || rv.Kind() == reflect.Map) && rv.IsNil() {
				return 0, nil
			}
			m := rv.Interface().(json.Marshaler)
			out, err := m.MarshalJSON()
			if err != nil {
				return 0, fmt.Errorf("canonical json marshal check failed: %w", err)
			}
			if !utf8.Valid(out) {
				return 0, errors.New("canonical json rejects invalid UTF-8 from json.Marshaler")
			}
			return 0, validateStrictJSONTokens(out)
		} else if rv.CanAddr() && reflect.PointerTo(rt).Implements(jsonMarshalerType) {
			m := rv.Addr().Interface().(json.Marshaler)
			out, err := m.MarshalJSON()
			if err != nil {
				return 0, fmt.Errorf("canonical json marshal check failed: %w", err)
			}
			if !utf8.Valid(out) {
				return 0, errors.New("canonical json rejects invalid UTF-8 from json.Marshaler")
			}
			return 0, validateStrictJSONTokens(out)
		}
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return 0, nil
		}
		h, err := validateCanonicalInput(rv.Elem(), depth+1, active, validated)
		if err != nil {
			return 0, err
		}
		return h + 1, nil
	case reflect.Pointer:
		if rv.IsNil() {
			return 0, nil
		}
		k := visitKey{ptr: rv.Pointer(), typ: rt}
		if _, seen := active[k]; seen {
			return 0, errors.New("canonical json rejects cyclic pointer reference")
		}
		if cachedH, ok := validated[k]; ok {
			if depth+cachedH > maxCanonicalDepth {
				return 0, fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
			}
			return cachedH, nil
		}
		active[k] = struct{}{}
		h, err := validateCanonicalInput(rv.Elem(), depth+1, active, validated)
		delete(active, k)
		if err != nil {
			return 0, err
		}
		height := h + 1
		validated[k] = height
		return height, nil
	case reflect.String:
		if !utf8.ValidString(rv.String()) {
			return 0, errors.New("canonical json rejects invalid UTF-8 string")
		}
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, fmt.Errorf("canonical json rejects non-finite float: %v", f)
		}
	case reflect.Slice:
		if rv.IsNil() {
			return 0, nil
		}
		if rv.Type() == jsonRawMessageType {
			if !utf8.Valid(rv.Bytes()) {
				return 0, errors.New("canonical json rejects invalid UTF-8 json.RawMessage")
			}
			return 0, validateStrictJSONTokens(rv.Bytes())
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			// 普通 []byte 由 encoding/json 进行 Base64 编码，不要求为 UTF-8
			return 0, nil
		}
		k := visitKey{ptr: rv.Pointer(), typ: rt}
		if rv.Len() > 0 {
			if _, seen := active[k]; seen {
				return 0, errors.New("canonical json rejects cyclic slice reference")
			}
			if cachedH, ok := validated[k]; ok {
				if depth+cachedH > maxCanonicalDepth {
					return 0, fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
				}
				return cachedH, nil
			}
			active[k] = struct{}{}
		}
		maxChild := 0
		for i := 0; i < rv.Len(); i++ {
			ch, err := validateCanonicalInput(rv.Index(i), depth+1, active, validated)
			if err != nil {
				if rv.Len() > 0 {
					delete(active, k)
				}
				return 0, err
			}
			if ch+1 > maxChild {
				maxChild = ch + 1
			}
		}
		if rv.Len() > 0 {
			delete(active, k)
			validated[k] = maxChild
		}
		return maxChild, nil
	case reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return 0, nil
		}
		maxChild := 0
		for i := 0; i < rv.Len(); i++ {
			ch, err := validateCanonicalInput(rv.Index(i), depth+1, active, validated)
			if err != nil {
				return 0, err
			}
			if ch+1 > maxChild {
				maxChild = ch + 1
			}
		}
		return maxChild, nil
	case reflect.Map:
		if rv.IsNil() {
			return 0, nil
		}
		k := visitKey{ptr: rv.Pointer(), typ: rt}
		if _, seen := active[k]; seen {
			return 0, errors.New("canonical json rejects cyclic map reference")
		}
		if cachedH, ok := validated[k]; ok {
			if depth+cachedH > maxCanonicalDepth {
				return 0, fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
			}
			return cachedH, nil
		}
		active[k] = struct{}{}
		maxChild := 0
		iter := rv.MapRange()
		for iter.Next() {
			mk := iter.Key()
			if mk.Kind() != reflect.String && mk.Type().Implements(textMarshalerType) {
				if (mk.Kind() == reflect.Pointer || mk.Kind() == reflect.Interface) && mk.IsNil() {
					delete(active, k)
					return 0, errors.New("canonical json rejects nil TextMarshaler map key")
				}
				tb, err := mk.Interface().(encoding.TextMarshaler).MarshalText()
				if err != nil {
					delete(active, k)
					return 0, fmt.Errorf("canonical json TextMarshaler key failed: %w", err)
				}
				if !utf8.Valid(tb) {
					delete(active, k)
					return 0, errors.New("canonical json rejects invalid UTF-8 map key")
				}
			} else if kh, err := validateCanonicalInput(mk, depth+1, active, validated); err != nil {
				delete(active, k)
				return 0, err
			} else if kh+1 > maxChild {
				maxChild = kh + 1
			}
			vh, err := validateCanonicalInput(iter.Value(), depth+1, active, validated)
			if err != nil {
				delete(active, k)
				return 0, err
			}
			if vh+1 > maxChild {
				maxChild = vh + 1
			}
		}
		delete(active, k)
		validated[k] = maxChild
		return maxChild, nil
	case reflect.Struct:
		maxChild := 0
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			if jsonFieldSkipped(sf.Tag.Get("json")) {
				continue
			}
			fh, err := validateCanonicalInput(rv.Field(i), depth+1, active, validated)
			if err != nil {
				return 0, err
			}
			if fh+1 > maxChild {
				maxChild = fh + 1
			}
		}
		return maxChild, nil
	}
	return 0, nil
}

// validateStrictJSONTokens 校验原始 JSON 字节流：拒绝重复对象键、孤立 UTF-16 代理转义、非法 UTF-8 及超深嵌套。
func validateStrictJSONTokens(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("canonical json rejects invalid UTF-8 bytes")
	}
	if err := checkNoLoneSurrogates(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkTokenValue(dec, 0); err != nil {
		return err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("canonical json unexpected trailing token: %v", tok)
	}
	return nil
}

func checkNoLoneSurrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return errors.New("canonical json unterminated escape")
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return errors.New("canonical json truncated unicode escape")
		}
		u1, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return fmt.Errorf("canonical json invalid unicode escape: %w", err)
		}
		i += 4
		if u1 >= 0xD800 && u1 <= 0xDBFF {
			// 高代理必须紧跟合法低代理 \uDC00..\uDFFF
			if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
				return errors.New("canonical json rejects lone high surrogate escape")
			}
			u2, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
			if err != nil || u2 < 0xDC00 || u2 > 0xDFFF {
				return errors.New("canonical json rejects invalid surrogate pair")
			}
			i += 6
		} else if u1 >= 0xDC00 && u1 <= 0xDFFF {
			return errors.New("canonical json rejects lone low surrogate escape")
		}
	}
	return nil
}

func checkTokenValue(dec *json.Decoder, depth int) error {
	if depth > maxCanonicalDepth {
		return fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("canonical json expected object key string, got %T", kTok)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("canonical json rejects duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			if err := checkTokenValue(dec, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := checkTokenValue(dec, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("canonical json unexpected delimiter: %q", delim)
	}
	return nil
}

func compareUTF16(a, b string) int {
	ia, ib := 0, 0
	var pendA, pendB uint16
	hasPendA, hasPendB := false, false
	next := func(s string, idx *int, pend *uint16, hasPend *bool) (uint16, bool) {
		if *hasPend {
			*hasPend = false
			return *pend, true
		}
		if *idx >= len(s) {
			return 0, false
		}
		r, size := utf8.DecodeRuneInString(s[*idx:])
		*idx += size
		if r <= 0xFFFF {
			return uint16(r), true
		}
		r1, r2 := utf16.EncodeRune(r)
		*pend = uint16(r2)
		*hasPend = true
		return uint16(r1), true
	}
	for {
		ca, okA := next(a, &ia, &pendA, &hasPendA)
		cb, okB := next(b, &ib, &pendB, &hasPendB)
		if !okA && !okB {
			return 0
		}
		if !okA {
			return -1
		}
		if !okB {
			return 1
		}
		if ca < cb {
			return -1
		}
		if ca > cb {
			return 1
		}
	}
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("canonical json rejects invalid UTF-8 string")
	}
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\f':
				buf.WriteString(`\f`)
			case '\n':
				buf.WriteString(`\n`)
			case '\r':
				buf.WriteString(`\r`)
			case '\t':
				buf.WriteString(`\t`)
			default:
				if b < 0x20 {
					buf.WriteString(`\u00`)
					buf.WriteByte(hexDigits[b>>4])
					buf.WriteByte(hexDigits[b&0x0f])
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return errors.New("canonical json rejects invalid UTF-8 string")
		}
		buf.WriteString(s[i : i+size])
		i += size
	}
	buf.WriteByte('"')
	return nil
}

func writeCanonicalNumber(buf *bytes.Buffer, num json.Number) error {
	f, err := strconv.ParseFloat(string(num), 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) && f == 0 {
			buf.WriteByte('0')
			return nil
		}
		return fmt.Errorf("canonical json invalid number %q: %w", num, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("canonical json rejects non-finite number %q", num)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	// 最短可往返 IEEE-754 双精度科学计数法，如 "3.333333333333333e+08"
	s := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(s, 'e')
	mant := s[:eIdx]
	exp, err := strconv.Atoi(s[eIdx+1:])
	if err != nil {
		return fmt.Errorf("canonical json parse exponent %q: %w", num, err)
	}
	digits := strings.ReplaceAll(mant, ".", "")
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		buf.WriteByte('0')
		return nil
	}
	k := len(digits)
	n := exp + 1
	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		if k == 1 {
			buf.WriteString(digits)
		} else {
			buf.WriteByte(digits[0])
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		e := n - 1
		if e >= 0 {
			buf.WriteByte('+')
			buf.WriteString(strconv.Itoa(e))
		} else {
			buf.WriteByte('-')
			buf.WriteString(strconv.Itoa(-e))
		}
	}
	return nil
}

func writeCanonical(buf *bytes.Buffer, v any, depth int) error {
	if depth > maxCanonicalDepth {
		return fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
	}
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return writeCanonicalString(buf, val)
	case json.Number:
		return writeCanonicalNumber(buf, val)
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			if !utf8.ValidString(k) {
				return errors.New("canonical json rejects invalid UTF-8 map key")
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		return fmt.Errorf("canonical json unsupported value type: %T", v)
	}
	return nil
}

// SHA256Digest 计算字节流的 sha256:<hex> 内容寻址标识。
func SHA256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ComputeSchemaFingerprint 计算 Input/Output JSON Schema 的确定性契约指纹。
func ComputeSchemaFingerprint(inputSchema, outputSchema map[string]any) (string, error) {
	payload := map[string]any{
		"input_schema":  inputSchema,
		"output_schema": outputSchema,
	}
	canon, err := CanonicalJSON(payload)
	if err != nil {
		return "", err
	}
	return SHA256Digest(canon), nil
}

// ComputeToolHash 根据核心不可变四元组计算工具内容寻址哈希。
func ComputeToolHash(
	sideEffect v1.SideEffectLevel,
	fp v1.RuntimeFingerprint,
	sec v1.SecurityManifest,
	contract v1.ContractSpec,
	payload v1.ToolPayload,
) (string, error) {
	material := map[string]any{
		"side_effect_level":   sideEffect,
		"runtime_fingerprint": fp,
		"security_manifest":   sec,
		"contract":            contract,
		"payload":             payload,
	}
	canon, err := CanonicalJSON(material)
	if err != nil {
		return "", err
	}
	return SHA256Digest(canon), nil
}

// ComputeErrorSignature 根据错误类型与摘要生成稳定的故障签名，用于演化互斥锁去重。
func ComputeErrorSignature(errorType, errorSummary string) string {
	return SHA256Digest([]byte(errorType + "::" + errorSummary))[:23]
}
