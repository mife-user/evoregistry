package hash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

var jsonRawMessageType = reflect.TypeOf(json.RawMessage(nil))

// CanonicalJSON 将任意可序列化对象按 RFC 8785 (JCS) 规整为确定性 JSON 字节流：
// 禁用 HTML 转义、拒绝非法 UTF-8 与 NaN/Inf、按 UTF-16 码元排序对象键、按 ES6/RFC 8785 规整数值字面量。
func CanonicalJSON(v any) ([]byte, error) {
	if err := validateCanonicalInput(reflect.ValueOf(v), 0); err != nil {
		return nil, err
	}
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("marshal input: %w", err)
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(rawBuf.Bytes()))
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

func validateCanonicalInput(rv reflect.Value, depth int) error {
	if !rv.IsValid() {
		return nil
	}
	if depth > maxCanonicalDepth {
		return fmt.Errorf("canonical json exceeds maximum nesting depth (%d)", maxCanonicalDepth)
	}
	switch rv.Kind() {
	case reflect.Interface, reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		return validateCanonicalInput(rv.Elem(), depth)
	case reflect.String:
		if !utf8.ValidString(rv.String()) {
			return errors.New("canonical json rejects invalid UTF-8 string")
		}
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("canonical json rejects non-finite float: %v", f)
		}
	case reflect.Slice:
		if rv.Type() == jsonRawMessageType {
			if !rv.IsNil() && !utf8.Valid(rv.Bytes()) {
				return errors.New("canonical json rejects invalid UTF-8 json.RawMessage")
			}
			return nil
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			// 普通 []byte 由 encoding/json 进行 Base64 编码，不要求为 UTF-8
			return nil
		}
		if rv.IsNil() {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := validateCanonicalInput(rv.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := validateCanonicalInput(rv.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		iter := rv.MapRange()
		for iter.Next() {
			if err := validateCanonicalInput(iter.Key(), depth+1); err != nil {
				return err
			}
			if err := validateCanonicalInput(iter.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		rt := rv.Type()
		for i := 0; i < rt.NumField(); i++ {
			if !rt.Field(i).IsExported() {
				continue
			}
			if err := validateCanonicalInput(rv.Field(i), depth+1); err != nil {
				return err
			}
		}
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
