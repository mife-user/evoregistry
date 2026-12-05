package hash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// CanonicalJSON 将任意可序列化对象规整为键按字典序递归排序的确定性 JSON 字节流。
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal input: %w", err)
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("decode generic: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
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
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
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
